import base64
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib import request, parse, error
from http.server import ThreadingHTTPServer
import portal, vpnctl

def k(n):
    return base64.b64encode(bytes([n])*32).decode()

class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state, self.db = self.root/"state", self.root/"db"/"requests.db"
        with patch.object(vpnctl,"run_wg",side_effect=[k(1),k(2)]):
            vpnctl.init(self.state,"vpn.example.com","eth0",51820)
    def tearDown(self): self.tmp.cleanup()
    def test_init_secure_and_no_key_regeneration(self):
        self.assertEqual(stat.S_IMODE((self.state/"state.json").stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode),0o700)
        with self.assertRaises(ValueError): vpnctl.init(self.state,"vpn.example.com","eth0",51820)
    def test_invalid(self):
        for value in ("\n[Peer]", "192.168.1.1", "127.0.0.1", "::1"):
            with self.assertRaises(ValueError): vpnctl.endpoint_host(value)
        with self.assertRaises(ValueError): vpnctl.add(self.state,"a","bad")
        with self.assertRaises(ValueError): vpnctl.add(self.state,"a\n[Peer]",k(3))
        with self.assertRaises(ValueError): vpnctl.add(self.state,"self",k(2))
    def test_unique_and_render(self):
        p1=vpnctl.add(self.state,"phone",k(3));p2=vpnctl.add(self.state,"laptop",k(4))
        self.assertNotEqual(p1["ip"],p2["ip"])
        with self.assertRaises(ValueError):vpnctl.add(self.state,"other",k(3))
        with self.assertRaises(ValueError):vpnctl.add(self.state,"phone",k(5))
        out=self.root/"output";vpnctl.render(self.state,out)
        config=(out/"wg0.conf").read_text()
        self.assertEqual(config.count("[Peer]"),2)
        self.assertIn("AllowedIPs = 10.77.0.2/32",config)
        self.assertNotIn("SaveConfig",config)
        self.assertIn("169.254.0.0/16",(out/"taqvpn.nft").read_text())
        self.assertIn('iifname "wg0" meta nfproto ipv6 drop',(out/"taqvpn.nft").read_text())
        self.assertEqual(stat.S_IMODE((out/"wg0.conf").stat().st_mode),0o600)
    def test_lifecycle(self):
        token=portal.register(self.db,"myphone",k(3))
        self.assertEqual(portal.check_status(self.db,token),("pending",None))
        self.assertEqual(portal.check_status(self.db,"x"*43),("not found",None))
        with self.assertRaises(ValueError): portal.register(self.db,"duplicate",k(3))
        self.assertEqual(portal.admin(self.db,self.state,1,"approve"),"approved")
        self.assertEqual(portal.check_status(self.db,token),("approved",None))
        with self.assertRaises(ValueError):portal.admin(self.db,self.state,1,"activate")
        portal.admin(self.db,self.state,1,"activate",True)
        status,profile=portal.check_status(self.db,token)
        self.assertEqual(status,"active")
        self.assertIn("<KEEP_DEVICE_PRIVATE_KEY>",profile)
        self.assertNotIn(k(1),profile)
        self.assertIn("0.0.0.0/0, ::/0",profile)
        self.assertNotIn(token,self.db.read_bytes().decode("latin1"))
        portal.admin(self.db,self.state,1,"revoke")
        self.assertEqual(portal.check_status(self.db,token),("revoking",None))
        self.assertEqual(vpnctl.load(self.state)["peers"],[])
        portal.admin(self.db,self.state,1,"finish-revoke",True)
        self.assertEqual(portal.check_status(self.db,token),("revoked",None))
    def test_capacity_and_rejection(self):
        portal.register(self.db,"one",k(3))
        with patch.object(portal,"MAX_PENDING",1):
            with self.assertRaises(ValueError):portal.register(self.db,"two",k(4))
        portal.register(self.db,"two",k(4))
        portal.admin(self.db,self.state,1,"approve")
        with patch.object(portal,"MAX_ACTIVE",1):
            with self.assertRaises(ValueError):portal.admin(self.db,self.state,2,"approve")
        self.assertEqual(portal.admin(self.db,self.state,2,"reject"),"rejected")
    def test_limiter(self):
        limit=portal.Limiter(per_ip=2,global_limit=3)
        self.assertTrue(limit.allow("a"));self.assertTrue(limit.allow("a"))
        self.assertFalse(limit.allow("a"));self.assertTrue(limit.allow("b"));self.assertFalse(limit.allow("c"))
    def test_http_entrypoint(self):
        server=ThreadingHTTPServer(("127.0.0.1",0),portal.handler_for(self.db,False))
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        url="http://127.0.0.1:"+str(server.server_port)
        def post(path,form):
            return request.urlopen(url+path,data=parse.urlencode(form).encode(),timeout=5)
        try:
            with request.urlopen(url+"/",timeout=5) as res:
                self.assertIn(b"Request access",res.read())
                self.assertEqual(res.headers["Cache-Control"],"no-store")
            with post("/register",{"name":"phone","public_key":k(3)}) as res:
                self.assertEqual(res.status,201)
                body=res.read().decode();self.assertIn("Request received",body)
                token=body.split("<pre>",1)[1].split("</pre>",1)[0]
            with post("/status",{"token":token}) as res:
                self.assertIn(b"Status: pending",res.read())
            portal.admin(self.db,self.state,1,"approve")
            portal.admin(self.db,self.state,1,"activate",True)
            with post("/status",{"token":token}) as res:
                self.assertIn(b"Status: active",res.read())
            with self.assertRaises(error.HTTPError) as ctx: post("/status",{"token":token})
            self.assertEqual(ctx.exception.code,429)
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)

if __name__=="__main__": unittest.main()
