#!/usr/bin/env python3
"""Local WireGuard provisioning helper. Never changes network settings."""
from __future__ import annotations
import argparse
import base64
import binascii
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

NETWORK = ipaddress.ip_network("10.77.0.0/24")
SERVER_IP = "10.77.0.1"
DEVICE_NAME = re.compile(r"[A-Za-z0-9_-]{1,40}\Z")
INTERFACE_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,15}\Z")
DNS_HOST = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
BLOCKED = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4"

def key(value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid WireGuard key") from exc
    if len(raw) != 32 or raw == bytes(32) or base64.b64encode(raw).decode() != value:
        raise ValueError("invalid WireGuard key")
    return value

def endpoint_host(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
        if address.version != 4 or not address.is_global:
            raise ValueError("endpoint must be a public IPv4 address or DNS name")
        return str(address)
    except ValueError:
        # A dotted numeric address may not be passed off as a DNS hostname.
        if re.fullmatch(r"[\d.]+", value):
            raise ValueError("endpoint must be a public IPv4 address")
        if not DNS_HOST.fullmatch(value):
            raise ValueError("invalid endpoint DNS name")
        return value.lower()

def valid_name(value: str) -> str:
    if not DEVICE_NAME.fullmatch(value):
        raise ValueError("device name must contain 1–40 letters, digits, underscores or hyphens")
    return value

def valid_iface(value: str) -> str:
    if not INTERFACE_NAME.fullmatch(value) or value in ("wg0", "lo"):
        raise ValueError("invalid public interface name")
    return value

def valid_port(value: int) -> int:
    if not 1024 <= value <= 65535:
        raise ValueError("UDP port must be 1024–65535")
    return value

def secure_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(f"state/output directory must be owned by the caller and private (chmod 700): {path}")

def atomic_write(path: Path, content: str) -> None:
    secure_dir(path.parent)
    fd, name = tempfile.mkstemp(prefix=".vpnctl-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass

def run_wg(*args: str, input_text: str | None = None) -> str:
    try:
        result = subprocess.run(["wg", *args], input=input_text, text=True, capture_output=True, check=True)
    except FileNotFoundError as exc:
        raise ValueError("install wireguard-tools first") from exc
    except subprocess.CalledProcessError as exc:
        raise ValueError("WireGuard key utility failed") from exc
    return result.stdout.strip()

def state_file(directory: Path) -> Path:
    return directory / "state.json"

def load(directory: Path) -> dict:
    secure_dir(directory)
    p = state_file(directory)
    info = p.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("state.json must be a caller-owned regular file with mode 600")
    data = json.loads(p.read_text())
    key(data["private_key"])
    key(data["public_key"])
    endpoint_host(data["endpoint"])
    valid_iface(data["interface"])
    valid_port(data["port"])
    names, ips, keys = set(), set(), {data["public_key"]}
    for peer in data["peers"]:
        name = valid_name(peer["name"])
        pub = key(peer["public_key"])
        ip = ipaddress.ip_address(peer["ip"])
        if ip.version != 4 or ip not in NETWORK.hosts() or str(ip) == SERVER_IP:
            raise ValueError("invalid peer address")
        if name in names or ip in ips or pub in keys:
            raise ValueError("duplicate peer")
        names.add(name); ips.add(ip); keys.add(pub)
    return data

def save(directory: Path, data: dict) -> None:
    atomic_write(state_file(directory), json.dumps(data, indent=2) + "\n")

def init(directory: Path, endpoint: str, interface: str, port: int) -> dict:
    endpoint = endpoint_host(endpoint)
    interface = valid_iface(interface)
    port = valid_port(port)
    secure_dir(directory)
    if state_file(directory).exists() or state_file(directory).is_symlink():
        raise ValueError("state already exists; refusing to regenerate the server key")
    private_key = key(run_wg("genkey"))
    public_key = key(run_wg("pubkey", input_text=private_key + "\n"))
    data = dict(endpoint=endpoint, interface=interface, port=port, private_key=private_key,
                public_key=public_key, peers=[])
    save(directory, data)
    return data

def add(directory: Path, name: str, public_key: str) -> dict:
    name, public_key = valid_name(name), key(public_key)
    data = load(directory)
    if public_key == data["public_key"] or any(p["name"] == name or p["public_key"] == public_key for p in data["peers"]):
        raise ValueError("device name or public key is already registered")
    used = {p["ip"] for p in data["peers"]} | {SERVER_IP}
    ip = next((str(a) for a in NETWORK.hosts() if str(a) not in used), None)
    if ip is None:
        raise ValueError("VPN network is full")
    peer = dict(name=name, public_key=public_key, ip=ip)
    data["peers"].append(peer)
    save(directory, data)
    return peer

def revoke(directory: Path, name: str) -> None:
    data = load(directory)
    valid_name(name)
    peers = [p for p in data["peers"] if p["name"] != name]
    if len(peers) == len(data["peers"]):
        raise ValueError("unknown device")
    data["peers"] = peers
    save(directory, data)

def server_config(data: dict) -> str:
    text = f"[Interface]\nPrivateKey = {data['private_key']}\nAddress = {SERVER_IP}/24\nListenPort = {data['port']}\n"
    for peer in data["peers"]:
        text += f"\n# {peer['name']}\n[Peer]\nPublicKey = {peer['public_key']}\nAllowedIPs = {peer['ip']}/32\n"
    return text

def firewall_config(data: dict) -> str:
    iface = data["interface"]
    return f"""# Dedicated WireGuard gateway rules only; no flush of existing rules.
# Load only on the intended VPS. Existing firewall may further restrict traffic.
table inet taqvpn_filter {{
  chain input {{
    type filter hook input priority -5; policy accept;
    iifname "wg0" drop
  }}
  chain forward {{
    type filter hook forward priority -5; policy accept;
    iifname "wg0" ip daddr {{ {BLOCKED} }} drop
    iifname "wg0" meta nfproto ipv6 drop
    iifname "wg0" oifname "{iface}" ip saddr {NETWORK} ct state {{ new, established, related }} accept
    iifname "wg0" drop
    iifname "{iface}" oifname "wg0" ip daddr {NETWORK} ct state {{ established, related }} accept
    oifname "wg0" drop
  }}
}}
table ip taqvpn_nat {{
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {NETWORK} oifname "{iface}" masquerade
  }}
}}
"""

def render(directory: Path, output: Path) -> None:
    data = load(directory)
    secure_dir(output)
    atomic_write(output / "wg0.conf", server_config(data))
    atomic_write(output / "taqvpn.nft", firewall_config(data))

def client_template(data: dict, name: str) -> str:
    peer = next((p for p in data["peers"] if p["name"] == name), None)
    if peer is None:
        raise ValueError("unknown device")
    return f"""# Keep the private key generated locally by the official WireGuard client.
# Never upload it or share this completed profile.
[Interface]
PrivateKey = <KEEP_DEVICE_PRIVATE_KEY>
Address = {peer['ip']}/32
DNS = 1.1.1.1

[Peer]
PublicKey = {data['public_key']}
Endpoint = {data['endpoint']}:{data['port']}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path.home() / ".local/share/taqvpn")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("--endpoint", required=True)
    p.add_argument("--interface", required=True)
    p.add_argument("--port", type=int, default=51820)
    p = sub.add_parser("add")
    p.add_argument("name")
    p.add_argument("public_key")
    p = sub.add_parser("revoke")
    p.add_argument("name")
    p = sub.add_parser("client")
    p.add_argument("name")
    p = sub.add_parser("render")
    p.add_argument("--output", required=True, type=Path)
    sub.add_parser("list")
    args = parser.parse_args()
    try:
        if args.cmd == "init":
            data = init(args.state, args.endpoint, args.interface, args.port)
            print("Server public key:", data["public_key"])
        elif args.cmd == "add":
            peer = add(args.state, args.name, args.public_key)
            print(f"Added {peer['name']} at {peer['ip']}; render and apply server config.")
        elif args.cmd == "revoke":
            revoke(args.state, args.name)
            print(f"Removed {args.name} from local state. Re-render and apply to live interface to finish revocation.")
        elif args.cmd == "client":
            print(client_template(load(args.state), args.name), end="")
        elif args.cmd == "render":
            render(args.state, args.output)
            print("Configuration files rendered; nothing installed or activated.")
        elif args.cmd == "list":
            data = load(args.state)
            for peer in data["peers"]:
                print(f"{peer['name']}\t{peer['ip']}\t{peer['public_key']}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
