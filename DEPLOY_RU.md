# TaqVPN: первый запуск закрытой бесплатной beta

**Текущий статус:** код и локальные тесты готовы. VPS, домен, внешний сайт и живой VPN ещё не запущены. Не выкладывать реальные конфиги, SQLite или ключи в GitHub.

## 1. Выбрать отдельный VPS

Ubuntu 24.04 LTS, публичный IPv4, root/sudo-доступ, доступная консоль восстановления. Начать с десяти одобренных устройств. Объём трафика, стоимость исходящего трафика и допустимость VPN надо уточнить у хостера. Для публичной HTTPS-регистрации понадобится DNS-имя, указывающее на VPS. Не покупайте сервер или домен, пока бюджет не согласован.

На облачной панели ограничьте SSH своим IP, разрешите 51820/UDP (WireGuard), 80/TCP и 443/TCP (Caddy HTTPS); не открывайте 8080. Укажите реальный сетевой интерфейс из `ip route show default`. Перед изменениями убедитесь, что подсеть 10.77.0.0/24 не конфликтует с сетями VPS и клиентов. Сохраните работающую SSH-сессию и доступ к консоли. Не отключайте имеющийся firewall.

## 2. Установить файлы (только на выбранном VPS)

В распакованной папке проекта:

    sudo apt update
    sudo apt install wireguard-tools nftables python3 caddy
    sudo groupadd --system taqvpn
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin -g taqvpn taqvpn-admin
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin -g taqvpn taqvpn-portal
    sudo install -d -m 0755 /opt/taqvpn
    sudo install -m 0644 vpnctl.py portal.py /opt/taqvpn/
    sudo install -d -m 0700 -o taqvpn-admin -g taqvpn /var/lib/taqvpn-admin
    sudo install -d -m 2770 -o taqvpn-admin -g taqvpn /var/lib/taqvpn-portal

Команды предполагают новый сервер, где таких пользователей/каталогов ещё нет. Пользователь портала не имеет доступа к приватному состоянию WireGuard. Администратор работает без root; только применение сетевой конфигурации требует sudo.

Для удобства в текущей Bash-сессии:

    vp() { sudo -u taqvpn-admin python3 /opt/taqvpn/vpnctl.py --state /var/lib/taqvpn-admin/state "$@"; }
    po() { sudo -u taqvpn-admin python3 /opt/taqvpn/portal.py --state /var/lib/taqvpn-admin/state --db /var/lib/taqvpn-portal/beta.db "$@"; }

Замените `vpn.example.com` и `eth0` своими фактическими значениями:

    vp init --endpoint vpn.example.com --interface eth0
    vp render --output /var/lib/taqvpn-admin/output
    po list

Ключ сервера генерируется официальной командой wg, сохраняется с правами 600. Никогда не отправлять state.json, wg0.conf или содержимое private key. Не использовать одновременно ручное редактирование конфигов и vpnctl. Выполнять административные команды по одной.

## 3. Firewall и шлюз WireGuard

Комплект правил запрещает туннельным клиентам прямой доступ к серверу, другим peer, частным и link-local сетям (включая общую облачную metadata-подсеть) и IPv6-форвардинг. Разрешает IPv4-трафик из туннельной подсети только через указанный наружный интерфейс и связанные входящие ответы. Это дополнительные правила, которые не очищают существующий firewall. Проверьте, что остальные правила не разрешают нежелательный доступ и не блокируют нужный трафик.

    sudo install -m 0600 /var/lib/taqvpn-admin/output/wg0.conf /etc/wireguard/wg0.conf
    sudo install -m 0600 /var/lib/taqvpn-admin/output/taqvpn.nft /etc/wireguard/taqvpn.nft
    sudo nft -c -f /etc/wireguard/taqvpn.nft
    sudo install -m 0644 taqvpn-firewall.service.example /etc/systemd/system/taqvpn-firewall.service
    sudo install -d /etc/systemd/system/wg-quick@wg0.service.d
    printf '[Unit]\nRequires=taqvpn-firewall.service\nAfter=taqvpn-firewall.service\n' | sudo tee /etc/systemd/system/wg-quick@wg0.service.d/taqvpn.conf
    sudo systemctl daemon-reload
    sudo systemctl enable --now taqvpn-firewall.service

Только после проверки правил:

    printf 'net.ipv4.ip_forward = 1\n' | sudo tee /etc/sysctl.d/70-taqvpn-forward.conf
    sudo sysctl -p /etc/sysctl.d/70-taqvpn-forward.conf
    sudo systemctl enable --now wg-quick@wg0
    sudo wg show wg0
    sudo nft list table inet taqvpn_filter

Если уже есть wg0 либо таблицы taqvpn_filter / taqvpn_nat, остановитесь и разберитесь с существующими правилами. Не перезапускайте firewall, пока wg0 активен. При наличии UFW или других систем firewall требуется отдельная проверка совместимости; не отключайте их ради запуска.

## 4. Публичная регистрация

    sudo install -m 0644 taqvpn-portal.service.example /etc/systemd/system/taqvpn-portal.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now taqvpn-portal
    curl -f http://127.0.0.1:8080/health

Отредактируйте отдельную копию Caddyfile.example: фактический домен, DNS A-запись на VPS. На новом VPS без других сайтов можно установить её в /etc/caddy/Caddyfile после проверки; если Caddy уже обслуживает сайты, добавьте новый блок, не затирайте файл. Обязательно сохраните заголовок `header_up X-Real-IP {remote_host}`, чтобы приложение знало настоящий IP через локальный прокси.

    sudo caddy validate --config /etc/caddy/Caddyfile
    sudo systemctl reload caddy

Проверьте HTTPS с другого устройства; не публикуйте ссылку до проверки TLS и firewall. Портал не требует email и не собирает пароль: посетитель получает случайный приватный токен запроса. Публичный ключ не является секретом; приватный ключ должен остаться в WireGuard на устройстве.

## 5. Одобрение и отзыв

На устройстве установите официальный [WireGuard](https://www.wireguard.com/install/). Создайте новый туннель, скопируйте только public key и отправьте заявку через портал. Сохраните показанный токен.

    po list
    po approve 1
    vp render --output /var/lib/taqvpn-admin/output
    sudo install -m 0600 /var/lib/taqvpn-admin/output/wg0.conf /etc/wireguard/wg0.conf
    sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'
    sudo wg show wg0 peers
    po activate 1 --confirm-live-sync

Проверяйте соответствующий public key в `wg show wg0 peers` **до** команды activate. Номер 1 замените на реальный ID заявки. Клиент проверяет статус по токену и вводит выданный адрес, DNS, серверный public key, endpoint, AllowedIPs, Keepalive в официальный WireGuard-клиент, **не заменяя собственный private key**.

Отзыв (до подтверждения последней команды доступ не считается отозванным):

    po revoke 1
    vp render --output /var/lib/taqvpn-admin/output
    sudo install -m 0600 /var/lib/taqvpn-admin/output/wg0.conf /etc/wireguard/wg0.conf
    sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'
    sudo wg show wg0 peers
    po finish-revoke 1 --confirm-live-sync

Проверьте отсутствие отозванного ключа перед finish-revoke. Команда `po reject ID` отклоняет ещё не принятые заявки. Если операция sync закончилась ошибкой, не подтверждайте активацию/отзыв, исправьте ошибку либо безопасно остановите туннель до исправления. Не выдавайте новым устройствам адреса, ранее использовавшиеся отозванными устройствами, пока отзыв реально не применён.

## 6. Проверки перед приглашением других пользователей

* Одобрить только собственный телефон, проверить handshake и transfer counters через `sudo wg show wg0`.
* Включить VPN на мобильной сети и проверить внешний IPv4: он должен быть VPS. Проверить сайты/IP и утечки DNS/IPv6; IPv6 не поддерживается в beta. При утечке не публиковать сервис; проверить поддержку блокирования обхода в клиенте и настройки маршрутов.
* Проверить невозможность доступа из VPN к metadata, частным адресам, другим peer и сервисам VPS. Проверить, что обычное управление VPS не нарушено.
* Отозвать тестовый ключ, убедиться, что соединение больше не устанавливается. Проверить перезагрузку VPS и повторный запуск; если firewall не загрузился, туннель не должен стартовать.
* Открывать доступ знакомым/small beta, ознакомиться с правилами хостера, подготовить правила допустимого использования, политику хранения данных и разумные лимиты трафика. Ограничение количества зарегистрированных устройств не является ограничением скорости или расходов.
* Если срочно надо отключить beta, сначала `sudo systemctl stop wg-quick@wg0`, затем остановить портал и firewall. Не отключайте правила при живом туннеле.

Ни один сетевой шаг не был выполнен на вашем компьютере. Этот документ — инструкция для отдельного VPS после согласования.
