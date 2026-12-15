#!/usr/bin/env bash
# vps-deploy-kit 一键部署脚本
# 用法（在全新 Debian 12/13 VPS 上以 root 运行）：
#   DOMAIN=example.com NODE_TYPE=sydney KOMARI_MODE=both bash install.sh
#   NODE_TYPE: sydney = sing-box VLESS+Reality + Hysteria2
#              xui    = x-ui 面板 + xray VLESS+Reality
#   KOMARI_MODE: server = 只装探针服务端
#                agent  = 只装客户端（需 KOMARI_SERVER + KOMARI_TOKEN）
#                both   = 服务端 + 客户端（自己监控自己）
#                none   = 不装 Komari
# 所有第三方组件从官方原地址拉取，版本锁定为已验证版本。
# 所有密钥在本机现场生成，只保存在本机，不进入任何仓库。
set -euo pipefail

DOMAIN="${DOMAIN:-}"
NODE_TYPE="${NODE_TYPE:-sydney}"
KOMARI_MODE="${KOMARI_MODE:-both}"
KOMARI_SERVER="${KOMARI_SERVER:-}"
KOMARI_TOKEN="${KOMARI_TOKEN:-}"
REALITY_SNI="${REALITY_SNI:-ocsp2.apple.com}"
PANEL_PASSWORD="${PANEL_PASSWORD:-}"

# 锁定版本（已验证组合）
SINGBOX_VERSION="1.14.8"
HYSTERIA_VERSION="2.14.0"
XUI_VERSION="2.9.3"  # 锁定版本：只装此版，不自动升级；升级需手动改版本号并验证
KOMARI_VERSION="1.4.3"

KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
SUMMARY_FILE="/root/deploy-summary.txt"

log() { echo -e "\033[32m[deploy]\033[0m $*"; }
die() { echo -e "\033[31m[deploy] 错误：$*\033[0m" >&2; exit 1; }
rand() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-16}"; }

[[ $EUID -eq 0 ]] || die "请以 root 运行"
[[ -n "$DOMAIN" ]] || die "请提供 DOMAIN=已解析到本机的域名"
case "$NODE_TYPE" in sydney|xui) ;; *) die "NODE_TYPE 只能是 sydney 或 xui";; esac
case "$KOMARI_MODE" in server|agent|both|none) ;; *) die "KOMARI_MODE 只能是 server/agent/both/none";; esac
if [[ "$KOMARI_MODE" == "agent" ]]; then
  [[ -n "$KOMARI_SERVER" && -n "$KOMARI_TOKEN" ]] || die "agent 模式需提供 KOMARI_SERVER 和 KOMARI_TOKEN"
fi

# ---------- 基础检查 ----------
. /etc/os-release
[[ "$ID" == "debian" ]] || die "仅支持 Debian，当前系统：$ID"
log "系统 Debian $VERSION_ID，域名 $DOMAIN，节点类型 $NODE_TYPE，Komari 模式 $KOMARI_MODE"
# 本脚本只面向全新机：已部署过的机器重跑会换掉全部密钥/路径且新配置不生效，直接拒绝
[[ ! -f /etc/traffic-panel/.deployed ]] || die "检测到本机已部署过（/etc/traffic-panel/.deployed），本脚本不支持重跑；如需重装请先重装系统"
case "$(uname -m)" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "不支持的架构：$(uname -m)（仅 x86_64 / arm64）" ;;
esac
# 无 IPv6 的机器：nginx/sing-box 只听 IPv4，避免 bind 失败
if [[ -f /proc/net/if_inet6 ]]; then NGINX_V6="listen [::]:80;"; SING_LISTEN="::"; else NGINX_V6=""; SING_LISTEN="0.0.0.0"; fi

# ---------- 系统准备 ----------
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q curl wget tar unzip jq openssl ca-certificates cron \
  nginx fail2ban nftables python3 socat uuid-runtime logrotate iproute2 procps

PUBLIC_IP="$(curl -4fsSL --max-time 10 https://api.ipify.org || true)"
[[ -n "$PUBLIC_IP" ]] || die "无法获取公网 IP"
DNS_IP="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | head -1 || true)"
if [[ "$DNS_IP" != "$PUBLIC_IP" ]]; then
  die "域名 $DOMAIN 解析到 ${DNS_IP:-空}，本机 IP 是 $PUBLIC_IP，请先把 A 记录指到本机并等待生效"
fi
log "域名解析确认：$DOMAIN -> $PUBLIC_IP"


# Swap 512MB（内存不足时的保险）
if [[ ! -f /swapfile ]]; then
  if fallocate -l 512M /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile; then
    grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo 'vm.swappiness=10' > /etc/sysctl.d/99-swap.conf
    sysctl -q vm.swappiness=10 || true
    log "Swap 512MB 已启用"
  else
    log "警告：Swap 启用失败（容器/低配环境常见），继续部署"
    rm -f /swapfile
  fi
fi

# BBR
cat > /etc/sysctl.d/99-bbr.conf <<'EOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
sysctl -q -p /etc/sysctl.d/99-bbr.conf || true

# fail2ban：SSH + （xui 模式下面板端口）
cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
banaction = nftables-multiport
backend = systemd

[sshd]
enabled = true
port = ssh
EOF
systemctl enable --now fail2ban >/dev/null 2>&1 || true

mkdir -p /etc/traffic-panel /var/www/acme
chmod 700 /etc/traffic-panel
[[ -n "$PANEL_PASSWORD" ]] || PANEL_PASSWORD="$(rand 20)"
PANEL_PATH="/$(rand 24)/"
SUB_PATH="/sub-$(rand 24)"

# 面板密码哈希（scrypt，与面板代码一致）
read -r PANEL_SALT PANEL_HASH < <(PANEL_PASSWORD="$PANEL_PASSWORD" python3 - <<'PYEOF'
import hashlib, os
salt = os.urandom(16)
h = hashlib.scrypt(os.environ["PANEL_PASSWORD"].encode(), salt=salt, n=16384, r=8, p=1)
print(salt.hex(), h.hex())
PYEOF
)

# ---------- 证书（acme.sh 官方） ----------
if [[ ! -d ~/.acme.sh ]]; then
  curl -fsSL https://get.acme.sh | sh >/dev/null 2>&1 || die "acme.sh 安装失败"
fi
CERT_DIR="/etc/nginx/ssl/komari"
mkdir -p "$CERT_DIR"
# 先用临时 nginx 配置提供 ACME 验证目录
cat > /etc/nginx/conf.d/acme-temp.conf <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 200 'ok'; }
}
EOF
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl restart nginx
~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force >/dev/null 2>&1 || true
if [[ -d "$HOME/.acme.sh/${DOMAIN}_ecc" ]]; then
  log "证书已存在，跳过重新申请（避免 Let's Encrypt 重复签发限流）"
else
  ~/.acme.sh/acme.sh --issue -d "$DOMAIN" --webroot /var/www/acme --keylength ec-256 \
    || die "证书申请失败，确认 80 端口公网可达、域名解析已生效"
fi
~/.acme.sh/acme.sh --install-cert -d "$DOMAIN" --ecc \
  --fullchain-file "$CERT_DIR/fullchain.cer" \
  --key-file "$CERT_DIR/private.key" \
  --reloadcmd "systemctl reload nginx; systemctl restart hysteria-server 2>/dev/null || true; systemctl restart x-ui 2>/dev/null || true; systemctl restart traffic-panel 2>/dev/null || true" >/dev/null
rm -f /etc/nginx/conf.d/acme-temp.conf
log "证书已签发并设置自动续期"

# ---------- Komari 服务端 ----------
install_komari_server() {
  local arch="$ARCH"
  curl -fsSL -o /usr/local/bin/komari \
    "https://github.com/komari-monitor/komari/releases/download/${KOMARI_VERSION}/komari-linux-${arch}" \
    || die "Komari 服务端下载失败（官方原地址）"
  chmod +x /usr/local/bin/komari
  mkdir -p /opt/komari
  cat > /etc/systemd/system/komari.service <<'EOF'
[Unit]
Description=Komari Monitor Server
After=network.target
[Service]
WorkingDirectory=/opt/komari
ExecStart=/usr/local/bin/komari server -l 127.0.0.1:25774
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload && systemctl enable --now komari
  log "Komari 服务端 ${KOMARI_VERSION} 已启动（127.0.0.1:25774）"
}

install_komari_agent() {
  local server="$1" token="$2"
  wget -qO- https://raw.githubusercontent.com/komari-monitor/komari-agent/refs/heads/main/install.sh \
    | bash -s -- -e "$server" -t "$token" --disable-web-ssh --disable-auto-update \
    || die "Komari 客户端安装失败"
  log "Komari 客户端已加入 $server"
}

# ---------- 节点：手搓式 sing-box + HY2 ----------
deploy_sydney() {
  local arch="$ARCH"
  # sing-box 官方
  curl -fsSL -o /tmp/sing-box.tar.gz \
    "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${arch}.tar.gz" \
    || die "sing-box 下载失败（官方原地址）"
  tar -xzf /tmp/sing-box.tar.gz -C /tmp
  install -m 755 "/tmp/sing-box-${SINGBOX_VERSION}-linux-${arch}/sing-box" /usr/local/bin/sing-box
  # Hysteria2 官方
  curl -fsSL -o /usr/local/bin/hysteria \
    "https://github.com/apernet/hysteria/releases/download/app/v${HYSTERIA_VERSION}/hysteria-linux-${arch}" \
    || die "Hysteria2 下载失败（官方原地址）"
  chmod +x /usr/local/bin/hysteria

  local uuid reality_keys priv pub short_id clash_secret hy2_pass hy2_obfs hy2_secret
  uuid="$(cat /proc/sys/kernel/random/uuid)"
  reality_keys="$(sing-box generate reality-keypair)"
  priv="$(echo "$reality_keys" | awk '/PrivateKey/{print $2}')"
  pub="$(echo "$reality_keys" | awk '/PublicKey/{print $2}')"
  short_id="$(openssl rand -hex 8)"
  [[ -n "$priv" && -n "$pub" ]] || die "sing-box Reality 密钥生成失败（输出格式变化？）"
  clash_secret="$(rand 32)"; hy2_pass="$(rand 24)"; hy2_obfs="$(rand 24)"; hy2_secret="$(rand 32)"

  mkdir -p /etc/sing-box /etc/hysteria
  # Reality handshake 指向本地 nginx 8443：普通浏览器/探针客户端访问域名 443 时
  # 回落到本地 nginx（探针、流量面板、订阅），与悉尼现机一致；若指向伪装域名，
  # 探针和面板将无法通过域名访问。
  cat > /etc/sing-box/config.json <<EOF
{
  "log": {"level": "info"},
  "dns": {
    "servers": [{"type": "https", "tag": "cloudflare-doh", "server": "1.1.1.1",
                 "tls": {"enabled": true, "server_name": "cloudflare-dns.com", "utls": {"enabled": true, "fingerprint": "chrome"}}}],
    "final": "cloudflare-doh", "strategy": "prefer_ipv4"
  },
  "inbounds": [{
    "type": "vless", "tag": "vless-in", "listen": "$SING_LISTEN", "listen_port": 443,
    "users": [{"uuid": "$uuid", "flow": "xtls-rprx-vision"}],
    "tls": {"enabled": true, "server_name": "$REALITY_SNI",
            "reality": {"enabled": true,
                        "handshake": {"server": "127.0.0.1", "server_port": 8443},
                        "private_key": "$priv", "short_id": ["$short_id"]}}
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": "$clash_secret"}}
}
EOF
  chmod 600 /etc/sing-box/config.json
  cat > /etc/systemd/system/sing-box.service <<'EOF'
[Unit]
Description=sing-box
After=network.target
[Service]
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/hysteria/config.yaml <<EOF
listen: :20000
tls:
  cert: $CERT_DIR/fullchain.cer
  key: $CERT_DIR/private.key
auth:
  type: password
  password: $hy2_pass
obfs:
  type: salamander
  salamander:
    password: $hy2_obfs
masquerade:
  type: string
  string:
    content: "404 Not Found"
    headers:
      content-type: text/plain
    statusCode: 404
ignoreClientBandwidth: true
trafficStats:
  listen: 127.0.0.1:9092
  secret: $hy2_secret
EOF
  chmod 600 /etc/hysteria/config.yaml
  cat > /etc/systemd/system/hysteria-server.service <<'EOF'
[Unit]
Description=Hysteria2
After=network.target
[Service]
ExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  # HY2 端口跳跃 20001-20500 -> 20000
  cat > /usr/local/bin/hy2-porthop.sh <<'EOF'
#!/bin/bash
nft delete table inet hy2_hop 2>/dev/null || true
nft add table inet hy2_hop
nft add chain inet hy2_hop prerouting '{ type nat hook prerouting priority -100; }'
nft add rule inet hy2_hop prerouting udp dport 20001-20500 redirect to :20000
EOF
  chmod +x /usr/local/bin/hy2-porthop.sh
  sed -i 's|ExecStart=/usr/local/bin/hysteria|ExecStartPre=-/usr/local/bin/hy2-porthop.sh\nExecStart=/usr/local/bin/hysteria|' \
    /etc/systemd/system/hysteria-server.service

  # 节点链接与订阅
  local vless_link hy2_link
  vless_link="vless://${uuid}@${DOMAIN}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${REALITY_SNI}&fp=safari&pbk=${pub}&sid=${short_id}&type=tcp#VLESS-Reality"
  hy2_link="hysteria2://${hy2_pass}@${DOMAIN}:20000?obfs=salamander&obfs-password=${hy2_obfs}&sni=${DOMAIN}&mport=20000-20500#Hysteria2"
  mkdir -p /var/www/sub
  printf '%s\n%s\n' "$vless_link" "$hy2_link" | base64 -w0 > "/var/www/sub${SUB_PATH}"
  chown root:www-data "/var/www/sub${SUB_PATH}" 2>/dev/null || true
  chmod 640 "/var/www/sub${SUB_PATH}"; chmod 750 /var/www/sub
  chgrp www-data /var/www/sub 2>/dev/null || true

  # 面板配置
  cat > /etc/traffic-panel/config.json <<EOF
{"clash_secret": "$clash_secret", "hy2_secret": "$hy2_secret",
 "panel_path": "$PANEL_PATH", "own_ips": ["$PUBLIC_IP"],
 "panel_user": "admin", "panel_salt": "$PANEL_SALT", "panel_hash": "$PANEL_HASH",
 "vless_link": "$vless_link", "hy2_link": "$hy2_link",
 "sub_url": "https://${DOMAIN}${SUB_PATH}"}
EOF
  chmod 600 /etc/traffic-panel/config.json
  sed "s/__DOMAIN__/${DOMAIN}/g" "$KIT_DIR/panel/traffic-panel-sydney.py" > /usr/local/bin/traffic-panel.py
  cp "$KIT_DIR/panel/sni-sniffer.py" /usr/local/bin/sni-sniffer.py
  cp "$KIT_DIR/panel/qrcodegen.py" /usr/local/bin/qrcodegen.py
  install_panel_service
  cat > /etc/systemd/system/sni-sniffer.service <<'EOF'
[Unit]
Description=SNI sniffer for traffic panel
After=network.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/sni-sniffer.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF

  # nginx：80 ACME+跳转，8443 本地 TLS（探针/面板/订阅），443 由 sing-box 占用
  write_nginx_sydney
  systemctl daemon-reload
  systemctl enable --now sing-box hysteria-server sni-sniffer traffic-panel nginx
  systemctl reload nginx || systemctl restart nginx
  systemctl restart fail2ban || true
  {
    echo "VLESS 链接: $vless_link"
    echo "HY2 链接: $hy2_link"
    echo "订阅地址: https://${DOMAIN}${SUB_PATH}"
    echo "流量面板: https://${DOMAIN}${PANEL_PATH}  账号 admin  密码 $PANEL_PASSWORD"
  } >> "$SUMMARY_FILE"
  log "手搓式节点部署完成"
}

write_nginx_sydney() {
  cat > /etc/nginx/conf.d/komari.conf <<EOF
server {
    listen 80;
    $NGINX_V6
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 301 https://\$host\$request_uri; }
}
server {
    listen 127.0.0.1:8443 ssl;
    server_name $DOMAIN;
    ssl_certificate $CERT_DIR/fullchain.cer;
    ssl_certificate_key $CERT_DIR/private.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    location = $SUB_PATH { alias /var/www/sub$SUB_PATH; default_type text/plain; }
    location $PANEL_PATH {
        proxy_pass http://127.0.0.1:9091/;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }
    location / {
        proxy_pass http://127.0.0.1:25774;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
EOF
  sed -i 's/^# server_tokens off;/server_tokens off;/' /etc/nginx/nginx.conf || true
  nginx -t
}

install_panel_service() {
  cat > /etc/systemd/system/traffic-panel.service <<'EOF'
[Unit]
Description=Traffic panel
After=network.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/traffic-panel.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
}

# ---------- 节点：x-ui面板式 ----------
deploy_xui() {
  local arch="$ARCH"
  curl -fsSL -o /tmp/x-ui.tar.gz \
    "https://github.com/MHSanaei/3x-ui/releases/download/v${XUI_VERSION}/x-ui-linux-${arch}.tar.gz" \
    || die "x-ui 下载失败（官方原地址）"
  tar -xzf /tmp/x-ui.tar.gz -C /usr/local/
  chmod +x /usr/local/x-ui/x-ui /usr/local/x-ui/bin/xray-linux-* 2>/dev/null || true
  cp /usr/local/x-ui/x-ui.service.debian /etc/systemd/system/x-ui.service 2>/dev/null || true
  local xui_port xui_user xui_pass xui_path
  xui_port=$((RANDOM % 20000 + 20000)); xui_user="$(rand 10)"; xui_pass="$(rand 20)"; xui_path="/$(rand 18)/"
  # 先把凭据落盘，中途失败也不丢
  echo "x-ui 面板（版本 ${XUI_VERSION}，已锁定不自动升级）: https://${DOMAIN}:${xui_port}${xui_path}  账号 $xui_user  密码 $xui_pass" >> "$SUMMARY_FILE"
  systemctl daemon-reload && systemctl enable --now x-ui
  # 等 DB 初始化后设置端口/路径/账号/证书，失败必须报错，不能静默留默认凭据暴露公网
  local ok=""
  for i in $(seq 1 15); do
    if /usr/local/x-ui/x-ui setting -port "$xui_port" -webBasePath "$xui_path" \
        -username "$xui_user" -password "$xui_pass" >/dev/null 2>&1; then ok=1; break; fi
    sleep 1
  done
  [[ -n "$ok" ]] || die "x-ui 面板设置失败（端口/路径/账号未生效），请查 journalctl -u x-ui，不要用默认凭据暴露公网"
  /usr/local/x-ui/x-ui cert -webCert "$CERT_DIR/fullchain.cer" -webCertKey "$CERT_DIR/private.key" >/dev/null 2>&1 \
    || die "x-ui 证书设置失败，请查 journalctl -u x-ui"
  systemctl restart x-ui

  # fail2ban 面板防爆破
  cat > /etc/fail2ban/filter.d/x-ui-panel.conf <<'EOF'
[Definition]
failregex = http: TLS handshake error from <HOST>:\d+
            Invalid username or password.*<HOST>
            [Ll]ogin failed.*<HOST>
ignoreregex =
EOF
  cat > /etc/fail2ban/jail.d/x-ui-panel.conf <<EOF
[x-ui-panel]
enabled = true
backend = systemd
journalmatch = _SYSTEMD_UNIT=x-ui.service
filter = x-ui-panel
port = $xui_port,2096
banaction = nftables-multiport
maxretry = 5
findtime = 10m
bantime = 1h
EOF
  systemctl restart fail2ban || true

  # 流量面板（x-ui 版，直接 HTTPS 随机端口+随机路径）
  local panel_port=$((RANDOM % 20000 + 20000))
  while [[ "$panel_port" == "$xui_port" ]]; do
    panel_port=$((RANDOM % 20000 + 20000))
  done
  cat > /etc/traffic-panel/config.json <<EOF
{"panel_port": $panel_port, "panel_path": "$PANEL_PATH", "own_ips": ["$PUBLIC_IP"],
 "panel_domain": "$DOMAIN",
 "cert_file": "$CERT_DIR/fullchain.cer", "key_file": "$CERT_DIR/private.key",
 "panel_user": "admin", "panel_salt": "$PANEL_SALT", "panel_hash": "$PANEL_HASH"}
EOF
  chmod 600 /etc/traffic-panel/config.json
  cp "$KIT_DIR/panel/traffic-panel-xui.py" /usr/local/bin/traffic-panel.py
  cp "$KIT_DIR/panel/qrcodegen.py" /usr/local/bin/qrcodegen.py
  install_panel_service
  # nginx 只做探针反代（如装服务端）与 ACME
  write_nginx_probe_only
  systemctl daemon-reload
  systemctl enable --now traffic-panel nginx
  systemctl reload nginx || systemctl restart nginx
  # 自动创建 VLESS+Reality 入站（443）+ 客户端 + 订阅（2096），无需手动建节点
  local client_uuid sub_id reality_keys priv pub short_id reality_target
  client_uuid="$(cat /proc/sys/kernel/random/uuid)"
  sub_id="$(rand 16)"
  reality_keys="$(/usr/local/x-ui/bin/xray-linux-${arch} x25519)"
  priv="$(echo "$reality_keys" | awk -F': ' '/PrivateKey/{print $2}')"
  pub="$(echo "$reality_keys" | awk -F': ' '/PublicKey/{print $2}')"
  short_id="$(openssl rand -hex 8)"
  [[ -n "$priv" && -n "$pub" ]] || die "xray Reality 密钥生成失败（输出格式变化？）"
  # 装了探针服务端时 Reality 回落到本地探针；否则回落到伪装域名
  if [[ "$KOMARI_MODE" == "server" || "$KOMARI_MODE" == "both" ]]; then
    reality_target="127.0.0.1:8443"
  else
    reality_target="${REALITY_SNI}:443"
  fi
  # xray 访问日志：流量面板的热门网站/行为记录靠它，x-ui 默认关闭（access=none），
  # 必须在模板里打开并配好轮转，与马来西亚现机一致。
  mkdir -p /var/log/xray && chmod 750 /var/log/xray
  cat > /etc/logrotate.d/xray-access <<'EOF'
/var/log/xray/access.log {
    daily
    size 5M
    rotate 2
    copytruncate
    missingok
    notifempty
}
EOF
  systemctl stop x-ui
  trap 'systemctl start x-ui >/dev/null 2>&1 || true' EXIT
  CLIENT_UUID="$client_uuid" SUB_ID="$sub_id" PRIV="$priv" PUB="$pub" \
  SHORT_ID="$short_id" SNI="$REALITY_SNI" TARGET="$reality_target" \
  CERT="$CERT_DIR/fullchain.cer" KEY="$CERT_DIR/private.key" python3 - <<'PYEOF2'
import json, os, sqlite3, time
e = os.environ
now_ms = int(time.time() * 1000)
settings = {
    "clients": [{
        "id": e["CLIENT_UUID"], "flow": "xtls-rprx-vision", "email": "user1",
        "limitIp": 0, "totalGB": 0, "expiryTime": 0, "enable": True,
        "tgId": "", "subId": e["SUB_ID"], "comment": "", "reset": 0,
        "created_at": now_ms, "updated_at": now_ms}],
    "decryption": "none", "encryption": "none"}
stream = {
    "network": "tcp", "security": "reality", "externalProxy": [],
    "realitySettings": {
        "show": False, "xver": 0, "target": e["TARGET"],
        "serverNames": [e["SNI"]], "privateKey": e["PRIV"],
        "minClientVer": "", "maxClientVer": "", "maxTimediff": 0,
        "shortIds": [e["SHORT_ID"]], "mldsa65Seed": "",
        "settings": {"publicKey": e["PUB"], "fingerprint": "safari",
                     "serverName": "", "spiderX": "/", "mldsa65Verify": ""}},
    "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}}}
sniffing = {"enabled": True, "destOverride": ["http", "tls", "quic"],
            "metadataOnly": False, "routeOnly": False}
con = sqlite3.connect("/etc/x-ui/x-ui.db")
con.execute(
    "INSERT INTO inbounds (user_id, up, down, total, all_time, remark, enable, "
    "expiry_time, traffic_reset, last_traffic_reset_time, listen, port, protocol, "
    "settings, stream_settings, tag, sniffing) "
    "VALUES (1, 0, 0, 0, 0, 'VLESS-Reality', 1, 0, 'never', 0, '', 443, 'vless', ?, ?, 'inbound-443', ?)",
    (json.dumps(settings), json.dumps(stream), json.dumps(sniffing)))
for k, v in [("subEnable", "true"), ("subPort", "2096"), ("subPath", "/sub/"),
             ("subCertFile", e["CERT"]), ("subKeyFile", e["KEY"])]:
    con.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
# 打开 xray 访问日志（面板热门网站/行为记录的数据源）。
# 已有模板就只改 log.access；没有就写入 x-ui 2.9.3 官方默认模板再改，
# 避免只写 log 一项把 api/stats/routing 弄丢。
row = con.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()
if row and row[0]:
    template = json.loads(row[0])
else:
    template = {
        "log": {"access": "none", "dnsLog": False, "error": "",
                "loglevel": "warning", "maskAddress": ""},
        "api": {"tag": "api",
                "services": ["HandlerService", "LoggerService", "StatsService"]},
        "inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789,
                      "protocol": "tunnel", "settings": {"address": "127.0.0.1"}}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom",
             "settings": {"domainStrategy": "AsIs", "redirect": "", "noises": []}},
            {"tag": "blocked", "protocol": "blackhole", "settings": {}}],
        "policy": {"levels": {"0": {"statsUserDownlink": True,
                                    "statsUserUplink": True}},
                   "system": {"statsInboundDownlink": True,
                              "statsInboundUplink": True,
                              "statsOutboundDownlink": False,
                              "statsOutboundUplink": False}},
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
            {"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]},
            {"type": "field", "outboundTag": "blocked",
             "protocol": ["bittorrent"]}]},
        "stats": {},
        "metrics": {"tag": "metrics_out", "listen": "127.0.0.1:11111"}}
template.setdefault("log", {})["access"] = "/var/log/xray/access.log"
con.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(template),))
con.commit(); con.close()
print("inbound created")
PYEOF2
  trap - EXIT
  systemctl start x-ui
  sleep 3
  local vless_link="vless://${client_uuid}@${DOMAIN}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${REALITY_SNI}&fp=safari&pbk=${pub}&sid=${short_id}&type=tcp#VLESS-Reality"
  {
    echo "流量面板: https://${DOMAIN}:${panel_port}${PANEL_PATH}  账号 admin  密码 $PANEL_PASSWORD"
    echo "VLESS 链接: $vless_link"
    echo "订阅地址: https://${DOMAIN}:2096/sub/${sub_id}"
  } >> "$SUMMARY_FILE"
  log "x-ui面板式节点部署完成（入站与订阅已自动创建）"
}

write_nginx_probe_only() {
  cat > /etc/nginx/conf.d/komari.conf <<EOF
server {
    listen 80;
    $NGINX_V6
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 301 https://\$host\$request_uri; }
}
server {
    listen 127.0.0.1:8443 ssl;
    server_name $DOMAIN;
    ssl_certificate $CERT_DIR/fullchain.cer;
    ssl_certificate_key $CERT_DIR/private.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass http://127.0.0.1:25774;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
EOF
  # 443 留给 xray 入站；探针在本地 8443，普通浏览器访问域名时经 Reality 回落到这里
  nginx -t
}

# ---------- 主流程 ----------
: > "$SUMMARY_FILE"; chmod 600 "$SUMMARY_FILE"
echo "域名: $DOMAIN  节点类型: $NODE_TYPE  Komari: $KOMARI_MODE  时间: $(date '+%F %T')" >> "$SUMMARY_FILE"
echo "流量面板路径: $PANEL_PATH  账号 admin  密码 $PANEL_PASSWORD" >> "$SUMMARY_FILE"

case "$KOMARI_MODE" in
  server|both)
    install_komari_server
    echo "Komari 探针: https://${DOMAIN}（管理员账号见 journalctl -u komari 首次启动日志）" >> "$SUMMARY_FILE"
    ;;
esac

if [[ "$NODE_TYPE" == "sydney" ]]; then deploy_sydney; else deploy_xui; fi

case "$KOMARI_MODE" in
  agent) install_komari_agent "$KOMARI_SERVER" "$KOMARI_TOKEN" ;;
  both)
    # 自动为本机在探针里创建节点并安装客户端，自己监控自己，无需手动生成令牌
    log "both 模式：自动创建本机节点并安装 Komari 客户端"
    for i in $(seq 1 30); do
      [[ -f /opt/komari/data/komari.db ]] && break
      sleep 1
    done
    [[ -f /opt/komari/data/komari.db ]] || die "Komari 数据库未生成，无法自动创建节点"
    SELF_TOKEN="$(rand 24)"
    systemctl stop komari
    trap 'systemctl start komari >/dev/null 2>&1 || true' EXIT
    SELF_TOKEN="$SELF_TOKEN" python3 - <<'PYEOF2'
import os, sqlite3, uuid, datetime
con = sqlite3.connect("/opt/komari/data/komari.db")
now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
con.execute(
    "INSERT INTO clients (uuid, token, name, weight, price, billing_cycle, currency, hidden, created_at, updated_at) "
    "VALUES (?, ?, ?, 0, 0, 0, 'CNY', 0, ?, ?)",
    (str(uuid.uuid4()), os.environ["SELF_TOKEN"], os.uname().nodename, now, now))
con.commit(); con.close()
PYEOF2
    trap - EXIT
    systemctl start komari
    sleep 2
    install_komari_agent "https://${DOMAIN}" "$SELF_TOKEN"
    echo "Komari 探针: https://${DOMAIN}（本机已自动加入为节点，管理员账号见 journalctl -u komari 首次启动日志）" >> "$SUMMARY_FILE"
    ;;
esac

# ---------- 部署后验证（假成功比失败更危险） ----------
verify() { # $1=说明 $2=命令...
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then log "验证通过：$desc"; else die "验证失败：$desc（查 journalctl 对应服务；凭据已保存在 $SUMMARY_FILE）"; fi
}
sleep 2
verify "443 端口监听" bash -c 'ss -tln | grep -q ":443 "'
if [[ "$NODE_TYPE" == "sydney" ]]; then
  verify "sing-box 配置" sing-box check -c /etc/sing-box/config.json
  verify "流量面板（经 nginx 8443）" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443${PANEL_PATH} | grep -qE '200|302'"
  verify "订阅（经 nginx 8443）" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443${SUB_PATH} | grep -q 200"
else
  verify "x-ui 服务" systemctl is-active x-ui
  verify "订阅端口 2096" bash -c 'ss -tln | grep -q ":2096 "'
fi
case "$KOMARI_MODE" in
  server|both) verify "Komari 探针（经 nginx 8443）" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/ | grep -qE '200|302'" ;;
esac
touch /etc/traffic-panel/.deployed
log "部署完成，汇总保存在 $SUMMARY_FILE（权限 600，含密码，请妥善保存后删除）"
cat "$SUMMARY_FILE"
