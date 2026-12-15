#!/usr/bin/env python3
"""Unified live connection panel for bgma (Evoxt Malaysia, stdlib only).

Same look and modules as the Sydney panel, adapted to this box:
  - x-ui sqlite DB (read-only): VLESS+Reality node, client traffic,
    node link + subscription generated on-server
  - `ss -tiep`          : live TCP flows (VLESS inbound on 443, xray
                          egress, system flows; kill via `ss -K`).
                          Visited domains come from xray's access log
                          (/var/log/xray/access.log, enabled 2026-12-12,
                          logrotate 10M x3).
  - fail2ban-client     : SSH jail status / banned IPs
Geolocation of remote IPs comes from ip-api.com (batched, cached;
only the IPs of connections are sent). Serves HTTPS directly on a
random port + random path with the existing Let's Encrypt cert.
Secrets live in /etc/traffic-panel/config.json."""
import concurrent.futures
import csv
import datetime
import io
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
import zlib
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from qrcodegen import QrCode
    _QR_OK = True
except Exception:
    QrCode = None
    _QR_OK = False

def _default_iface():
    """Default-route interface (eth0 on current fleet, ens3/enp* elsewhere)."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    return parts[0]
    except Exception:
        pass
    return "eth0"


IFACE = _default_iface()
GEO_URL = "http://ip-api.com/batch"
XUI_DB = "/etc/x-ui/x-ui.db"
XRAY_ACCESS_LOG = "/var/log/xray/access.log"

with open("/etc/traffic-panel/config.json") as f:
    SECRETS = json.load(f)
PORT = int(SECRETS.get("panel_port", 39091))
PANEL_PATH = SECRETS.get("panel_path", "/panel/")
PANEL_DOMAIN = SECRETS.get("panel_domain", "")
CERT_FILE = SECRETS.get("cert_file", "")
KEY_FILE = SECRETS.get("key_file", "")
PANEL_USER = SECRETS.get("panel_user", "admin")
PANEL_SALT = bytes.fromhex(SECRETS["panel_salt"])
PANEL_HASH = bytes.fromhex(SECRETS["panel_hash"])

SESSION_TTL = 12 * 3600
sessions = {}   # token -> expires_at
SESSIONS_FILE = "/etc/traffic-panel/sessions.json"


def load_sessions():
    global sessions
    try:
        with open(SESSIONS_FILE) as f:
            data = json.load(f)
        now = time.time()
        sessions = {t: e for t, e in data.items()
                    if isinstance(e, (int, float)) and e > now}
    except Exception:
        sessions = {}


def save_sessions():
    try:
        now = time.time()
        data = {t: e for t, e in sessions.items() if e > now}
        tmp = SESSIONS_FILE + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, SESSIONS_FILE)
    except Exception:
        pass
captchas = {}   # id -> (answer, expires_at)
failures = {}   # ip -> [count, locked_until]

# ---------- PWA icon (pure-python PNG, stdlib only) ----------
def _png_chunk(ctype, data):
    chunk = ctype + data
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)


def make_icon(size):
    """Dark square with a green/orange traffic chart, for home-screen icons."""
    bg = (17, 24, 39)
    w = max(4, size // 28)
    pixels = [[bg for _ in range(size)] for _ in range(size)]

    def dot(cx, cy, color, r):
        for y in range(max(0, cy - r), min(size, cy + r + 1)):
            for x in range(max(0, cx - r), min(size, cx + r + 1)):
                if (x - cx) ** 2 + (y - cy) ** 2 <= r * r:
                    pixels[y][x] = color

    def polyline(points, color):
        for (x0, y0), (x1, y1) in zip(points, points[1:]):
            steps = max(abs(x1 - x0), abs(y1 - y0), 1)
            for i in range(steps + 1):
                x = x0 + (x1 - x0) * i // steps
                y = y0 + (y1 - y0) * i // steps
                dot(x, y, color, w)

    m = size // 8
    up = [(m, size * 2 // 3), (size // 3, size * 3 // 4),
          (size * 2 // 3, size // 2), (size - m, size * 5 // 8)]
    down = [(m, size * 3 // 4), (size // 3, size // 2),
            (size * 2 // 3, size * 5 // 8), (size - m, size // 3)]
    polyline(up, (251, 146, 60))
    polyline(down, (74, 222, 128))
    raw = b"".join(b"\x00" + b"".join(bytes(p) for p in row) for row in pixels)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(raw)) + _png_chunk(b"IEND", b""))


ICONS = {192: make_icon(192), 512: make_icon(512)}

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录 · 连接总览</title>
<script>try{document.documentElement.setAttribute('data-theme',localStorage.getItem('panel-theme')||'dark')}catch(e){}</script>
<link rel="manifest" href="manifest.json">
<meta name="theme-color" content="#0f1115">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="apple-touch-icon" href="icon-192.png">
<style>
:root{--bg:#0f1115;--fg:#e8eaed;--card:#171a21;--border:#262b35;--muted:#9aa3b2;--detail:#12151c;--down:#34d399;--up:#fb923c;--input:#12151c;--err:#f87171;--accent:#5b8cff;--ring:rgba(91,140,255,.25);--shadow:0 1px 2px rgba(0,0,0,.28),0 16px 40px rgba(0,0,0,.22)}
[data-theme="light"]{--bg:#f6f7f9;--fg:#1a1d23;--card:#ffffff;--border:#e5e8ee;--muted:#6b7280;--detail:#f0f2f5;--down:#059669;--up:#ea580c;--input:#ffffff;--err:#dc2626;--accent:#2563eb;--ring:rgba(37,99,235,.18);--shadow:0 1px 2px rgba(16,24,40,.05),0 16px 40px rgba(16,24,40,.08)}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:20px;display:flex;min-height:100vh;align-items:center;justify-content:center;-webkit-font-smoothing:antialiased}
.box{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:32px;width:340px;max-width:100%;box-shadow:var(--shadow)}
h1{font-size:19px;font-weight:650;letter-spacing:-.01em;margin:0 0 8px}
.theme{position:fixed;top:16px;right:16px;width:auto;margin:0;background:transparent;color:var(--fg);border:1px solid var(--border);border-radius:8px;padding:7px 12px;font-size:13px;cursor:pointer;font-family:inherit}
label{display:block;color:var(--muted);font-size:13px;margin:16px 0 6px}
input{width:100%;background:var(--input);border:1px solid var(--border);color:var(--fg);border-radius:10px;padding:11px 12px;font-size:15px;font-family:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--ring)}
button{width:100%;margin-top:22px;background:var(--accent);color:#fff;border:none;border-radius:10px;padding:12px;font-size:15px;font-weight:600;cursor:pointer;font-family:inherit}
button:hover{opacity:.9}
button:disabled{opacity:.5;cursor:default}
.cap{display:flex;gap:8px;align-items:center}
.cap span{flex:1;background:var(--detail);border:1px solid var(--border);border-radius:10px;padding:11px;font-size:16px;text-align:center;letter-spacing:1px}
.cap a{color:var(--accent);font-size:13px;cursor:pointer;white-space:nowrap}
.err{color:var(--err);font-size:13px;min-height:18px;margin-top:12px}
</style>
</head>
<body>
<button class="theme" id="themeBtn" onclick="toggleTheme()">浅色模式</button>
<div class="box">
<h1>连接总览 · 登录</h1>
<label>账号</label>
<input id="user" autocomplete="username" placeholder="admin">
<label>密码</label>
<input id="pass" type="password" autocomplete="current-password" placeholder="密码">
<label>人机验证</label>
<div class="cap"><span id="q">加载中…</span><a onclick="loadCap()">换一题</a></div>
<input id="cap" inputmode="numeric" placeholder="输入计算结果" style="margin-top:8px">
<button id="btn" onclick="login()">登录</button>
<div class="err" id="err"></div>
</div>
<script>
let capId='';
async function loadCap(){
  const d=await (await fetch('api/captcha')).json();
  capId=d.id; document.getElementById('q').textContent=d.question+' = ?';
}
async function login(){
  const btn=document.getElementById('btn'); btn.disabled=true;
  document.getElementById('err').textContent='';
  const r=await fetch('api/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:document.getElementById('user').value,
      password:document.getElementById('pass').value,
      captcha_id:capId, captcha_answer:document.getElementById('cap').value})});
  const d=await r.json();
  if(d.ok){ location.reload(); }
  else{
    document.getElementById('err').textContent=d.detail||'登录失败';
    document.getElementById('cap').value='';
    loadCap();
  }
  btn.disabled=false;
}
document.getElementById('pass').addEventListener('keydown',e=>{if(e.key==='Enter')login();});
document.getElementById('cap').addEventListener('keydown',e=>{if(e.key==='Enter')login();});
function applyTheme(t){
  document.documentElement.setAttribute('data-theme',t);
  try{localStorage.setItem('panel-theme',t);}catch(e){}
  const b=document.getElementById('themeBtn');
  if(b) b.textContent = t==='light' ? '深色模式' : '浅色模式';
}
function toggleTheme(){
  const cur=document.documentElement.getAttribute('data-theme')||'dark';
  applyTheme(cur==='light'?'dark':'light');
}
applyTheme(document.documentElement.getAttribute('data-theme')||'dark');
loadCap();
</script>
</body>
</html>
"""

PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>连接总览</title>
<script>try{document.documentElement.setAttribute('data-theme',localStorage.getItem('panel-theme')||'dark')}catch(e){}</script>
<link rel="manifest" href="manifest.json">
<meta name="theme-color" content="#0f1115">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="apple-touch-icon" href="icon-192.png">
<style>
:root{--bg:#0f1115;--fg:#e8eaed;--card:#171a21;--border:#262b35;--muted:#9aa3b2;--detail:#12151c;--down:#34d399;--up:#fb923c;--input:#12151c;--err:#f87171;--warn:#f59e0b;--shadow:0 1px 2px rgba(0,0,0,.28),0 10px 30px rgba(0,0,0,.16);--hover:#1d212b;--accent:#5b8cff;--ring:rgba(91,140,255,.25);--danger:#f87171;--danger-bg:rgba(248,113,113,.12);--danger-border:rgba(248,113,113,.28)}
[data-theme="light"]{--bg:#f6f7f9;--fg:#1a1d23;--card:#ffffff;--border:#e5e8ee;--muted:#6b7280;--detail:#f0f2f5;--down:#059669;--up:#ea580c;--input:#ffffff;--err:#dc2626;--warn:#d97706;--shadow:0 1px 2px rgba(16,24,40,.05),0 8px 24px rgba(16,24,40,.05);--hover:#f6f7f9;--accent:#2563eb;--ring:rgba(37,99,235,.18);--danger:#dc2626;--danger-bg:rgba(220,38,38,.07);--danger-border:rgba(220,38,38,.22)}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:28px 20px 48px;line-height:1.55;-webkit-font-smoothing:antialiased}
.wrap{max-width:1080px;margin:0 auto}
::selection{background:var(--ring)}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.topbtns{display:flex;gap:8px}
h1{font-size:20px;font-weight:650;letter-spacing:-.01em;margin:0}
.sub{color:var(--muted);font-size:13px;margin:4px 0 20px}
.secttl{font-size:13px;font-weight:600;letter-spacing:.05em;color:var(--muted);margin:30px 0 12px;display:flex;align-items:center;gap:8px}
.secttl::before{content:"";width:3px;height:14px;border-radius:2px;background:var(--accent);display:inline-block}
.card,.statusline,.daily,.node,.subrow,.qrmod,.ipstats,.closed,.svcman,.topdom,.exportmod,.notifymod,.labelmod,.tablewrap{background:var(--card);border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow)}
.cards{display:flex;gap:14px;margin-bottom:14px;flex-wrap:wrap}
.card{flex:1;min-width:150px;padding:16px 18px}
.card .label{color:var(--muted);font-size:12px;letter-spacing:.04em;margin-bottom:6px}
.card .val{font-size:26px;font-weight:700;letter-spacing:-.01em;font-variant-numeric:tabular-nums;line-height:1.2}
.down{color:var(--down)}.up{color:var(--up)}
.chartlegend{display:flex;gap:18px;align-items:center;flex-wrap:wrap;font-size:12px;color:var(--muted);margin:2px 2px 8px}
.chartlegend .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px;vertical-align:middle}
.chartwrap{position:relative;margin-bottom:6px}
.chartwrap canvas{width:100%;height:110px;background:var(--card);border:1px solid var(--border);border-radius:14px;display:block;box-shadow:var(--shadow)}
#chartTip{position:absolute;display:none;pointer-events:none;background:var(--detail);border:1px solid var(--border);border-radius:9px;padding:6px 9px;font-size:12px;line-height:1.6;white-space:nowrap;z-index:5;box-shadow:var(--shadow)}
.statusline{padding:13px 16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.statusline b{color:var(--muted);font-weight:600;margin-right:5px}
.statusline .ok{color:var(--down)}
.statusline .bad{color:var(--err);font-weight:700}
.svcman{padding:14px 16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.svcman .ok{color:var(--down)}.svcman .bad{color:var(--err);font-weight:700}
.svcman .svcrow{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:7px 0;border-top:1px solid var(--border);flex-wrap:wrap}
.svcman .svcrow:first-of-type{border-top:none}
.hw{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
.hwcard{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:14px 16px;box-shadow:var(--shadow)}
.hwcard .lbl{font-size:12px;color:var(--muted);letter-spacing:.04em}
.hwcard .big{font-size:18px;font-weight:700;margin:4px 0 8px;font-variant-numeric:tabular-nums}
.hwcard .sub{font-size:12px;color:var(--muted);margin:8px 0 0}
.bar{height:6px;border-radius:99px;background:var(--detail);overflow:hidden}
.barfill{height:100%;border-radius:99px;background:var(--down)}
.barfill.warn{background:var(--warn)}
.barfill.bad{background:var(--err)}
.nodes{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.node{padding:16px;font-size:13px;line-height:1.9}
.node .nm{font-weight:650;font-size:14px}
.node .st-ok{color:var(--down)}
.node .st-bad{color:var(--err);font-weight:700}
.node .mono{overflow-wrap:anywhere}
.node button{margin-top:6px}
.subrow{padding:16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.subrow .mono{overflow-wrap:anywhere}
.qrmod{padding:16px;margin-top:14px;font-size:13px;line-height:1.9}
.qrmod .qrgrid{display:flex;gap:24px;flex-wrap:wrap;margin-top:10px}
.qrmod .qritem{display:flex;flex-direction:column;align-items:center;gap:6px}
.qrmod .qritem .lbl{color:var(--muted);font-size:12px}
.qr{margin-top:8px}
.qr svg{width:150px;height:150px;display:block;background:#fff;border-radius:10px;padding:6px}
.qr .loading{color:var(--muted);font-size:12px}
.daily{padding:16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.daily b{color:var(--muted);font-weight:600;margin-right:5px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px;align-items:start}
.grid2>*{margin-bottom:0}
.topdom{padding:16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.topdom .trow{display:flex;justify-content:space-between;gap:8px;padding:6px 0;border-top:1px solid var(--border);overflow-wrap:anywhere}
.topdom .trow:first-of-type{border-top:none}
.topdom .rank{color:var(--muted);font-weight:700;min-width:20px}
.toolbar{display:flex;gap:8px;margin-bottom:12px;align-items:center;flex-wrap:wrap}
.toolbar input{flex:1}
.toolbar .lbl{color:var(--muted);font-size:13px;white-space:nowrap}
.tablewrap{overflow:hidden;margin-bottom:14px}
table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:13px;background:transparent}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--border);font-variant-numeric:tabular-nums;vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600;font-size:12px;letter-spacing:.03em;background:var(--detail)}
th:nth-child(1){width:15%}th:nth-child(2){width:7%}th:nth-child(3){width:21%}th:nth-child(4){width:6%}th:nth-child(5){width:8%}th:nth-child(6){width:8%}th:nth-child(7){width:13%}th:nth-child(8){width:7%}th:nth-child(9){width:9%}th:nth-child(10){width:6%}
tr:last-child td{border-bottom:none}
tbody tr:hover td{background:var(--hover)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.geo{color:var(--muted);font-size:12px}
.tag{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:600;line-height:1.7;background:rgba(107,114,128,.16);color:var(--muted)}
.tag.vless{background:rgba(59,130,246,.15);color:#3b82f6}
.tag.hy2{background:rgba(139,92,246,.16);color:#8b5cf6}
.tag.sys{background:rgba(107,114,128,.16);color:var(--muted)}
button{background:var(--danger-bg);color:var(--danger);border:1px solid var(--danger-border);border-radius:8px;padding:5px 11px;cursor:pointer;font-size:12px;font-family:inherit;transition:opacity .15s,border-color .15s,background .15s}
button:hover{opacity:.85}
button:disabled{opacity:.45;cursor:default}
.btn{background:var(--accent);color:#fff;border:1px solid var(--accent);font-weight:600}
.ghost{background:transparent;color:var(--fg);border:1px solid var(--border)}
.ghost:hover{border-color:var(--accent);opacity:1}
.btnrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input[type=text],input[type=number],select{background:var(--input);border:1px solid var(--border);color:var(--fg);border-radius:9px;padding:9px 11px;font-size:13px;font-family:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
input[type=text]:focus,input[type=number]:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--ring)}
.src{cursor:pointer}
.src:hover{color:var(--accent)}
.detail-row td{background:var(--detail);padding:14px 16px}
.dgrid{display:flex;flex-wrap:wrap;gap:8px 28px;font-size:13px}
.dgrid span{white-space:normal;overflow-wrap:anywhere}
.dgrid b{color:var(--muted);font-weight:600;margin-right:5px}
.dgrid .full{white-space:normal;flex-basis:100%}
.note{color:var(--muted);font-size:12px;margin-top:18px;line-height:1.8}
.ipstats{padding:16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.ipstats table{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed;background:transparent}
.ipstats th,.ipstats td{padding:7px 8px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere;background:transparent}
.ipstats th{color:var(--muted);font-weight:600;font-size:12px}
.ipstats th:nth-child(1){width:17%}.ipstats th:nth-child(2){width:10%}.ipstats th:nth-child(3){width:11%}.ipstats th:nth-child(4){width:15%}.ipstats th:nth-child(5){width:10%}.ipstats th:nth-child(6){width:15%}.ipstats th:nth-child(7){width:22%}
.ipstats .online{color:var(--down);font-weight:700}
.blocked-tag{color:var(--err);font-weight:700}
.risk-low{color:var(--down)}
.risk-med{color:var(--warn);font-weight:700}
.risk-high{color:var(--err);font-weight:700}
.risk-unk{color:var(--muted)}
.hist{width:100%;border-collapse:collapse;font-size:12px;table-layout:fixed;background:transparent}
.hist th,.hist td{padding:5px 6px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere;background:transparent}
.hist th{color:var(--muted);font-weight:600;font-size:12px}
.hist th:nth-child(1){width:22%}.hist th:nth-child(2){width:38%}.hist th:nth-child(3){width:14%}.hist th:nth-child(4){width:14%}.hist th:nth-child(5){width:12%}
.closed{padding:16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.closed b{color:var(--muted);font-weight:600;margin-right:5px}
.closed .crow{border-top:1px solid var(--border);padding:7px 0;overflow-wrap:anywhere}
.closed .crow:first-of-type{border-top:none}
.chead{cursor:pointer;user-select:none;display:flex;justify-content:space-between;align-items:center;gap:8px}
.chead b{font-weight:650}
.ctoggle{color:var(--muted);font-size:12px;white-space:nowrap}
.alert{background:rgba(220,38,38,.10);color:var(--fg);border:1px solid rgba(220,38,38,.35);border-radius:14px;padding:14px 16px;margin-bottom:14px;font-size:13px;line-height:1.8}
.alert button{background:var(--accent);color:#fff;border:1px solid var(--accent);margin-left:8px}
.alert button.ghostbtn{background:transparent;color:var(--fg);border:1px solid var(--border)}
.alert.warn{background:rgba(217,119,6,.10);border-color:rgba(217,119,6,.40)}
.alert.warn button{background:var(--warn);border-color:var(--warn)}
.exportmod,.notifymod,.labelmod{padding:16px;margin-bottom:14px;font-size:13px;line-height:1.9}
.notifymod .frow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0}
.notifymod .frow label{color:var(--muted);min-width:70px}
.notifymod .frow input[type=text]{flex:1;min-width:180px}
.sitelabel{cursor:pointer}
.sitelabel:hover{text-decoration:underline}
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.5);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;z-index:50;padding:16px}
.modal-box{background:var(--card);color:var(--fg);border:1px solid var(--border);border-radius:16px;padding:22px;width:100%;max-width:420px;box-shadow:var(--shadow)}
.modal-box h3{margin:0 0 14px;font-size:15px;font-weight:650}
.modal-box .frow{display:flex;gap:8px;align-items:center;margin:9px 0}
.modal-box .frow label{color:var(--muted);min-width:64px}
.modal-box .frow input,.modal-box .frow select{flex:1;min-width:0}
.nick{color:var(--accent);font-weight:700}
.ipstats .nickbtn{margin-left:6px;padding:2px 9px;font-size:11px}
.nickedit{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:8px}
.nickedit input[type=text]{width:140px}
@media (max-width:760px){
  body{padding:18px 12px 36px}
  th:nth-child(4),td:nth-child(4),th:nth-child(9),td:nth-child(9){display:none}
  .nodes{grid-template-columns:1fr}
  .grid2{grid-template-columns:1fr}
  .hw{grid-template-columns:repeat(2,1fr)}
  .card{min-width:calc(50% - 7px)}
  .card .val{font-size:20px}
  h1{font-size:18px}
  .secttl{margin:24px 0 10px}
}

/* ===== 横向仪表盘布局（覆盖层） ===== */
body{padding:0 24px 48px}
.wrap{max-width:1440px}
.topbar{position:sticky;top:0;z-index:30;padding:16px 0 13px;margin-bottom:18px;background:var(--bg);background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.titleblock{min-width:0}
.sub{margin:3px 0 0}
.overview{display:grid;grid-template-columns:300px 1fr;gap:16px;align-items:stretch;margin-bottom:16px}
.cards{display:grid;grid-template-rows:repeat(3,1fr);gap:14px;margin:0}
.card{min-width:0;display:flex;flex-direction:column;justify-content:center}
.chartbox{display:flex;flex-direction:column;min-width:0}
.chartwrap{flex:1;margin:0;display:flex}
.chartwrap canvas{height:auto;min-height:196px;flex:1}
.dash{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px;align-items:start;grid-auto-flow:dense}
.mod{min-width:0}
.mod.span2{grid-column:span 2}
.mod .secttl{margin:0 0 12px}
.mod>*:last-child{margin-bottom:0}
.mod.full{margin-top:28px}
.tools-ttl{margin:28px 0 12px}
.hw{grid-template-columns:repeat(2,1fr)}
@media (max-width:1024px){
  .overview{grid-template-columns:1fr}
  .cards{grid-template-rows:none;grid-template-columns:repeat(3,1fr)}
  .chartwrap canvas{min-height:140px}
}
@media (max-width:760px){
  body{padding:0 12px 36px}
  .topbar{padding:13px 0 11px;margin-bottom:14px}
  .cards{grid-template-columns:1fr 1fr}
  .cards .card:nth-child(3){grid-column:span 2}
  .dash{grid-template-columns:1fr;gap:14px}
  .mod.span2{grid-column:span 1}
  .chartwrap canvas{min-height:120px}
  .mod.full{margin-top:24px}
  .tools-ttl{margin:24px 0 10px}
}
@media (pointer:coarse){
  button{padding:8px 14px}
  input[type=text],input[type=number],select{padding:11px 12px}
  .chead{padding:4px 0}
}

/* ===== 概览紧凑化：固定曲线高度，卡片横排 ===== */
.overview{grid-template-columns:280px 1fr;gap:14px;margin-bottom:14px}
.cards{gap:12px}
.card{padding:12px 16px;flex-direction:row;align-items:center;justify-content:space-between;gap:10px}
.card .label{margin:0}
.card .val{font-size:22px;text-align:right}
.chartwrap{flex:none;display:block}
.chartwrap canvas{height:186px;min-height:0;flex:none}
@media (max-width:1024px){
  .overview{grid-template-columns:1fr}
  .cards{grid-template-columns:repeat(3,1fr)}
  .card{flex-direction:column;align-items:flex-start;justify-content:center}
  .card .val{text-align:left}
  .chartwrap canvas{height:150px}
}
@media (max-width:760px){
  .cards{grid-template-columns:1fr 1fr}
  .card .val{font-size:19px}
  .chartwrap canvas{height:124px}
}

/* ===== 按使用逻辑布局：固定三列对齐 ===== */
.dash{grid-template-columns:repeat(3,1fr)}
.dash.band{margin-top:28px}
.hw{grid-template-columns:repeat(4,1fr)}
.nodes{grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.toolstack{display:flex;flex-direction:column;gap:14px}
.toolstack>*{margin-bottom:0}
@media (max-width:1024px){
  .dash{grid-template-columns:repeat(2,1fr)}
  .hw{grid-template-columns:repeat(2,1fr)}
}
@media (max-width:760px){
  .dash{grid-template-columns:1fr}
  .dash.band{margin-top:24px}
}

/* ===== 一键到顶 ===== */
.totop{position:fixed;right:20px;bottom:24px;width:44px;height:44px;border-radius:50%;background:var(--card);color:var(--fg);border:1px solid var(--border);box-shadow:var(--shadow);font-size:18px;line-height:1;cursor:pointer;opacity:0;visibility:hidden;transform:translateY(8px);transition:opacity .2s,transform .2s,visibility .2s;z-index:40;padding:0}
.totop.show{opacity:1;visibility:visible;transform:none}
.totop:hover{border-color:var(--accent);color:var(--accent)}
@media (max-width:760px){.totop{right:14px;bottom:18px;width:42px;height:42px}}

/* ===== 强制重启按钮 ===== */
.ghost.danger-btn{color:var(--err);border-color:color-mix(in srgb,var(--err) 45%,transparent)}
.ghost.danger-btn:hover{background:color-mix(in srgb,var(--err) 12%,transparent);border-color:var(--err);color:var(--err)}

/* ===== 流媒体解锁 ===== */
.streamgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(158px,1fr));gap:10px}
.streamchip{border:1px solid var(--border);border-radius:12px;padding:10px 12px;background:var(--detail)}
.streamchip .sname{font-weight:650;display:flex;justify-content:space-between;align-items:center;gap:8px}
.streamchip .sregion{color:var(--muted);font-size:12px;margin-top:4px}
.stpill{font-size:12px;font-weight:650;padding:2px 9px;border-radius:999px;white-space:nowrap}
.streamchip.st-ok{background:color-mix(in srgb,var(--down) 10%,var(--detail));border-color:color-mix(in srgb,var(--down) 45%,transparent)}
.streamchip.st-no{background:color-mix(in srgb,var(--err) 10%,var(--detail));border-color:color-mix(in srgb,var(--err) 50%,transparent)}
.streamchip.st-partial,.streamchip.st-unknown{background:color-mix(in srgb,var(--warn) 10%,var(--detail));border-color:color-mix(in srgb,var(--warn) 50%,transparent)}
.stpill.st-ok{color:var(--down);background:color-mix(in srgb,var(--down) 22%,transparent)}
.stpill.st-no{color:var(--err);background:color-mix(in srgb,var(--err) 22%,transparent)}
.stpill.st-partial,.stpill.st-unknown{color:var(--warn);background:color-mix(in srgb,var(--warn) 22%,transparent)}

/* ===== IP 风险判定 ===== */
.riskpill{display:inline-block;font-size:11px;font-weight:650;padding:1px 8px;border-radius:999px;margin-left:6px;vertical-align:1px;white-space:nowrap}
.risk-low{color:var(--down);background:color-mix(in srgb,var(--down) 16%,transparent)}
.risk-medium{color:var(--warn);background:color-mix(in srgb,var(--warn) 18%,transparent)}
.risk-high{color:var(--err);background:color-mix(in srgb,var(--err) 18%,transparent)}
.risk-blocked{color:var(--muted);background:color-mix(in srgb,var(--muted) 18%,transparent)}
.risk-unknown{color:var(--muted);background:color-mix(in srgb,var(--muted) 14%,transparent)}

/* ===== IP 统计工具栏 ===== */
.iptools{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}
.iptools .ipf.active,.iptools .rtf.active{border-color:var(--accent);color:var(--accent)}
.iptools .ipf[data-f="high"],.iptools .rtf[data-f="high"]{color:var(--err);border-color:var(--err)}
.iptools .ipf[data-f="medium"],.iptools .rtf[data-f="medium"]{color:var(--warn);border-color:var(--warn)}
.iptools .ipf[data-f="low"],.iptools .rtf[data-f="low"]{color:var(--down);border-color:var(--down)}
.iptools .ipf[data-f="high"].active,.iptools .rtf[data-f="high"].active{background:var(--err);color:#fff}
.iptools .ipf[data-f="medium"].active,.iptools .rtf[data-f="medium"].active{background:var(--warn);color:#111}
.iptools .ipf[data-f="low"].active,.iptools .rtf[data-f="low"].active{background:var(--down);color:#fff}
.iptools input{flex:1;min-width:180px}
.iptools select{background:var(--input);color:var(--fg);border:1px solid var(--border);border-radius:10px;padding:7px 10px}
.ipmore{display:flex;gap:8px;align-items:center;margin-top:10px;flex-wrap:wrap}
.ipstats td.src{max-width:270px}
</style>
</head>
<body>
<div class="wrap">
<header class="topbar">
  <div class="titleblock"><h1>连接总览</h1><div class="sub">VLESS · 系统连接合在一处 · 地理位置来自 ip-api.com</div></div>
  <div class="topbtns"><button class="ghost" id="themeBtn" onclick="toggleTheme()">浅色模式</button><button class="ghost danger-btn" onclick="rebootVps()">强制重启VPS</button><button class="ghost" onclick="logout()">退出登录</button></div>
</header>
<div id="alerts"></div>
<div class="overview">
  <div class="cards">
    <div class="card"><div class="label">下载 ↓</div><div class="val down" id="down">—</div></div>
    <div class="card"><div class="label">上传 ↑</div><div class="val up" id="up">—</div></div>
    <div class="card"><div class="label">在线连接</div><div class="val" id="counts">—</div></div>
  </div>
  <div class="chartbox">
    <div class="chartlegend" id="chartLegend"></div>
    <div class="chartwrap"><canvas id="chart"></canvas><div id="chartTip"></div></div>
  </div>
</div>
<div class="dash">
  <section class="mod">
    <div class="secttl">服务状态</div>
    <div class="statusline" id="statusline">服务状态检查中…</div>
  </section>
  <section class="mod span2">
    <div class="secttl">硬件负载</div>
    <div class="hw" id="hw">硬件负载采集中…</div>
  </section>
</div>
<section class="mod full">
  <div class="secttl">流媒体解锁 <span class="geo" id="streamTime"></span><button class="ghost" style="float:right" onclick="refreshStream()">重新检测</button></div>
  <div class="streamgrid" id="streamGrid">流媒体解锁检测中…</div>
  <div class="geo" style="margin-top:8px">从本机 IP 实际请求各平台检测，每 3 个月自动更新，结果仅供参考；「检测受限」表示平台拦截了检测请求，不代表一定不能用。</div>
</section>
<section class="mod full">
  <div class="secttl">实时连接</div>
  <div class="toolbar"><input id="filter" placeholder="筛选：IP、网站、目标、进程…" oninput="render()"><button class="ghost" onclick="tick()">立即刷新</button><span class="lbl">自动刷新</span><input id="refreshSec" type="number" min="1" max="60" value="2" style="flex:none;width:64px;text-align:center" onchange="setRefresh(this.value);tick()"><span class="lbl">秒</span></div>
  <div class="iptools" id="rtTools">
    <button class="ghost rtf active" data-f="all" onclick="setRtFilter(this.dataset.f)">全部 <span id="rtf-all"></span></button>
    <button class="ghost rtf" data-f="vless" onclick="setRtFilter(this.dataset.f)">VLESS <span id="rtf-vless"></span></button>
    <button class="ghost rtf" data-f="sys" onclick="setRtFilter(this.dataset.f)">系统连接 <span id="rtf-sys"></span></button>
    <button class="ghost rtf" data-f="high" onclick="setRtFilter(this.dataset.f)">高风险 <span id="rtf-high"></span></button>
    <button class="ghost rtf" data-f="medium" onclick="setRtFilter(this.dataset.f)">中风险 <span id="rtf-medium"></span></button>
    <button class="ghost rtf" data-f="low" onclick="setRtFilter(this.dataset.f)">低风险 <span id="rtf-low"></span></button>
    <select id="rtSort" onchange="setRtSort(this.value)">
      <option value="rate">按速率</option>
      <option value="traffic">按流量</option>
      <option value="duration">按时长</option>
      <option value="risk">按风险</option>
    </select>
  </div>
  <div class="tablewrap"><table>
    <thead><tr><th>来源</th><th>服务</th><th>目标</th><th>协议</th><th>上传</th><th>下载</th><th>速率</th><th>时长</th><th>归属</th><th>操作</th></tr></thead>
    <tbody id="rows"><tr><td colspan="10">加载中…</td></tr></tbody>
  </table></div>
  <div id="rtMore"></div>
</section>
<section class="mod full">
  <div class="secttl">设备统计</div>
  <div class="iptools" id="ipstatsTools" style="display:none">
    <button class="ghost ipf active" data-f="all" onclick="setIpFilter(this.dataset.f)">全部 <span id="ipf-all"></span></button>
    <button class="ghost ipf" data-f="high" onclick="setIpFilter(this.dataset.f)">高风险 <span id="ipf-high"></span></button>
    <button class="ghost ipf" data-f="medium" onclick="setIpFilter(this.dataset.f)">中风险 <span id="ipf-medium"></span></button>
    <button class="ghost ipf" data-f="low" onclick="setIpFilter(this.dataset.f)">低风险 <span id="ipf-low"></span></button>
    <button class="ghost ipf" data-f="online" onclick="setIpFilter(this.dataset.f)">在线 <span id="ipf-online"></span></button>
    <input id="ipSearch" placeholder="搜索 IP、地区、运营商、备注…" oninput="setIpQuery(this.value)">
    <select id="ipSort" onchange="setIpSort(this.value)">
      <option value="traffic">按流量</option>
      <option value="recent">按最近出现</option>
      <option value="conns">按连接数</option>
      <option value="risk">按风险</option>
    </select>
  </div>
  <div class="ipstats" id="ipstats">IP 统计采集中…</div>
  <div class="closed" id="closed">最近断开的连接采集中…</div>
</section>
<div class="dash band">
  <section class="mod span2">
    <div class="secttl">今日流量</div>
    <div class="daily" id="daily">流量统计采集中…</div>
  </section>
  <section class="mod">
    <div class="secttl">热门网站</div>
    <div class="topdom" id="topdom">热门网站加载中…</div>
  </section>
  <section class="mod span2">
    <div class="secttl">节点与订阅</div>
    <div id="nodes">节点与订阅加载中…</div>
  </section>
  <section class="mod">
    <div class="secttl">管理工具</div>
    <div class="toolstack">
      <div class="svcman" id="svcman">服务管理加载中…</div>
      <div class="topdom" id="f2b">fail2ban 封禁列表加载中…</div>
      <div class="exportmod" id="exportmod">
        <div class="chead" onclick="toggleExport()"><b>数据导出</b><span class="ctoggle" id="exportToggle">▶ 点击展开</span></div>
        <div id="exportBody" style="display:none">
          <div class="geo">把统计数据下载成 CSV，方便留存或自己分析。</div>
          <div class="btnrow" style="margin-top:8px">
            <a href="api/export?kind=daily"><button class="btn" type="button">每日流量</button></a>
            <a href="api/export?kind=ipstats"><button class="btn" type="button">IP 统计</button></a>
            <a href="api/export?kind=history"><button class="btn" type="button">行为记录</button></a>
          </div>
        </div>
      </div>
      <div class="notifymod" id="notifymod">
        <div class="chead" onclick="toggleNotify()"><b>通知设置</b><span class="ctoggle" id="notifyToggle">▶ 点击展开</span></div>
        <div id="notifyBody" style="display:none">
          <div class="geo">有新设备连接、服务停止或流量异常时，主动推送一条消息到手机。Bark 适合 iPhone（在 App Store 装 Bark，把 key 粘贴进来）；Telegram 需要先建一个 Bot 并拿到 chat id。</div>
          <div class="frow"><label>启用通知</label><input type="checkbox" id="ntfEnabled"></div>
          <div class="frow"><label>通知方式</label><select id="ntfType" onchange="ntfTypeChange()"><option value="bark">Bark（iPhone）</option><option value="telegram">Telegram</option><option value="webhook">Webhook</option></select></div>
          <div class="frow" id="ntfBarkRow"><label>Bark Key</label><input type="text" id="ntfBark" placeholder="Bark 的 key，或完整推送地址"></div>
          <div class="frow" id="ntfTgRow" style="display:none"><label>Bot Token</label><input type="text" id="ntfTgToken" placeholder="Telegram Bot Token"></div>
          <div class="frow" id="ntfTgRow2" style="display:none"><label>Chat ID</label><input type="text" id="ntfTgChat" placeholder="Telegram Chat ID"></div>
          <div class="frow" id="ntfHookRow" style="display:none"><label>Webhook</label><input type="text" id="ntfHook" placeholder="https://…（收到 JSON：{title, body}）"></div>
          <div class="btnrow"><button class="btn" type="button" onclick="saveNotifyCfg()">保存设置</button><button class="ghost" type="button" onclick="testNotify()">测试发送</button><span class="geo" id="ntfMsg"></span></div>
        </div>
      </div>
      <div class="labelmod" id="labelmod">网站标注加载中…</div>
    </div>
  </section>
</div>
<button id="toTop" class="totop" onclick="toTop()" title="回到顶部" aria-label="回到顶部">↑</button>
<div class="modal-overlay" id="correctModal">
  <div class="modal-box">
    <h3>纠正网站标注</h3>
    <div class="frow"><label>域名</label><input type="text" id="corrDomain"></div>
    <div class="frow"><label>名称</label><input type="text" id="corrName" placeholder="网站名或公司"></div>
    <div class="frow"><label>类型</label><select id="corrCat"></select></div>
    <div class="frow"><label>风险</label><select id="corrRisk"><option>低风险</option><option>中风险</option><option>高风险</option><option>风险未知</option></select></div>
    <div class="geo">纠正后对该域名及其子域名生效，优先级最高，永久保存。域名可改成更具体的子域名。</div>
    <div class="btnrow" style="margin-top:12px"><button class="btn" type="button" onclick="saveCorrect()">保存纠正</button><button class="ghost" type="button" id="corrClearBtn" onclick="clearCorrect()">恢复默认</button><button class="ghost" type="button" onclick="closeCorrect()">取消</button></div>
  </div>
</div>
<div class="note">更新于 <span id="ts">—</span> · 点击“来源”可展开查看该连接的实时详情 · SSH 与面板连接不可断开（避免把管理通道掐断）· 域名来自 xray 访问日志，只记录域名与端口，不含内容</div>
</div>
<script>
let data=null;
let qrCache={}, qrLoading={};
let qrModuleOpen=false, ipstatsOpen=false;
try{ qrModuleOpen=localStorage.getItem('panel-qr-open')==='1'; ipstatsOpen=localStorage.getItem('panel-ipstats-open')==='1'; }catch(e){}
let f2bOpen=false, svcmanOpen=false, exportOpen=false, notifyOpen=false, topdomOpen=false;
try{ f2bOpen=localStorage.getItem('panel-f2b-open')==='1'; svcmanOpen=localStorage.getItem('panel-svcman-open')==='1'; exportOpen=localStorage.getItem('panel-export-open')==='1'; notifyOpen=localStorage.getItem('panel-notify-open')==='1'; topdomOpen=localStorage.getItem('panel-topdom-open')==='1'; }catch(e){}
function esc(s){ return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
const SITE_NAMES=[
['weixin.qq.com','微信','通讯'],['wx.qq.com','微信','通讯'],['wechat.com','微信','通讯'],['wx2.com','微信','通讯'],['mail.qq.com','QQ邮箱','邮箱'],['v.qq.com','腾讯视频','视频'],
['qq.com','腾讯','通讯'],['tencent.com','腾讯','云服务'],['qpic.cn','腾讯','云服务'],['gtimg.cn','腾讯','云服务'],['myqcloud.com','腾讯云','云服务'],['tencentcloud.com','腾讯云','云服务'],
['youtube.com','YouTube','视频'],['youtu.be','YouTube','视频'],['ytimg.com','YouTube','视频'],['googlevideo.com','YouTube','视频'],['youtube-nocookie.com','YouTube','视频'],
['google.com','Google','搜索'],['google.cn','Google','搜索'],['googleapis.com','Google','云服务'],['gstatic.com','Google','云服务'],
['googleusercontent.com','Google','云服务'],['ggpht.com','Google','云服务'],['google-analytics.com','Google Analytics','广告追踪'],
['googletagmanager.com','Google 标签管理','广告追踪'],['gmail.com','Gmail','邮箱'],['gvt2.com','Google','广告追踪'],['gvt1.com','Google','广告追踪'],
['1e100.net','Google','云服务'],['googlehosted.com','Google','云服务'],['google.com.au','Google','搜索'],['google.co.uk','Google','搜索'],
['google.co.jp','Google','搜索'],['google.com.hk','Google','搜索'],['google.com.tw','Google','搜索'],['google.ca','Google','搜索'],
['google.de','Google','搜索'],['google.fr','Google','搜索'],['google.co.kr','Google','搜索'],['google.com.br','Google','搜索'],['google.co.in','Google','搜索'],
['doubleclick.net','Google 广告','广告追踪'],['googlesyndication.com','Google 广告','广告追踪'],['googleadservices.com','Google 广告','广告追踪'],
['github.com','GitHub','开发'],['githubusercontent.com','GitHub','开发'],['githubassets.com','GitHub','开发'],['gitlab.com','GitLab','开发'],['gitee.com','Gitee 码云','开发'],
['microsoft.com','Microsoft','办公工具'],['windowsupdate.com','Microsoft 更新','系统服务'],['office.com','Microsoft Office','办公工具'],['office365.com','Microsoft 365','办公工具'],
['live.com','Microsoft','办公工具'],['outlook.com','Outlook','邮箱'],['bing.com','Bing','搜索'],['msn.com','Microsoft','资讯'],
['microsoftonline.com','Microsoft','办公工具'],['azure.com','Microsoft Azure','云服务'],['visualstudio.com','Microsoft','开发'],['windows.com','Microsoft','系统服务'],
['windows.net','Microsoft Azure','云服务'],['azureedge.net','Microsoft Azure','云服务'],['msedge.net','Microsoft','系统服务'],['sharepoint.com','Microsoft','办公工具'],
['onedrive.com','Microsoft OneDrive','办公工具'],['skype.com','Skype','通讯'],
['apple.com','Apple','系统服务'],['icloud.com','Apple iCloud','办公工具'],['mzstatic.com','Apple','系统服务'],['apple-dns.net','Apple','系统服务'],['aaplimg.com','Apple','系统服务'],
['cloudflare.com','Cloudflare','云服务'],['cloudflare-dns.com','Cloudflare DNS','云服务'],['cloudflareresolve.com','Cloudflare','云服务'],
['facebook.com','Facebook','社交'],['fbcdn.net','Facebook','社交'],['instagram.com','Instagram','社交'],['whatsapp.com','WhatsApp','通讯'],
['meta.com','Meta','社交'],['meta.ai','Meta AI','AI'],
['amazon.com','Amazon','购物'],['amazonaws.com','Amazon AWS','云服务'],['cloudfront.net','Amazon CloudFront','云服务'],
['netflix.com','Netflix','视频'],['nflxvideo.net','Netflix','视频'],['nflximg.net','Netflix','视频'],
['spotify.com','Spotify','音乐'],['spotifycdn.com','Spotify','音乐'],['twitch.tv','Twitch','视频'],['ttvnw.net','Twitch','视频'],
['twitter.com','X (Twitter)','社交'],['x.com','X (Twitter)','社交'],['twimg.com','X (Twitter)','社交'],
['reddit.com','Reddit','论坛'],['redd.it','Reddit','论坛'],['discord.com','Discord','通讯'],['discordapp.com','Discord','通讯'],
['telegram.org','Telegram','通讯'],['t.me','Telegram','通讯'],['signal.org','Signal','通讯'],['line.me','LINE','通讯'],
['taobao.com','淘宝','购物'],['tmall.com','天猫','购物'],['alipay.com','支付宝','支付金融'],['alibaba.com','阿里巴巴','购物'],
['aliyun.com','阿里云','云服务'],['alicdn.com','阿里巴巴','云服务'],['1688.com','阿里巴巴','购物'],['amap.com','高德地图','出行生活'],['aliexpress.com','AliExpress','购物'],
['tieba.baidu.com','百度贴吧','论坛'],['baidu.com','百度','搜索'],['bdstatic.com','百度','云服务'],
['douyin.com','抖音','视频'],['toutiao.com','今日头条','资讯'],['tiktok.com','TikTok','视频'],['bytedance.com','字节跳动','视频'],
['byteimg.com','字节跳动','云服务'],['snssdk.com','字节跳动','广告追踪'],['pstatp.com','字节跳动','云服务'],
['bilibili.com','哔哩哔哩','视频'],['hdslb.com','哔哩哔哩','视频'],['bilivideo.com','哔哩哔哩','视频'],
['163.com','网易','资讯'],['netease.com','网易','资讯'],['126.com','网易邮箱','邮箱'],
['jd.com','京东','购物'],['360buyimg.com','京东','购物'],['pinduoduo.com','拼多多','购物'],['yangkeduo.com','拼多多','购物'],
['meituan.com','美团','出行生活'],['ele.me','饿了么','出行生活'],['ctrip.com','携程','出行生活'],['trip.com','Trip.com','出行生活'],['iqiyi.com','爱奇艺','视频'],['youku.com','优酷','视频'],
['mgtv.com','芒果TV','视频'],['douyu.com','斗鱼','视频'],['huya.com','虎牙','视频'],
['weibo.com','微博','社交'],['sina.com.cn','新浪','资讯'],['zhihu.com','知乎','论坛'],['douban.com','豆瓣','社交'],
['xiaohongshu.com','小红书','社交'],['xhscdn.com','小红书','社交'],
['huawei.com','华为','系统服务'],['xiaomi.com','小米','系统服务'],['mi.com','小米','系统服务'],['samsung.com','Samsung','系统服务'],
['nodeseek.com','NodeSeek','论坛'],['hostloc.com','HostLoc','论坛'],['linux.do','Linux.do','论坛'],['v2ex.com','V2EX','论坛'],
['52pojie.cn','吾爱破解','论坛'],['smzdm.com','什么值得买','购物'],['dianping.com','大众点评','出行生活'],['csdn.net','CSDN','开发'],
['jianshu.com','简书','社交'],['cnblogs.com','博客园','开发'],['juejin.cn','掘金','开发'],['oschina.net','开源中国','开发'],
['xueqiu.com','雪球','支付金融'],['eastmoney.com','东方财富','支付金融'],['autohome.com.cn','汽车之家','资讯'],
['wikipedia.org','维基百科','百科参考'],['wikimedia.org','维基百科','百科参考'],
['openai.com','OpenAI','AI'],['chatgpt.com','ChatGPT','AI'],['anthropic.com','Anthropic','AI'],['claude.ai','Claude','AI'],
['perplexity.ai','Perplexity','AI'],['huggingface.co','Hugging Face','AI'],['midjourney.com','Midjourney','AI'],
['visa.cn','Visa','支付金融'],['visa.com','Visa','支付金融'],['paypal.com','PayPal','支付金融'],['unionpay.com','银联','支付金融'],['immersivetranslate.com','沉浸式翻译','办公工具'],
['binance.com','币安 Binance','加密货币'],['coinbase.com','Coinbase','加密货币'],['okx.com','欧易 OKX','加密货币'],['kraken.com','Kraken','加密货币'],
['bybit.com','Bybit','加密货币'],['gate.io','Gate.io','加密货币'],['kucoin.com','KuCoin','加密货币'],['coingecko.com','CoinGecko','加密货币'],['coinmarketcap.com','CoinMarketCap','加密货币'],
['steam.com','Steam','游戏'],['steampowered.com','Steam','游戏'],['steamstatic.com','Steam','游戏'],['epicgames.com','Epic Games','游戏'],
['riotgames.com','Riot Games','游戏'],['leagueoflegends.com','英雄联盟','游戏'],['blizzard.com','暴雪 Blizzard','游戏'],['battle.net','暴雪战网','游戏'],
['mihoyo.com','米哈游','游戏'],['hoyoverse.com','HoYoverse','游戏'],
['adobe.com','Adobe','办公工具'],['mozilla.org','Mozilla','系统服务'],['firefox.com','Mozilla Firefox','系统服务'],['duckduckgo.com','DuckDuckGo','搜索'],
['zoom.us','Zoom','办公工具'],['dropbox.com','Dropbox','办公工具'],['notion.so','Notion','办公工具'],['slack.com','Slack','办公工具'],['figma.com','Figma','办公工具'],['canva.com','Canva','办公工具'],
['ebay.com','eBay','购物'],['booking.com','Booking.com','出行生活'],['airbnb.com','Airbnb','出行生活'],['uber.com','Uber','出行生活'],['grab.com','Grab','出行生活'],
['shopee.com','Shopee','购物'],['lazada.com','Lazada','购物'],['shein.com','SHEIN','购物'],['temu.com','Temu','购物'],
['pinterest.com','Pinterest','社交'],['linkedin.com','LinkedIn','社交'],['yahoo.com','Yahoo','搜索'],['medium.com','Medium','社交'],['quora.com','Quora','论坛'],
['docker.com','Docker','开发'],['npmjs.com','npm','开发'],['pypi.org','PyPI','开发'],['stackoverflow.com','Stack Overflow','开发'],
['vercel.com','Vercel','云服务'],['netlify.com','Netlify','云服务'],['digitalocean.com','DigitalOcean','云服务'],['vultr.com','Vultr','云服务'],['hetzner.com','Hetzner','云服务'],
['akamai.net','Akamai','云服务'],['akamaihd.net','Akamai','云服务'],['fastly.net','Fastly','云服务'],['jsdelivr.net','jsDelivr','云服务'],
['unpkg.com','unpkg','云服务'],['bootcdn.net','BootCDN','云服务'],['archive.org','Internet Archive','百科参考'],
['bbc.com','BBC','资讯'],['cnn.com','CNN','资讯'],['nytimes.com','纽约时报','资讯'],['reuters.com','路透社','资讯'],['bloomberg.com','彭博社','资讯'],
['arxiv.org','arXiv','百科参考'],['proton.me','Proton','邮箱'],['protonmail.com','Proton Mail','邮箱'],['nextdns.io','NextDNS','云服务'],['adguard.com','AdGuard','办公工具'],
['12306.cn','中国铁路 12306','出行生活'],['gov.cn','政府网站','政府教育'],['edu.cn','教育机构','政府教育'],['cctv.com','央视 CCTV','资讯']
];
function deriveSiteName(d){
  const parts=d.split('.').filter(function(p){return p;});
  if(parts.length<2) return '';
  const twoLevel=['com.au','co.uk','co.jp','com.cn','com.tw','com.hk','co.kr','com.br','co.in','com.sg','com.mx','co.nz','com.ar','com.tr','co.za','com.pl','com.vn','com.my','com.ph','com.co','com.eg','com.pk','com.bd','com.ng','com.ua','co.il','com.sa','com.ae','com.qa','com.kw','com.pe','com.ve','com.cl','co.id','com.th','net.cn','org.cn','gov.cn','edu.cn','ac.cn','com.mo'];
  let idx=parts.length-2;
  if(parts.length>=3 && twoLevel.indexOf(parts.slice(-2).join('.'))>=0) idx=parts.length-3;
  const main=parts[idx];
  if(!main) return '';
  return main.charAt(0).toUpperCase()+main.slice(1);
}
function suspiciousDomain(d){
  const parts=d.split('.').filter(function(p){return p;});
  if(parts.length<2) return false;
  const twoLevel=['com.au','co.uk','co.jp','com.cn','com.tw','com.hk','co.kr','com.br','co.in','com.sg','com.mx','co.nz','com.ar','com.tr','co.za','com.pl','com.vn','com.my','com.ph','com.co','com.eg','com.pk','com.bd','com.ng','com.ua','co.il','com.sa','com.ae','com.qa','com.kw','com.pe','com.ve','com.cl','co.id','com.th','net.cn','org.cn','gov.cn','edu.cn','ac.cn','com.mo'];
  let idx=parts.length-2;
  if(parts.length>=3 && twoLevel.indexOf(parts.slice(-2).join('.'))>=0) idx=parts.length-3;
  const main=parts[idx]||'';
  const brands=['google','paypal','apple','microsoft','amazon','binance','facebook','instagram','netflix','alipay','taobao','wechat','steam','coinbase','okx','visa','icloud','outlook','gmail','youtube','github','discord','telegram'];
  for(let i=0;i<brands.length;i++){
    if(main.indexOf(brands[i])>=0 && main!==brands[i]) return true;
  }
  let digits=0, letters=0, vowels=0;
  for(let i=0;i<main.length;i++){
    const ch=main.charAt(i);
    if(ch>='0'&&ch<='9') digits++;
    else if(ch>='a'&&ch<='z'){ letters++; if('aeiou'.indexOf(ch)>=0) vowels++; }
  }
  if(main.length>=12 && digits>=4 && vowels<=1) return true;
  if(main.length>=16 && letters>0 && vowels===0) return true;
  const tld=parts[parts.length-1];
  const badTld=['tk','ml','ga','cf','gq','zip','mov','kim','country','science','party','click','top','xyz','icu','buzz','work','fun'];
  if(badTld.indexOf(tld)>=0 && (digits>=3 || main.length>=14)) return true;
  return false;
}
const LABEL_CATS=['视频','社交','论坛','搜索','购物','支付金融','加密货币','AI','办公工具','开发','云服务','资讯','百科参考','游戏','出行生活','音乐','邮箱','通讯','广告追踪','系统服务','政府教育','恶意/钓鱼','已知站点','可疑','未分类','其他'];
function riskCls(risk){
  if(risk==='低风险') return 'risk-low';
  if(risk==='中风险') return 'risk-med';
  if(risk==='高风险') return 'risk-high';
  return 'risk-unk';
}
function registrableDomain(d){
  const parts=d.split('.').filter(function(p){return p;});
  if(parts.length<2) return d;
  const twoLevel=['com.au','co.uk','co.jp','com.cn','com.tw','com.hk','co.kr','com.br','co.in','com.sg','com.mx','co.nz','com.ar','com.tr','co.za','com.pl','com.vn','com.my','com.ph','com.co','com.eg','com.pk','com.bd','com.ng','com.ua','co.il','com.sa','com.ae','com.qa','com.kw','com.pe','com.ve','com.cl','co.id','com.th','net.cn','org.cn','gov.cn','edu.cn','ac.cn','com.mo'];
  if(parts.length>=3 && twoLevel.indexOf(parts.slice(-2).join('.'))>=0) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}
function siteInfo(site){
  if(!site) return null;
  let d=String(site).toLowerCase();
  const ci=d.lastIndexOf(':');
  if(ci>0){ const port=d.slice(ci+1); if(port && !isNaN(port)) d=d.slice(0,ci); }
  if(d.indexOf(':')>=0) return null;
  let isIp=true;
  for(let i=0;i<d.length;i++){ const ch=d.charAt(i); if((ch<'0'||ch>'9')&&ch!=='.'){ isIp=false; break; } }
  if(isIp) return null;
  const meta=(data && data.domain_meta) ? data.domain_meta[site] : null;
  let curated=null;
  for(let i=0;i<SITE_NAMES.length;i++){
    const suf=SITE_NAMES[i][0];
    if(d===suf||d.endsWith('.'+suf)){ curated={name:SITE_NAMES[i][1], cat:SITE_NAMES[i][2]||'其他'}; break; }
  }
  if(meta && meta.override){
    return {name:meta.override.name, cat:meta.override.cat, risk:meta.override.risk, cls:riskCls(meta.override.risk)};
  }
  if(meta && meta.threat){
    return {name:curated?curated.name:deriveSiteName(d), cat:'恶意/钓鱼', risk:'高风险', cls:'risk-high'};
  }
  if(curated){
    let risk='低风险', cls='risk-low';
    if(curated.cat==='广告追踪'||curated.cat==='加密货币'){ risk='中风险'; cls='risk-med'; }
    return {name:curated.name, cat:curated.cat, risk:risk, cls:cls};
  }
  if(meta && meta.tracker){
    return {name:deriveSiteName(d), cat:'广告追踪', risk:'中风险', cls:'risk-med'};
  }
  if(meta && meta.rank){
    return {name:deriveSiteName(d), cat:'已知站点', risk:'低风险', cls:'risk-low'};
  }
  const name=deriveSiteName(d);
  if(!name) return null;
  if(suspiciousDomain(d)) return {name:name, cat:'可疑', risk:'高风险', cls:'risk-high'};
  return {name:name, cat:'未分类', risk:'风险未知', cls:'risk-unk'};
}
function siteLabel(site){
  const info=siteInfo(site);
  if(!info) return '';
  return ' <span class="geo sitelabel" title="点击纠正标注" data-domain="'+esc(site)+'" onclick="event.stopPropagation();openCorrect(this.dataset.domain)">('+esc(info.name)+' · '+esc(info.cat)+' · <span class="'+info.cls+'">'+info.risk+'</span>)</span>';
}
let labelOpen=false;
try{ labelOpen=localStorage.getItem('panel-label-open')==='1'; }catch(e){}
function toggleLabel(){
  labelOpen=!labelOpen;
  try{ localStorage.setItem('panel-label-open', labelOpen?'1':'0'); }catch(e){}
  render();
}
function fmtListTime(ts){
  if(!ts) return '尚未更新';
  return new Date(ts*1000).toLocaleString();
}
function labelHtml(d){
  const arrow=labelOpen?'▼':'▶';
  let h='<div class="chead" onclick="toggleLabel()"><b>网站标注（自动更新 + 手动纠正）</b><span class="ctoggle">'+arrow+' 点击'+(labelOpen?'收起':'展开')+'</span></div>';
  if(!labelOpen) return h;
  h+='<div class="geo">标注名单在服务器本地自动更新、本地匹配，你访问的域名不会发给第三方。点任意网站后面的标注即可纠正，纠正永久生效、优先级最高。</div>';
  const lists=d.lists_status||[];
  if(lists.length){
    h+='<div style="margin-top:6px"><b>名单状态</b></div>';
    for(const L of lists){
      h+='<div style="display:flex;justify-content:space-between;gap:8px;padding:4px 0;border-top:1px solid var(--border)"><span>'+esc(L.label)+'</span><span class="geo">'+(L.count?L.count.toLocaleString()+' 条':'未下载')+' · 更新于 '+fmtListTime(L.updated_at)+'</span></div>';
    }
  }
  const ov=d.overrides||{};
  const keys=Object.keys(ov).sort();
  h+='<div style="margin-top:8px"><b>我的纠正（'+keys.length+' 条）</b></div>';
  if(!keys.length){
    h+='<div class="geo">暂无纠正。看到标错的网站，点它后面的标注就能改。</div>';
  }else{
    for(const k of keys){
      const o=ov[k];
      h+='<div style="display:flex;justify-content:space-between;gap:8px;align-items:center;padding:4px 0;border-top:1px solid var(--border)"><span><span class="mono">'+esc(k)+'</span> <span class="geo">('+esc(o.name)+' · '+esc(o.cat)+' · <span class="'+riskCls(o.risk)+'">'+esc(o.risk)+'</span>)</span></span><button class="ghost" data-domain="'+esc(k)+'" onclick="deleteOverride(this.dataset.domain)">删除</button></div>';
    }
  }
  return h;
}
async function deleteOverride(domain){
  if(!confirm('删除对 '+domain+' 的纠正，恢复默认标注吗？')) return;
  const r=await fetch('api/domain_override',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({domain:domain,clear:true})});
  const d=await r.json();
  if(!d.ok) alert('删除失败：'+(d.detail||'未知错误'));
  tick();
}
function openCorrect(site){
  const info=siteInfo(site)||{name:'',cat:'其他',risk:'风险未知'};
  let d=String(site).toLowerCase();
  const ci=d.lastIndexOf(':');
  if(ci>0){ const port=d.slice(ci+1); if(port && !isNaN(port)) d=d.slice(0,ci); }
  const sel=document.getElementById('corrCat');
  if(sel && !sel.options.length){
    for(const c of LABEL_CATS){ const o=document.createElement('option'); o.value=c; o.textContent=c; sel.appendChild(o); }
  }
  document.getElementById('corrDomain').value=registrableDomain(d);
  document.getElementById('corrName').value=info.name||'';
  if(sel) sel.value=LABEL_CATS.indexOf(info.cat)>=0?info.cat:'其他';
  document.getElementById('corrRisk').value=info.risk||'风险未知';
  const meta=(data && data.domain_meta) ? data.domain_meta[site] : null;
  document.getElementById('corrClearBtn').style.display=(meta && meta.override)?'':'none';
  document.getElementById('correctModal').style.display='flex';
}
function closeCorrect(){
  document.getElementById('correctModal').style.display='none';
}
async function saveCorrect(){
  const domain=document.getElementById('corrDomain').value.trim();
  const name=document.getElementById('corrName').value.trim();
  const cat=document.getElementById('corrCat').value;
  const risk=document.getElementById('corrRisk').value;
  if(!domain || !name){ alert('域名和名称不能为空'); return; }
  const r=await fetch('api/domain_override',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({domain:domain,name:name,cat:cat,risk:risk})});
  const d=await r.json();
  if(d.ok){ closeCorrect(); tick(); } else { alert('保存失败：'+(d.detail||'未知错误')); }
}
async function clearCorrect(){
  const domain=document.getElementById('corrDomain').value.trim();
  const r=await fetch('api/domain_override',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({domain:domain,clear:true})});
  const d=await r.json();
  if(d.ok){ closeCorrect(); tick(); } else { alert('恢复失败：'+(d.detail||'未知错误')); }
}
function ipFromSrc(s){
  if(!s) return '';
  if(s.charAt(0)==='['){
    const i=s.indexOf(']');
    if(i>0) return s.slice(1,i);
  }
  return s.split(':')[0];
}
let expanded=new Set();
let expandedIp=new Set();
let closedOpen=false;
try{ closedOpen=localStorage.getItem('panel-closed-open')==='1'; }catch(e){}
let dismissed=new Set();
function applyTheme(t){
  document.documentElement.setAttribute('data-theme',t);
  try{localStorage.setItem('panel-theme',t);}catch(e){}
  const b=document.getElementById('themeBtn');
  if(b) b.textContent = t==='light' ? '深色模式' : '浅色模式';
}
function toggleTheme(){
  const cur=document.documentElement.getAttribute('data-theme')||'dark';
  applyTheme(cur==='light'?'dark':'light');
}
function riskPill(risk){
  if(!risk) return '';
  const title=(risk.reasons||[]).join('；');
  return '<span class="riskpill risk-'+risk.level+'" title="'+esc(title)+'">'+esc(risk.label)+'</span>';
}
function streamHtml(st){
  if(!st || !st.items || !st.items.length){
    return '<div class="geo">'+(st&&st.checking?'正在从本机 IP 检测各平台，约 15 秒…':'暂无检测结果，点右上角「重新检测」')+'</div>';
  }
  const labels={ok:'解锁',partial:'仅自制',no:'未解锁',unknown:'检测受限'};
  const order={ok:0,no:1,partial:2,unknown:2};
  const sorted=st.items.slice().sort(function(a,b){
    return (order[a.status]===undefined?2:order[a.status])-(order[b.status]===undefined?2:order[b.status]);
  });
  return sorted.map(function(it){
    const region=it.region?('地区：'+(it.region_zh?it.region_zh+' ':'')+'('+it.region+')'):'地区：—';
    const method=it.method?' · '+esc(it.method):'';
    const detail=it.detail?' · '+esc(it.detail):'';
    return '<div class="streamchip st-'+it.status+'"><div class="sname"><span>'+esc(it.name)+'</span><span class="stpill st-'+it.status+'">'+(labels[it.status]||it.status)+'</span></div><div class="sregion">'+region+method+detail+'</div></div>';
  }).join('');
}
async function refreshStream(){
  try{
    const r=await fetch('api/stream_refresh',{method:'POST'});
    if(r.status===401){ alert('登录已过期，请重新登录后再试。'); return; }
    const d=await r.json();
    alert(d.detail||'已开始检测');
    if(d.ok){ setTimeout(function(){ tick(); }, 16000); }
  }catch(e){
    alert('检测请求发送失败，请稍后再试。');
  }
}
async function rebootVps(){
  if(!confirm('确定要强制重启这台 VPS 吗？重启期间代理、面板和探针会中断约 1 分钟，重启后所有服务会自动启动。')) return;
  const t=prompt('为防误触，请输入「重启」两个字确认：');
  if(t!=='重启'){ if(t!==null) alert('输入不正确，已取消重启。'); return; }
  try{
    const r=await fetch('api/reboot',{method:'POST'});
    if(r.ok) alert('已发出重启指令，VPS 正在重启。约 1 分钟后刷新页面即可。');
    else if(r.status===401) alert('登录已过期，请重新登录后再试。');
    else alert('重启指令发送失败（'+r.status+'）。');
  }catch(e){
    alert('重启指令已发送或网络中断，请等待约 1 分钟后刷新页面。');
  }
}
async function logout(){
  if(!confirm('确定要退出登录吗？')) return;
  try{ await fetch('api/logout',{method:'POST'}); }catch(e){}
  location.reload();
}
let refreshSec=2, timer=null;
function setRefresh(sec){
  let n=parseInt(sec,10);
  if(isNaN(n)) n=2;
  sec=Math.max(1,Math.min(60,n));
  refreshSec=sec;
  try{localStorage.setItem('panel-refresh-sec',String(sec));}catch(e){}
  const inp=document.getElementById('refreshSec');
  if(inp) inp.value=sec;
  if(timer) clearInterval(timer);
  timer=setInterval(tick,sec*1000);
}
const histDown=[], histUp=[], histTime=[];
let hoverIdx=-1;
function hexA(hex,a){
  const n=parseInt(hex.slice(1),16);
  return 'rgba('+((n>>16)&255)+','+((n>>8)&255)+','+(n&255)+','+a+')';
}
function smoothPath(ctx,arr,W,H,max){
  const n=arr.length;
  if(!n) return;
  const px=i=>i/Math.max(1,n-1)*W;
  const py=v=>H-(v/max)*H;
  ctx.beginPath();
  ctx.moveTo(px(0),py(arr[0]));
  for(let i=1;i<n-1;i++){
    const xc=(px(i)+px(i+1))/2, yc=(py(arr[i])+py(arr[i+1]))/2;
    ctx.quadraticCurveTo(px(i),py(arr[i]),xc,yc);
  }
  if(n>1) ctx.lineTo(px(n-1),py(arr[n-1]));
}
function fmt(b){ if(b==null||isNaN(b)) return '—'; if(b<1024) return b.toFixed(0)+' B/s'; if(b<1048576) return (b/1024).toFixed(1)+' KB/s'; return (b/1048576).toFixed(2)+' MB/s'; }
function fmtBytes(b){ if(b==null||isNaN(b)) return '—'; if(b<1024) return b.toFixed(0)+' B'; if(b<1048576) return (b/1024).toFixed(1)+' KB'; if(b<1073741824) return (b/1048576).toFixed(1)+' MB'; return (b/1073741824).toFixed(2)+' GB'; }
function fmtDur(s){ if(s==null) return '—'; s=Math.floor(s); if(s<60) return s+'s'; if(s<3600) return Math.floor(s/60)+'m'+(s%60)+'s'; return Math.floor(s/3600)+'h'+Math.floor(s%3600/60)+'m'; }
function draw(){
  const c=document.getElementById('chart'), ctx=c.getContext('2d');
  const dpr=window.devicePixelRatio||1;
  const cw=c.clientWidth||800, ch=c.clientHeight||110;
  if(c.width!==Math.round(cw*dpr)||c.height!==Math.round(ch*dpr)){
    c.width=Math.round(cw*dpr); c.height=Math.round(ch*dpr);
  }
  ctx.setTransform(dpr,0,0,dpr,0,0);
  const W=cw,H=ch;
  ctx.clearRect(0,0,W,H);
  const max=Math.max(1024,...histDown,...histUp)*1.1;
  const cs=getComputedStyle(document.documentElement);
  const downC=(cs.getPropertyValue('--down')||'#4ade80').trim();
  const upC=(cs.getPropertyValue('--up')||'#fb923c').trim();
  const muted=(cs.getPropertyValue('--muted')||'#9ca3af').trim();
  ctx.strokeStyle=muted; ctx.globalAlpha=0.18; ctx.lineWidth=1;
  [0.25,0.5,0.75].forEach(f=>{
    const y=H*f;
    ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(W,y); ctx.stroke();
  });
  ctx.globalAlpha=1;
  const series=(arr,color)=>{
    smoothPath(ctx,arr,W,H,max);
    ctx.lineTo(W,H); ctx.lineTo(0,H); ctx.closePath();
    const g=ctx.createLinearGradient(0,0,0,H);
    g.addColorStop(0,hexA(color,0.28));
    g.addColorStop(1,hexA(color,0.02));
    ctx.fillStyle=g; ctx.fill();
    smoothPath(ctx,arr,W,H,max);
    ctx.strokeStyle=color; ctx.lineWidth=2; ctx.lineJoin='round'; ctx.lineCap='round';
    ctx.stroke();
  };
  series(histDown,downC);
  series(histUp,upC);
  ctx.fillStyle=muted; ctx.font='11px system-ui,sans-serif';
  ctx.fillText(fmt(max/1.1), 6, 13);
  ctx.fillText('0', 6, H-4);
  if(hoverIdx>=0&&hoverIdx<histDown.length){
    const x=hoverIdx/Math.max(1,histDown.length-1)*W;
    ctx.strokeStyle=muted; ctx.globalAlpha=0.5; ctx.setLineDash([4,4]);
    ctx.beginPath(); ctx.moveTo(x,0); ctx.lineTo(x,H); ctx.stroke();
    ctx.setLineDash([]); ctx.globalAlpha=1;
    [[histDown,downC],[histUp,upC]].forEach(([arr,color])=>{
      const y=H-(arr[hoverIdx]/max)*H;
      ctx.beginPath(); ctx.arc(x,y,3.5,0,Math.PI*2);
      ctx.fillStyle=color; ctx.fill();
      ctx.strokeStyle='#fff'; ctx.lineWidth=1; ctx.stroke();
    });
  }
  const lg=document.getElementById('chartLegend');
  if(lg){
    const pd=Math.max(0,...histDown), pu=Math.max(0,...histUp);
    lg.innerHTML='<span><span class="dot" style="background:'+downC+'"></span>下载 · 峰值 '+fmt(pd)+'</span>'
      +'<span><span class="dot" style="background:'+upC+'"></span>上传 · 峰值 '+fmt(pu)+'</span>'
      +'<span class="geo">最近 10 分钟 · 悬停可查看某时刻的速率</span>';
  }
}
function chartHover(e){
  const c=document.getElementById('chart'), tip=document.getElementById('chartTip');
  const rect=c.getBoundingClientRect();
  const x=(e.clientX-rect.left)/rect.width;
  const n=histDown.length;
  if(!n||x<0||x>1){ hoverIdx=-1; tip.style.display='none'; draw(); return; }
  hoverIdx=Math.round(x*(n-1));
  const t=histTime[hoverIdx];
  const when=t?new Date(t*1000).toLocaleTimeString():'—';
  tip.innerHTML=when+'<br><span style="color:'+(getComputedStyle(document.documentElement).getPropertyValue('--down')||'#4ade80').trim()+'">下载 '+fmt(histDown[hoverIdx])+'</span><br><span style="color:'+(getComputedStyle(document.documentElement).getPropertyValue('--up')||'#fb923c').trim()+'">上传 '+fmt(histUp[hoverIdx])+'</span>';
  tip.style.display='block';
  const tw=tip.offsetWidth, th=tip.offsetHeight;
  let lx=e.clientX-rect.left+12, ly=e.clientY-rect.top-th-8;
  if(lx+tw>rect.width) lx=e.clientX-rect.left-tw-12;
  if(ly<0) ly=e.clientY-rect.top+12;
  tip.style.left=lx+'px'; tip.style.top=ly+'px';
  draw();
}
function chartLeave(){
  hoverIdx=-1;
  document.getElementById('chartTip').style.display='none';
  draw();
}
function geoStr(g){ if(!g) return ''; return [g.country,g.region,g.city].filter(Boolean).join(' · '); }
async function trustIp(ip){
  try{ await fetch('api/trust',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip})}); }catch(e){}
  tick();
}
function dismissAlert(ip){ dismissed.add(ip); render(); }
function dailyHtml(d){
  if(!d||!d.today) return '流量统计采集中…';
  const t=d.today;
  const tot=(t.machine.down||0)+(t.machine.up||0);
  if(tot===0&&!(d.history||[]).length) return '流量统计采集中…';
  let h='<div><b>今日总计：</b>下载 '+fmtBytes(t.machine.down)+' · 上传 '+fmtBytes(t.machine.up)+'</div>';
  h+='<div><b>VLESS 节点：</b>下载 '+fmtBytes(t.vless.down)+' · 上传 '+fmtBytes(t.vless.up)+'</div>';
  const devs=Object.keys(t.devices||{}).sort((a,b)=>((t.devices[b].down+t.devices[b].up)-(t.devices[a].down+t.devices[a].up))).slice(0,5);
  if(devs.length){
    const gm={};
    (data.rows||[]).forEach(r=>{ if(r.geo_ip&&r.geo) gm[r.geo_ip]=r.geo; });
    h+='<div><b>设备：</b>'+devs.map(ip=>{
      const g=gm[ip];
      return '<span class="mono">'+ip+'</span>'+(g?'（'+geoStr(g)+'）':'')+' 下载 '+fmtBytes(t.devices[ip].down)+' · 上传 '+fmtBytes(t.devices[ip].up);
    }).join('　')+'</div>';
  }
  if((d.history||[]).length>1){
    h+='<div><b>近 7 天：</b>'+d.history.map(x=>x.date.slice(5)+' ↓'+fmtBytes(x.down)+' ↑'+fmtBytes(x.up)).join('　')+'</div>';
  }
  return h;
}
function copyText(txt,btn){
  if(!txt) return;
  const done=()=>{ if(btn){ const o=btn.textContent; btn.textContent='已复制 ✓'; setTimeout(()=>{btn.textContent=o;},1500); } };
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(done).catch(()=>fallbackCopy(txt,done));
  } else { fallbackCopy(txt,done); }
}
function fallbackCopy(txt,done){
  try{
    const ta=document.createElement('textarea');
    ta.value=txt; ta.style.position='fixed'; ta.style.opacity='0';
    document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
  }catch(e){}
  done();
}
async function loadQr(kind){
  if(qrCache[kind]||qrLoading[kind]) return;
  qrLoading[kind]=true;
  try{
    const r=await fetch('api/qr?kind='+encodeURIComponent(kind));
    if(r.status===401){ location.reload(); return; }
    const d=await r.json();
    if(d.ok&&d.svg){ qrCache[kind]=d.svg; render(); }
  }catch(e){}
  qrLoading[kind]=false;
}
function toggleQrModule(){
  qrModuleOpen=!qrModuleOpen;
  try{ localStorage.setItem('panel-qr-open', qrModuleOpen?'1':'0'); }catch(e){}
  render();
}
function qrModuleHtml(){
  const kinds=[['vless','VLESS'],['sub','订阅']];
  let h='<div class="qrmod"><div class="chead" onclick="toggleQrModule()"><b>二维码</b><span class="ctoggle">'+(qrModuleOpen?'▼ 点击收起':'▶ 点击展开')+'</span></div>';
  if(!qrModuleOpen) return h+'</div>';
  h+='<div class="qrgrid">';
  for(const [kind,label] of kinds){
    h+='<div class="qritem"><div class="lbl">'+label+'</div><div class="qr">'+(qrCache[kind]||'<span class="loading">二维码加载中…</span>')+'</div></div>';
    if(!qrCache[kind]) loadQr(kind);
  }
  h+='</div></div>';
  return h;
}
let ipFilter='all', ipQuery='', ipSort='traffic', ipLimit=15;
function setIpFilter(f){ ipFilter=f; ipLimit=15; render(); }
function setIpQuery(q){ ipQuery=(q||'').toLowerCase(); ipLimit=15; render(); }
function setIpSort(v){ ipSort=v; ipLimit=15; render(); }
function showMoreIps(){ ipLimit+=30; render(); }
function showAllIps(){ ipLimit=100000; render(); }
function showLessIps(){ ipLimit=15; render(); }
function toggleIpstats(){
  ipstatsOpen=!ipstatsOpen;
  try{ localStorage.setItem('panel-ipstats-open', ipstatsOpen?'1':'0'); }catch(e){}
  render();
}
function nodesHtml(d){
  const nd=d.nodes;
  if(!nd||!nd.nodes||!nd.nodes.length) return '节点信息暂无';
  let h='<div class="nodes">';
  nd.nodes.forEach((n,i)=>{
    const st=n.up?'<span class="st-ok">● 运行中</span>':'<span class="st-bad">● 已停止</span>';
    let users=0;
    if(n.scheme==='hysteria2'){
      users=(d.counts&&d.counts.hy2)||0;
    }else{
      const ips=new Set();
      for(const r of (d.rows||[])){
        if(r.kind==='vless' && r.geo_ip) ips.add(r.geo_ip);
      }
      users=ips.size;
    }
    h+='<div class="node"><div class="nm">'+n.name+'　'+st+' <span class="geo">· 当前用户 '+users+' 人</span></div>'
      +'<div>'+n.proto+' · <span class="mono">'+n.addr+'</span></div>'
      +'<div class="geo">'+n.detail+'</div>'
      +'<div>今日：下载 '+fmtBytes(n.today_down)+' · 上传 '+fmtBytes(n.today_up)+'</div>'
      +'<div class="mono geo">'+n.scheme+'://••••@'+n.addr+'</div>'
      +'<div><button class="ghost" onclick="copyText(data.nodes.nodes['+i+'].link,this)">复制节点链接</button></div></div>';
  });
  h+='</div>';
  if(nd.sub && nd.sub.url){
    h+='<div class="subrow"><b>订阅：</b><span class="mono">'+nd.sub.url+'</span>　'
      +'<button class="ghost" onclick="copyText(data.nodes.sub.url,this)">复制订阅链接</button>'
      +'<div class="geo">共 '+nd.sub.count+' 个节点 · 在 v2rayN「订阅设置」中粘贴此地址即可 · 扫码可直接获取订阅地址</div></div>';
  }
  h+=qrModuleHtml();
  return h;
}
function fmtDT(ts){
  if(!ts) return '—';
  const d=new Date(ts*1000);
  if(isNaN(d)) return '—';
  const p=n=>String(n).padStart(2,'0');
  return (d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes());
}
function fmtDTs(ts){
  if(!ts) return '—';
  const d=new Date(ts*1000);
  if(isNaN(d)) return '—';
  const p=n=>String(n).padStart(2,'0');
  return (d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
}
function toggleIpDetail(ip){
  if(expandedIp.has(ip)) expandedIp.delete(ip); else expandedIp.add(ip);
  render();
}
function ipDetailHtml(r){
  const items=[];
  const add=(label,val)=>{ items.push('<span><b>'+label+'：</b>'+val+'</span>'); };
  add('IP', r.ip);
  if(r.geo) add('归属', geoStr(r.geo)+(r.geo.isp?' · '+r.geo.isp:'')+(r.geo.as?' · '+r.geo.as:''));
  add('服务', r.services.join(' · ')||'—');
  add('VLESS 连接', r.vless_conns+' 次');
  add('下载总量', fmtBytes(r.down));
  add('上传总量', fmtBytes(r.up));
  add('总时长', r.vless_conns?fmtDur(r.dur):'—');
  add('最长单次', r.vless_conns?fmtDur(r.longest):'—');
  add('首次出现', fmtDT(r.first_seen));
  add('最近出现', fmtDT(r.last_seen));
  let h='<div class="dgrid">'+items.join('')+'</div>';
  const isBlocked=(data.blocked_ips||[]).indexOf(r.ip)>=0;
  const blockBtn=isBlocked
    ? '<span class="blocked-tag">已拒绝</span><button class="btn" data-ip="'+r.ip+'" onclick="blockIp(this.dataset.ip,false)">允许该 IP 连接</button>'
    : '<button data-ip="'+r.ip+'" onclick="blockIp(this.dataset.ip,true)">拒绝该 IP 连接</button>';
  h+='<div class="nickedit"><label><b>备注：</b></label><input type="text" value="'+esc(r.nick||'')+'" placeholder="给这台设备起个名字"><button class="btn" data-ip="'+r.ip+'" onclick="saveNick(this)">保存备注</button><button data-ip="'+r.ip+'" onclick="killIp(this.dataset.ip)">断开该 IP 全部连接</button>'+blockBtn+'</div>';
  if(r.history&&r.history.length){
    h+='<div style="margin-top:8px"><b>行为记录（最近 '+r.history.length+' 条，已完成的访问）：</b>'
      +'<table class="hist"><thead><tr><th>时间</th><th>目标</th><th>下载</th><th>上传</th><th>时长</th></tr></thead><tbody>';
    for(const e of r.history){
      h+='<tr><td>'+fmtDTs(e.t)+'</td><td class="mono">'+esc(e.site)+siteLabel(e.site)+'</td><td>'+fmtBytes(e.down)+'</td><td>'+fmtBytes(e.up)+'</td><td>'+fmtDur(e.dur)+'</td></tr>';
    }
    h+='</tbody></table></div>';
  } else {
    h+='<div style="margin-top:6px"><span class="geo">暂无行为记录（连接关闭后这里会记录访问的网站）</span></div>';
  }
  return h;
}
function ipstatsHtml(d){
  const s=d.ipstats;
  const n=s&&s.ips?s.ips.length:0;
  const arrow=ipstatsOpen?'▼':'▶';
  let h='<div class="chead" onclick="toggleIpstats()"><b>IP 统计（'+n+' 个 IP）</b><span class="ctoggle">'+arrow+' 点击'+(ipstatsOpen?'收起':'展开')+'</span></div>';
  if(!ipstatsOpen) return h;
  if(!s||!s.ips) return h+'<div class="geo">IP 统计采集中…</div>';
  if(!s.ips.length) return h+'<div class="geo">暂无 IP 统计（有设备连接后这里会累计）</div>';
  h+='<div>共 '+s.total_ips+' 个 IP · '+s.total_conns+' 次连接 · 下载 '+fmtBytes(s.total_down)+' · 上传 '+fmtBytes(s.total_up)+' · 总时长 '+fmtDur(s.total_dur)+'　<span class="geo">为累计值，●在线表示当前有 VLESS 实时连接；只显示最近 30 天内出现过的 IP</span></div>';
  const counts={all:s.ips.length,high:0,medium:0,low:0,online:0};
  for(const r of s.ips){
    const lv=r.risk?r.risk.level:'unknown';
    if(counts[lv]!==undefined) counts[lv]++;
    if(r.online) counts.online++;
  }
  for(const k in counts){
    const el=document.getElementById('ipf-'+k);
    if(el) el.textContent='('+counts[k]+')';
  }
  document.querySelectorAll('.ipf').forEach(function(b){
    b.classList.toggle('active', b.dataset.f===ipFilter);
  });
  let list=s.ips.filter(function(r){
    if(ipFilter==='online' && !r.online) return false;
    if(ipFilter!=='all' && ipFilter!=='online' && (!r.risk || r.risk.level!==ipFilter)) return false;
    if(ipQuery){
      const g=r.geo||{};
      const hay=(r.ip+' '+(g.country||'')+' '+(g.region||'')+' '+(g.city||'')+' '+(g.isp||'')+' '+(r.nick||'')+' '+((r.domains||[]).map(function(x){return x.d;}).join(' '))).toLowerCase();
      if(hay.indexOf(ipQuery)<0) return false;
    }
    return true;
  });
  const riskOrder={high:0,medium:1,low:2,blocked:3,unknown:4};
  list=list.slice().sort(function(a,b){
    if(ipSort==='recent') return (b.last_seen||0)-(a.last_seen||0);
    if(ipSort==='conns') return (b.vless_conns||0)-(a.vless_conns||0);
    if(ipSort==='risk') return (riskOrder[a.risk?a.risk.level:'unknown']||4)-(riskOrder[b.risk?b.risk.level:'unknown']||4);
    return ((b.down||0)+(b.up||0))-((a.down||0)+(a.up||0));
  });
  const total=list.length;
  const shown=list.slice(0,ipLimit);
  h+='<div class="geo" style="margin:6px 0">当前显示 '+shown.length+' / '+total+' 个 IP</div>';
  h+='<table><thead><tr><th>IP（归属）</th><th>服务</th><th>连接</th><th>流量 ↓ / ↑</th><th>总时长</th><th>首次 / 最近</th><th>访问内容</th></tr></thead><tbody>';
  for(const r of shown){
    const geo=r.geo?geoStr(r.geo)+(r.geo.isp?' · '+r.geo.isp:''):'';
    const parts=[];
    if(r.vless_conns) parts.push('VLESS '+r.vless_conns);
    const conns=parts.length?parts.join(' · '):'—';
    const flow=(r.vless_conns||r.down||r.up)?('↓ '+fmtBytes(r.down)+' / ↑ '+fmtBytes(r.up)):'—';
    const dur=r.vless_conns?fmtDur(r.dur):'—';
    const top=(r.domains&&r.domains.length)?r.domains.slice(0,2).map(x=>esc(x.d)+siteLabel(x.d)+'×'+x.n).join('<br>'):'—';
    const nick=r.nick?' <span class="nick">'+esc(r.nick)+'</span>':'';
    const blk=(data.blocked_ips||[]).indexOf(r.ip)>=0?' <span class="blocked-tag">已拒绝</span>':'';
    h+='<tr><td class="src" data-ip="'+r.ip+'" title="点击查看详情" onclick="toggleIpDetail(this.dataset.ip)"><span class="mono">'+r.ip+'</span>'+nick+blk+(r.online?' <span class="online">●在线</span>':'')+riskPill(r.risk)+(geo?'<br><span class="geo">'+geo+'</span>':'')+'</td>'
      +'<td>'+(r.services.join(' · ')||'—')+'</td>'
      +'<td>'+conns+'</td>'
      +'<td>'+flow+'</td>'
      +'<td>'+dur+'</td>'
      +'<td>'+fmtDT(r.first_seen)+'<br>'+fmtDT(r.last_seen)+'</td>'
      +'<td>'+top+'</td></tr>';
    if(expandedIp.has(r.ip)){
      h+='<tr class="detail-row"><td colspan="7">'+ipDetailHtml(r)+'</td></tr>';
    }
  }
  h+='</tbody></table>';
  if(total>shown.length){
    h+='<div class="ipmore"><button class="ghost" onclick="showMoreIps()">显示更多（还有 '+(total-shown.length)+' 个）</button><button class="ghost" onclick="showAllIps()">显示全部</button></div>';
  }else if(total>15){
    h+='<div class="ipmore"><button class="ghost" onclick="showLessIps()">收起列表</button></div>';
  }
  return h;
}
function renderAlerts(){
  const al=document.getElementById('alerts');
  if(!al) return;
  const list=(data.alerts||[]).filter(a=>!dismissed.has(a.key||a.ip));
  al.innerHTML=list.map(a=>{
    if(a.kind==='anomaly'){
      return '<div class="alert warn"><b>⚠ '+esc(a.msg)+'</b>'
        +'<button class="ghostbtn" data-key="'+a.key+'" onclick="dismissAlert(this.dataset.key)">知道了</button></div>';
    }
    const g=a.geo?geoStr(a.geo)+(a.geo.isp?' · '+a.geo.isp:''):'';
    const when=new Date(a.first_seen*1000).toLocaleTimeString();
    const nick=(data.nicknames||{})[a.ip];
    return '<div class="alert"><b>发现新设备：</b><span class="mono">'+a.ip+'</span>'+(nick?'（<span class="nick">'+esc(nick)+'</span>）':'')+' 通过 '+a.service+' 连接'+(g?'（'+g+'）':'')+' · '+when+' 首次出现'
      +'<button data-ip="'+a.ip+'" onclick="trustIp(this.dataset.ip)">信任此设备</button>'
      +'<button class="ghostbtn" data-key="'+(a.key||a.ip)+'" onclick="dismissAlert(this.dataset.key)">忽略</button></div>';
  }).join('');
}
function fmtUptime(s){
  if(s==null) return '—';
  s=Math.floor(s);
  const d=Math.floor(s/86400), h=Math.floor(s%86400/3600), m=Math.floor(s%3600/60);
  if(d>0) return d+'天'+h+'小时';
  if(h>0) return h+'小时'+m+'分';
  return m+'分';
}
function barCls(p){
  if(p==null) return '';
  return p>=90?'bad':(p>=70?'warn':'');
}
function hwHtml(d){
  const hw=d.hw||{};
  if(!hw||Object.keys(hw).length===0) return '硬件负载采集中…';
  const cpuBar=hw.cpu_pct!=null?'<div class="bar"><div class="barfill '+barCls(hw.cpu_pct)+'" style="width:'+Math.min(100,hw.cpu_pct)+'%"></div></div>':'';
  const memBar=hw.mem_pct!=null?'<div class="bar"><div class="barfill '+barCls(hw.mem_pct)+'" style="width:'+Math.min(100,hw.mem_pct)+'%"></div></div>':'';
  const diskBar=hw.disk_pct!=null?'<div class="bar"><div class="barfill '+barCls(hw.disk_pct)+'" style="width:'+Math.min(100,hw.disk_pct)+'%"></div></div>':'';
  const load=hw.load1!=null?hw.load1.toFixed(2)+' / '+hw.load5.toFixed(2)+' / '+hw.load15.toFixed(2):'—';
  const cpuPct=hw.cpu_pct!=null?hw.cpu_pct.toFixed(1)+'%':'采集中…';
  const mem=hw.mem_total?fmtBytes(hw.mem_used)+' / '+fmtBytes(hw.mem_total):'—';
  const disk=hw.disk_total?fmtBytes(hw.disk_used)+' / '+fmtBytes(hw.disk_total):'—';
  const swap=hw.swap_total?fmtBytes(hw.swap_used)+' / '+fmtBytes(hw.swap_total):'未启用';
  return '<div class="hwcard"><div class="lbl">CPU · '+hw.cpus+' 核</div><div class="big">'+cpuPct+'</div>'+cpuBar+'<div class="sub">负载 '+load+'</div></div>'
    +'<div class="hwcard"><div class="lbl">内存</div><div class="big">'+(hw.mem_pct!=null?hw.mem_pct.toFixed(1)+'%':'—')+'</div>'+memBar+'<div class="sub">'+mem+' · 可用 '+fmtBytes(hw.mem_avail)+'</div></div>'
    +'<div class="hwcard"><div class="lbl">磁盘 /</div><div class="big">'+(hw.disk_pct!=null?hw.disk_pct.toFixed(1)+'%':'—')+'</div>'+diskBar+'<div class="sub">'+disk+' · 空闲 '+fmtBytes(hw.disk_free)+'</div></div>'
    +'<div class="hwcard"><div class="lbl">运行时间</div><div class="big">'+fmtUptime(hw.uptime)+'</div><div class="sub">Swap '+swap+'</div></div>';
}
function statusHtml(d){
  let h='';
  if(d.services){
    h+='<b>服务：</b>'+Object.entries(d.services).map(([k,v])=>'<span class="'+(v?'ok':'bad')+'">'+k+' '+(v?'✓':'✗')+'</span>').join(' · ');
  }
  if(d.sources){
    h+='　<b>数据源：</b>'+Object.entries(d.sources).map(([k,v])=>'<span class="'+(v?'ok':'bad')+'">'+k+' '+(v?'✓':'✗')+'</span>').join(' · ');
  }
  if(d.cert){
    const c=d.cert;
    const warn=c.days<30;
    h+='　<b>证书：</b><span class="'+(warn?'bad':'ok')+'">有效期至 '+c.end+'（剩余 '+c.days+' 天）</span>';
  }
  return h||'服务状态检查中…';
}
function toggleTopdom(){
  topdomOpen=!topdomOpen;
  try{ localStorage.setItem('panel-topdom-open', topdomOpen?'1':'0'); }catch(e){}
  render();
}
function topdomHtml(d){
  const list=d.top_domains||[];
  const arrow=topdomOpen?'▼':'▶';
  let h='<div class="chead" onclick="toggleTopdom()"><b>热门网站（访问次数前 10）</b><span class="ctoggle">'+arrow+' 点击'+(topdomOpen?'收起':'展开')+'</span></div>';
  if(!topdomOpen) return h;
  if(!list.length) return h+'<div class="geo">暂无访问记录（有设备通过节点访问网站后这里会排行）</div>';
  h+=list.map((t,i)=>'<div class="trow"><span><span class="rank">'+(i+1)+'.</span> <span class="mono">'+esc(t.d)+'</span>'+siteLabel(t.d)+'</span><span class="geo">'+t.n+' 次 · '+t.ips+' 个 IP</span></div>').join('');
  return h;
}
function toggleF2b(){
  f2bOpen=!f2bOpen;
  try{ localStorage.setItem('panel-f2b-open', f2bOpen?'1':'0'); }catch(e){}
  render();
}
function f2bHtml(d){
  const f=d.fail2ban||{};
  const list=f.banned||[];
  const arrow=f2bOpen?'▼':'▶';
  let h='<div class="chead" onclick="toggleF2b()"><b>fail2ban 封禁列表（'+list.length+' 个 IP）</b><span class="ctoggle">'+arrow+' 点击'+(f2bOpen?'收起':'展开')+'</span></div>';
  if(!f2bOpen) return h;
  h+='<div class="geo">SSH 爆破防护：5 次失败封 1 小时 · 累计失败 '+(f.total_failed||0)+' 次 · 累计封禁 '+(f.total_banned||0)+' 个 IP</div>';
  if(!list.length) return h+'<div class="geo">当前没有被封禁的 IP</div>';
  h+=list.map((b,i)=>'<div class="trow"><span><span class="rank">'+(i+1)+'.</span> <span class="mono">'+esc(b.ip)+'</span>'+(b.geo?' <span class="geo">'+geoStr(b.geo)+(b.geo.isp?' · '+b.geo.isp:'')+'</span>':'')+'</span><span class="geo">已封禁</span></div>').join('');
  return h;
}
function toggleSvcman(){
  svcmanOpen=!svcmanOpen;
  try{ localStorage.setItem('panel-svcman-open', svcmanOpen?'1':'0'); }catch(e){}
  render();
}
function svcmanHtml(d){
  const sv=d.services||{};
  const names=Object.keys(sv);
  const arrow=svcmanOpen?'▼':'▶';
  let h='<div class="chead" onclick="toggleSvcman()"><b>服务管理</b><span class="ctoggle">'+arrow+' 点击'+(svcmanOpen?'收起':'展开')+'</span></div>';
  if(!svcmanOpen) return h;
  if(!names.length) return h+'<div class="geo">服务状态采集中…</div>';
  h+=names.map(k=>'<div class="svcrow"><span>'+k+' <span class="'+(sv[k]?'ok':'bad')+'">'+(sv[k]?'● 运行中':'● 已停止')+'</span></span>'+((k==='SSH'||k==='xray')?'':'<button data-svc="'+k+'" onclick="restartSvc(this.dataset.svc)">重启</button>')+'</div>').join('');
  h+='<div class="geo">重启会短暂中断对应服务（重启 x-ui 会断开全部 VLESS 连接），SSH 与面板自身不能从这里重启。</div>';
  return h;
}
async function restartSvc(name){
  if(!confirm('确定重启 '+name+' 吗？重启期间对应服务会短暂中断。')) return;
  const r=await fetch('api/restart',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({service:name})});
  const d=await r.json();
  alert(d.ok?('已重启：'+(d.detail||name)):'重启失败：'+(d.detail||'未知错误'));
  tick();
}
function toggleExport(){
  exportOpen=!exportOpen;
  try{ localStorage.setItem('panel-export-open', exportOpen?'1':'0'); }catch(e){}
  const b=document.getElementById('exportBody');
  const t=document.getElementById('exportToggle');
  if(b) b.style.display=exportOpen?'block':'none';
  if(t) t.textContent=exportOpen?'▼ 点击收起':'▶ 点击展开';
}
function toggleNotify(){
  notifyOpen=!notifyOpen;
  try{ localStorage.setItem('panel-notify-open', notifyOpen?'1':'0'); }catch(e){}
  const b=document.getElementById('notifyBody');
  const t=document.getElementById('notifyToggle');
  if(b) b.style.display=notifyOpen?'block':'none';
  if(t) t.textContent=notifyOpen?'▼ 点击收起':'▶ 点击展开';
}
function ntfTypeChange(){
  const t=document.getElementById('ntfType').value;
  document.getElementById('ntfBarkRow').style.display=t==='bark'?'flex':'none';
  document.getElementById('ntfTgRow').style.display=t==='telegram'?'flex':'none';
  document.getElementById('ntfTgRow2').style.display=t==='telegram'?'flex':'none';
  document.getElementById('ntfHookRow').style.display=t==='webhook'?'flex':'none';
}
async function loadNotifyCfg(){
  try{
    const r=await fetch('api/notify_config');
    if(r.status===401){ location.reload(); return; }
    const d=await r.json();
    const c=d.config||{};
    document.getElementById('ntfEnabled').checked=!!c.enabled;
    document.getElementById('ntfType').value=c.type||'bark';
    document.getElementById('ntfBark').value=c.bark_key||'';
    document.getElementById('ntfTgToken').value=c.tg_token||'';
    document.getElementById('ntfTgChat').value=c.tg_chat_id||'';
    document.getElementById('ntfHook').value=c.webhook_url||'';
    ntfTypeChange();
  }catch(e){}
}
async function saveNotifyCfg(){
  const cfg={enabled:document.getElementById('ntfEnabled').checked,
    type:document.getElementById('ntfType').value,
    bark_key:document.getElementById('ntfBark').value,
    tg_token:document.getElementById('ntfTgToken').value,
    tg_chat_id:document.getElementById('ntfTgChat').value,
    webhook_url:document.getElementById('ntfHook').value};
  const r=await fetch('api/notify_config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(cfg)});
  const d=await r.json();
  document.getElementById('ntfMsg').textContent=d.ok?'已保存':'保存失败';
}
async function testNotify(){
  const m=document.getElementById('ntfMsg');
  m.textContent='发送中…';
  const r=await fetch('api/notify_test',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  const d=await r.json();
  m.textContent=d.ok?'已发送，请查看手机':'发送失败：'+(d.detail||'未知错误');
}
async function saveNick(btn){
  const ip=btn.dataset.ip;
  const inp=btn.parentElement.querySelector('input[type=text]');
  if(!inp) return;
  const r=await fetch('api/nickname',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip,name:inp.value})});
  const d=await r.json();
  if(d.ok) tick(); else alert('保存失败');
}
async function killIp(ip){
  const nick=(data.nicknames||{})[ip];
  const label=nick?nick+'（'+ip+'）':ip;
  if(!confirm('确定断开 '+label+' 的全部实时 VLESS 连接吗？')) return;
  const r=await fetch('api/kill_ip',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip})});
  const d=await r.json();
  alert(d.ok?('已断开 '+d.killed+' 条连接'):('没有断开：'+(d.detail||'未知错误')));
  tick();
}
async function blockIp(ip, block){
  const nick=(data.nicknames||{})[ip];
  const label=nick?nick+'（'+ip+'）':ip;
  if(block){
    if(!confirm('确定拒绝 '+label+' 的所有连接吗？拒绝后该 IP 将无法通过本节点代理上网（VLESS 和 HY2 都会被拦在防火墙外），现有连接也会被断开。注意：如果这是你自己的 IP，你也会被拦在外面（面板也打不开），需要换个网络或用 SSH 登录服务器解除。')) return;
  }else{
    if(!confirm('确定允许 '+label+' 重新连接吗？')) return;
  }
  const r=await fetch('api/block_ip',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip,block:block})});
  const d=await r.json();
  alert(d.ok?(d.detail||'完成'):('操作失败：'+(d.detail||'未知错误')));
  tick();
}
function toggleClosed(){
  closedOpen=!closedOpen;
  try{ localStorage.setItem('panel-closed-open', closedOpen?'1':'0'); }catch(e){}
  render();
}
function closedHtml(d){
  const list=d.closed||[];
  const arrow=closedOpen?'▼':'▶';
  let h='<div class="chead" onclick="toggleClosed()"><b>最近断开（'+list.length+' 条）</b><span class="ctoggle">'+arrow+' 点击'+(closedOpen?'收起':'展开')+'</span></div>';
  if(!list.length){
    if(closedOpen) h+='<div class="geo">暂无记录</div>';
    return h;
  }
  if(!closedOpen) return h;
  h+=list.slice(0,10).map(c=>{
    const when=new Date(c.closed*1000).toLocaleTimeString();
    const dur=c.duration!=null?fmtDur(c.duration):'—';
    const nk=(data.nicknames||{})[ipFromSrc(c.src)];
    return '<div class="crow">'+when+' · '+c.service+' · <span class="mono">'+c.src+'</span>'+(nk?' <span class="nick">'+esc(nk)+'</span>':'')+' → '+(c.website||c.target)+' · 下载 '+fmtBytes(c.down_total)+' · 上传 '+fmtBytes(c.up_total)+' · 时长 '+dur+'</div>';
  }).join('');
  return h;
}
function toggleDetail(kind,key){
  const k=kind+'|'+key;
  if(expanded.has(k)){ expanded.delete(k); } else { expanded.add(k); }
  render();
}
function fmtTime(iso){
  if(!iso||iso==='—') return '—';
  const d=new Date(iso);
  return isNaN(d)? iso : d.toLocaleString();
}
function detailHtml(r){
  const items=[];
  const add=(label,val)=>{ items.push('<span><b>'+label+'：</b>'+val+'</span>'); };
  add('来源', r.src+(r.geo?'（'+geoStr(r.geo)+(r.geo.isp?' · '+r.geo.isp:'')+'）':''));
  if(r.geo&&r.geo.as) add('AS 号', r.geo.as);
  if(r.geo&&r.geo.timezone) add('时区', r.geo.timezone);
  add('服务', r.service);
  add('目标', r.target);
  add('协议', r.proto);
  add('上传总量', fmtBytes(r.up_total));
  add('下载总量', fmtBytes(r.down_total));
  add('实时下载', fmt(r.down));
  add('实时上传', fmt(r.up));
  add('连接时长', fmtDur(r.duration));
  add('归属', r.owner);
  if(r.detail){
    for(const k of Object.keys(r.detail)){
      let v=r.detail[k];
      if(k==='开始时间'){ v=fmtTime(v); }
      items.push('<span><b>'+k+'：</b>'+v+'</span>');
    }
  }
  if(r.kind==='sys'){
    add('本地地址', r.src);
    add('对端地址', r.target);
    if(r.geo){ add('对端位置', geoStr(r.geo)+(r.geo.isp?' · '+r.geo.isp:'')); }
    add('进程', r.proc||'—');
  }
  return '<div class="dgrid">'+items.join('')+'</div>';
}
let rtFilter='all', rtSort='rate', rtLimit=15;
function setRtFilter(f){ rtFilter=f; rtLimit=15; render(); }
function setRtSort(v){ rtSort=v; rtLimit=15; render(); }
function showMoreRt(){ rtLimit+=30; render(); }
function showAllRt(){ rtLimit=100000; render(); }
function showLessRt(){ rtLimit=15; render(); }
function render(){
  if(!data) return;
  const q=(document.getElementById('filter').value||'').toLowerCase();
  const rtCounts={all:data.rows.length,vless:0,sys:0,high:0,medium:0,low:0};
  for(const r of data.rows){
    if(rtCounts[r.kind]!==undefined) rtCounts[r.kind]++;
    const lv=r.risk?r.risk.level:'unknown';
    if(rtCounts[lv]!==undefined) rtCounts[lv]++;
  }
  for(const k in rtCounts){
    const el=document.getElementById('rtf-'+k);
    if(el) el.textContent='('+rtCounts[k]+')';
  }
  document.querySelectorAll('.rtf').forEach(function(b){
    b.classList.toggle('active', b.dataset.f===rtFilter);
  });
  let rows=data.rows.filter(r=>!q || (r.src+' '+r.target+' '+(r.proc||'')+' '+(r.service||'')).toLowerCase().includes(q));
  rows=rows.filter(function(r){
    if(rtFilter==='all') return true;
    if(rtFilter==='vless' || rtFilter==='sys') return r.kind===rtFilter;
    return r.risk && r.risk.level===rtFilter;
  });
  const rtRiskOrder={high:0,medium:1,low:2,blocked:3,unknown:4};
  rows=rows.slice().sort(function(a,b){
    if(rtSort==='traffic') return ((b.down_total||0)+(b.up_total||0))-((a.down_total||0)+(a.up_total||0));
    if(rtSort==='duration') return (b.duration||0)-(a.duration||0);
    if(rtSort==='risk') return (rtRiskOrder[a.risk?a.risk.level:'unknown']||4)-(rtRiskOrder[b.risk?b.risk.level:'unknown']||4);
    return ((b.down||0)+(b.up||0))-((a.down||0)+(a.up||0));
  });
  const rtTotal=rows.length;
  rows=rows.slice(0,rtLimit);
  const rtMore=document.getElementById('rtMore');
  if(rtMore){
    if(rtTotal>rows.length){
      rtMore.innerHTML='<div class="ipmore"><span class="geo">当前显示 '+rows.length+' / '+rtTotal+' 条</span><button class="ghost" onclick="showMoreRt()">显示更多</button><button class="ghost" onclick="showAllRt()">显示全部</button></div>';
    }else if(rtTotal>15){
      rtMore.innerHTML='<div class="ipmore"><span class="geo">当前显示 '+rows.length+' / '+rtTotal+' 条</span><button class="ghost" onclick="showLessRt()">收起列表</button></div>';
    }else{
      rtMore.innerHTML='';
    }
  }
  const tb=document.getElementById('rows');
  let html='';
  for(const r of rows){
    const tagCls=r.kind==='vless'?'vless':(r.kind==='hy2'?'hy2':'sys');
    const kill=r.killable?'<button data-kind="'+r.kind+'" data-key="'+r.key+'" data-src="'+r.src+'" onclick="killConn(this.dataset.kind,this.dataset.key,this.dataset.src)">断开</button>':'<span class="geo">—</span>';
    let nickHtml='';
    if(r.kind==='vless'&&r.geo_ip){
      const nk=(data.nicknames||{})[r.geo_ip];
      if(nk) nickHtml=' <span class="nick">'+esc(nk)+'</span>';
    }
    html+='<tr><td class="src" data-kind="'+r.kind+'" data-key="'+r.key+'" title="点击查看详情" onclick="toggleDetail(this.dataset.kind,this.dataset.key)"><span class="mono">'+r.src+'</span>'+nickHtml+riskPill(r.risk)+(r.geo?'<br><span class="geo">'+geoStr(r.geo)+'</span>'+(r.geo.isp?'<br><span class="geo">'+r.geo.isp+(r.geo.as?' · '+r.geo.as:'')+'</span>':''):'')+'</td>'
      +'<td><span class="tag '+tagCls+'">'+r.service+'</span></td>'
      +'<td>'+(r.website?'<span class="mono">'+r.website+'</span><br><span class="geo">'+r.target+'</span>':'<span class="mono">'+r.target+'</span>')+'</td>'
      +'<td>'+r.proto+'</td><td>'+fmtBytes(r.up_total)+'</td><td>'+fmtBytes(r.down_total)+'</td>'
      +'<td><span class="down">'+fmt(r.down)+'</span> / <span class="up">'+fmt(r.up)+'</span></td>'
      +'<td>'+fmtDur(r.duration)+'</td><td>'+r.owner+'</td><td>'+kill+'</td></tr>';
    if(expanded.has(r.kind+'|'+r.key)){
      html+='<tr class="detail-row"><td colspan="10">'+detailHtml(r)+'</td></tr>';
    }
  }
  tb.innerHTML=html||'<tr><td colspan="10">没有匹配的连接</td></tr>';
  const dy=document.getElementById('daily');
  if(dy) dy.innerHTML=dailyHtml(data.daily);
  const sl=document.getElementById('statusline');
  if(sl) sl.innerHTML=statusHtml(data);
  const sm=document.getElementById('svcman');
  if(sm) sm.innerHTML=svcmanHtml(data);
  const hw=document.getElementById('hw');
  if(hw) hw.innerHTML=hwHtml(data);
  const nd=document.getElementById('nodes');
  if(nd) nd.innerHTML=nodesHtml(data);
  const td=document.getElementById('topdom');
  if(td) td.innerHTML=topdomHtml(data);
  const fb=document.getElementById('f2b');
  if(fb) fb.innerHTML=f2bHtml(data);
  const ip=document.getElementById('ipstats');
  if(ip) ip.innerHTML=ipstatsHtml(data);
  const ipt=document.getElementById('ipstatsTools');
  if(ipt) ipt.style.display=ipstatsOpen?'flex':'none';
  const cl=document.getElementById('closed');
  if(cl) cl.innerHTML=closedHtml(data);
  const lm=document.getElementById('labelmod');
  if(lm) lm.innerHTML=labelHtml(data);
  const sg=document.getElementById('streamGrid');
  if(sg) sg.innerHTML=streamHtml(data.stream);
  const stt=document.getElementById('streamTime');
  if(stt && data.stream){
    stt.textContent=data.stream.checking?'· 检测中…':(data.stream.time?'· 检测于 '+new Date(data.stream.time*1000).toLocaleString():'');
  }
  renderAlerts();
}
async function killConn(kind,key,src){
  if(!confirm('确定断开这条连接吗？['+src+']')) return;
  const r=await fetch('api/kill',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind:kind,key:key})});
  const d=await r.json();
  alert(d.ok?'已断开':'断开失败：'+(d.detail||'未知错误'));
  tick();
}
async function tick(){
  try{
    const r=await fetch('api/unified');
    if(r.status===401){ location.reload(); return; }
    const d=await r.json(); data=d;
    const live=new Set(d.rows.map(r=>r.kind+'|'+r.key));
    for(const k of Array.from(expanded)){ if(!live.has(k)){ expanded.delete(k); } }
    document.getElementById('down').textContent=fmt(d.down);
    document.getElementById('up').textContent=fmt(d.up);
    document.getElementById('counts').textContent='VLESS '+d.counts.vless+' · 系统 '+d.counts.sys;
    document.getElementById('ts').textContent=new Date(d.time*1000).toLocaleTimeString();
    histDown.push(d.down); histUp.push(d.up); histTime.push(d.time);
    if(histDown.length>300){histDown.shift();histUp.shift();histTime.shift();}
    draw(); render();
  }catch(e){
    document.getElementById('rows').innerHTML='<tr><td colspan="10">加载失败：'+e+'，请刷新页面重试</td></tr>';
  }
}
function toTop(){
  const reduce=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  window.scrollTo({top:0,behavior:reduce?'auto':'smooth'});
}
window.addEventListener('scroll',function(){
  const b=document.getElementById('toTop');
  if(b) b.classList.toggle('show',window.scrollY>400);
},{passive:true});
applyTheme(document.documentElement.getAttribute('data-theme')||'dark');
let savedSec='2'; try{ savedSec=localStorage.getItem('panel-refresh-sec')||'2'; }catch(e){}
setRefresh(savedSec);
if(exportOpen){ const b=document.getElementById('exportBody'); const t=document.getElementById('exportToggle'); if(b) b.style.display='block'; if(t) t.textContent='▼ 点击收起'; }
if(notifyOpen){ const b=document.getElementById('notifyBody'); const t=document.getElementById('notifyToggle'); if(b) b.style.display='block'; if(t) t.textContent='▼ 点击收起'; }
loadNotifyCfg();
const _cv=document.getElementById('chart');
if(_cv){ _cv.addEventListener('mousemove',chartHover); _cv.addEventListener('mouseleave',chartLeave); }
tick();
</script>
</body>
</html>
"""

# ---------- shared state ----------
prev_dev = None
prev_dev_t = None
prev_flow = {}
prev_vless = {}
prev_hy2 = {}
xui_ok = False
f2b_ok = False
access_ok = False
xray_ok = False
geo_ok = False
svc_cache = {"time": 0, "status": {}}
closed_lock = threading.Lock()
closed_list = []
vless_seen = {}
CLOSED_FILE = "/etc/traffic-panel/closed.json"
ACC_START = time.time()
ipstats = {}   # ip -> per-IP stats record
IPSTATS_FILE = "/etc/traffic-panel/ipstats.json"
ipstats_lock = threading.Lock()
geo_cache = {}
geo_lock = threading.Lock()
geo_last_batch = 0.0
GEO_CACHE_FILE = "/etc/traffic-panel/geo_cache.json"


def load_geo_cache():
    global geo_cache
    try:
        with open(GEO_CACHE_FILE) as f:
            data = json.load(f)
        if isinstance(data, dict):
            geo_cache = data
    except Exception:
        geo_cache = {}


def save_geo_cache():
    try:
        with geo_lock:
            items = list(geo_cache.items())
        if len(items) > 5000:
            items = items[-5000:]
        tmp = GEO_CACHE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(dict(items), f, ensure_ascii=False)
        os.replace(tmp, GEO_CACHE_FILE)
        try:
            os.chmod(GEO_CACHE_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass
hy2_ips_cache = {"time": 0, "ips": []}

# ---------- device nicknames ----------
NICK_FILE = "/etc/traffic-panel/nicknames.json"
nicknames = {}
nick_lock = threading.Lock()

# ---------- push notifications ----------
NOTIFY_FILE = "/etc/traffic-panel/notify.json"
notify_cfg = {}
notify_lock = threading.Lock()
notified_new = set()        # IPs already push-notified as new device
notified_anomaly = set()    # (date, key) already push-notified as anomaly
notified_svc = {}           # service -> last notified "down" state (bool)
ANOMALY_IP_DAY_GB = 3       # single IP today download over this -> anomaly
ANOMALY_MACHINE_DAY_GB = 10  # whole machine today download over this -> anomaly
cert_cache = {"time": 0, "info": None}


def dev_bytes():
    with open("/proc/net/dev") as f:
        for line in f:
            if line.strip().startswith(IFACE + ":"):
                p = line.split(":")[1].split()
                return int(p[0]), int(p[8])
    return 0, 0


def _get_json(url, headers=None, timeout=5):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


# ---------- daily traffic + known devices ----------
DAILY_FILE = "/etc/traffic-panel/daily.json"
KNOWN_FILE = "/etc/traffic-panel/known_ips.json"
daily_lock = threading.Lock()
daily = {"days": {}}
known_ips = {}
new_seen = {}
seed_done = False
acc_last = {"machine": None, "vless": {}, "hy2": {}}


def _today():
    return time.strftime("%Y-%m-%d", time.localtime())


def _add(day, section, up, down, device=None):
    with daily_lock:
        d = daily["days"].setdefault(day, {"machine": {"up": 0, "down": 0},
                                           "vless": {"up": 0, "down": 0},
                                           "hy2": {"up": 0, "down": 0},
                                           "devices": {}})
        d[section]["up"] += up
        d[section]["down"] += down
        if device:
            dev = d["devices"].setdefault(device, {"up": 0, "down": 0})
            dev["up"] += up
            dev["down"] += down


def load_daily():
    global daily
    try:
        with open(DAILY_FILE) as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("days"), dict):
            keep = sorted(data["days"])[-30:]
            daily = {"days": {k: data["days"][k] for k in keep}}
    except Exception:
        pass


def save_daily():
    try:
        with daily_lock:
            data = {"days": {k: daily["days"][k] for k in sorted(daily["days"])[-30:]}}
        tmp = DAILY_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, DAILY_FILE)
    except Exception:
        pass


def load_known():
    global known_ips
    try:
        with open(KNOWN_FILE) as f:
            data = json.load(f)
        known_ips = data if isinstance(data, dict) else {}
    except Exception:
        known_ips = {}


def save_known():
    try:
        tmp = KNOWN_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(known_ips, f)
        os.replace(tmp, KNOWN_FILE)
    except Exception:
        pass


# ---------- IP blocklist (nftables) ----------
# 拒绝某个 IP 的所有代理连接：在 nftables 里丢弃该 IP 到代理端口的包
# （TCP 443 VLESS + UDP 20000-20500 HY2）。SSH(22)/HTTP(80) 不拦，
# 误封自己时还能用 SSH 解除。封禁列表持久化，面板启动时重应用到 nft。
BLOCKED_FILE = "/etc/traffic-panel/blocked_ips.json"
blocked_ips = {}  # ip -> {"blocked_at": ts}
blocked_lock = threading.Lock()
BLOCK_TCP_PORTS = "443"
BLOCK_UDP_PORTS = "20000-20500"


def load_blocked():
    global blocked_ips
    try:
        with open(BLOCKED_FILE) as f:
            data = json.load(f)
        blocked_ips = data if isinstance(data, dict) else {}
    except Exception:
        blocked_ips = {}


def save_blocked():
    try:
        tmp = BLOCKED_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(blocked_ips, f)
        os.replace(tmp, BLOCKED_FILE)
        try:
            os.chmod(BLOCKED_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _nft(args):
    try:
        r = subprocess.run(["nft"] + args, capture_output=True, text=True, timeout=10)
        return r.returncode == 0, (r.stderr or r.stdout or "").strip()
    except Exception as e:
        return False, str(e)


def _ensure_block_infra():
    """建好 panel_block 表/集合/链/丢弃规则。已存在则跳过，避免重启时短暂放行。"""
    ok, out = _nft(["list", "chain", "inet", "panel_block", "input"])
    if ok and "@blocked4" in out and "drop" in out:
        return True
    script = (
        "add table inet panel_block\n"
        "add set inet panel_block blocked4 { type ipv4_addr; }\n"
        "add set inet panel_block blocked6 { type ipv6_addr; }\n"
        "add chain inet panel_block input { type filter hook input priority -10; policy accept; }\n"
        "flush chain inet panel_block input\n"
        "add rule inet panel_block input tcp dport %s ip saddr @blocked4 drop\n"
        "add rule inet panel_block input udp dport %s ip saddr @blocked4 drop\n"
        "add rule inet panel_block input tcp dport %s ip6 saddr @blocked6 drop\n"
        "add rule inet panel_block input udp dport %s ip6 saddr @blocked6 drop\n"
    ) % (BLOCK_TCP_PORTS, BLOCK_UDP_PORTS, BLOCK_TCP_PORTS, BLOCK_UDP_PORTS)
    try:
        r = subprocess.run(["nft", "-f", "-"], input=script,
                           capture_output=True, text=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _nft_set_name(ip):
    return "blocked6" if ":" in ip else "blocked4"


def apply_blocked():
    """面板启动时把持久化的封禁列表重应用到 nftables（VPS 重启后 nft 规则会丢）。"""
    _ensure_block_infra()
    with blocked_lock:
        ips = list(blocked_ips.keys())
    for ip in ips:
        _nft(["add", "element", "inet", "panel_block", _nft_set_name(ip), "{", ip, "}"])


def do_block_ip(ip, block):
    """拒绝/允许某 IP 的所有代理连接。返回 (ok, detail)。"""
    ip = (ip or "").strip()
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return False, "IP 格式不正确"
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False, "不能封禁该地址"
    ip = str(addr)
    with blocked_lock:
        if block:
            blocked_ips[ip] = {"blocked_at": time.time()}
        else:
            blocked_ips.pop(ip, None)
    save_blocked()
    if block:
        _ensure_block_infra()
        _nft(["add", "element", "inet", "panel_block", _nft_set_name(ip), "{", ip, "}"])
        killed = 0
        try:
            killed, _ = do_kill_ip(ip)
        except Exception:
            pass
        detail = "已拒绝该 IP 的所有代理连接"
        if killed:
            detail += f"，并断开 {killed} 条现有连接"
        return True, detail
    else:
        _nft(["delete", "element", "inet", "panel_block", _nft_set_name(ip), "{", ip, "}"])
        return True, "已允许该 IP 重新连接"


# ---------- 域名标注：公开名单自动更新 + 手动纠正 ----------
# 名单下载到服务器本地匹配，访问的域名不外发。Tranco 看声誉（已知正规站），
# 威胁名单看恶意/钓鱼，追踪名单看广告追踪。手动纠正优先级最高、持久化。
LISTS_DIR = "/etc/traffic-panel/lists"
OVERRIDE_FILE = "/etc/traffic-panel/domain_overrides.json"
domain_overrides = {}
overrides_lock = threading.Lock()
lists_lock = threading.Lock()
LIST_DEFS = {
    "tranco": {"label": "Tranco 声誉榜", "url": "https://tranco-list.eu/top-1m.csv.zip",
               "interval": 24 * 3600, "kind": "tranco", "min": 50000},
    "threat": {"label": "HaGeZi 威胁名单", "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
               "interval": 6 * 3600, "kind": "domains", "min": 10000},
    "tracker": {"label": "StevenBlack 追踪名单", "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                "interval": 12 * 3600, "kind": "hosts", "min": 10000},
    "phishing": {"label": "OpenPhish 钓鱼名单", "url": "https://openphish.com/feed.txt",
                 "interval": 6 * 3600, "kind": "urls", "min": 50},
}
list_data = {k: ({} if k == "tranco" else set()) for k in LIST_DEFS}
list_meta = {k: {"count": 0, "updated_at": 0} for k in LIST_DEFS}
OVERRIDE_CATS = {"视频", "社交", "论坛", "搜索", "购物", "支付金融", "加密货币", "AI", "办公工具", "开发",
                 "云服务", "资讯", "百科参考", "游戏", "出行生活", "音乐", "邮箱", "通讯", "广告追踪",
                 "系统服务", "政府教育", "恶意/钓鱼", "已知站点", "可疑", "未分类", "其他"}
OVERRIDE_RISKS = {"低风险", "中风险", "高风险", "风险未知"}


def load_overrides():
    global domain_overrides
    try:
        with open(OVERRIDE_FILE) as f:
            data = json.load(f)
        domain_overrides = data if isinstance(data, dict) else {}
    except Exception:
        domain_overrides = {}


def save_overrides():
    try:
        tmp = OVERRIDE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(domain_overrides, f, ensure_ascii=False)
        os.replace(tmp, OVERRIDE_FILE)
        try:
            os.chmod(OVERRIDE_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _parse_list(kind, raw):
    """raw: bytes。返回 set（tranco 为 dict domain->rank，只取前 10 万）。"""
    if kind == "tranco":
        out = {}
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            name = z.namelist()[0]
            with z.open(name) as f:
                for line in f:
                    if len(out) >= 100000:
                        break
                    try:
                        rank, dom = line.decode("utf-8", "ignore").strip().split(",", 1)
                        out[dom.strip().lower()] = int(rank)
                    except Exception:
                        continue
        return out
    text = raw.decode("utf-8", "ignore")
    out = set()
    if kind == "domains":
        for line in text.splitlines():
            s = line.strip().lower()
            if s and not s.startswith("#"):
                out.add(s)
    elif kind == "hosts":
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            if len(parts) >= 2 and parts[0] == "0.0.0.0":
                dom = parts[1].strip().lower()
                if dom and dom != "localhost":
                    out.add(dom)
    elif kind == "urls":
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                host = urllib.parse.urlparse(s).hostname
            except Exception:
                host = None
            if host:
                out.add(host.lower())
    return out


def _save_list_cache(key, data):
    try:
        os.makedirs(LISTS_DIR, exist_ok=True)
        path = os.path.join(LISTS_DIR, key + ".txt")
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            if isinstance(data, dict):
                for dom, rank in data.items():
                    f.write(f"{rank},{dom}\n")
            else:
                for dom in data:
                    f.write(dom + "\n")
        os.replace(tmp, path)
        with lists_lock:
            meta = {k: dict(v) for k, v in list_meta.items()}
        meta_path = os.path.join(LISTS_DIR, "meta.json")
        tmp = meta_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(meta, f)
        os.replace(tmp, meta_path)
    except Exception:
        pass


def load_lists_cache():
    try:
        with open(os.path.join(LISTS_DIR, "meta.json")) as f:
            meta = json.load(f)
    except Exception:
        meta = {}
    for key in LIST_DEFS:
        path = os.path.join(LISTS_DIR, key + ".txt")
        try:
            data = {} if key == "tranco" else set()
            with open(path) as f:
                for line in f:
                    s = line.strip()
                    if not s:
                        continue
                    if key == "tranco":
                        try:
                            rank, dom = s.split(",", 1)
                            data[dom] = int(rank)
                        except Exception:
                            continue
                    else:
                        data.add(s)
            if data:
                with lists_lock:
                    list_data[key] = data
                    list_meta[key] = {"count": len(data),
                                      "updated_at": (meta.get(key) or {}).get("updated_at", 0)}
        except Exception:
            pass


def _download_list(key):
    d = LIST_DEFS[key]
    try:
        req = urllib.request.Request(d["url"], headers={"User-Agent": "traffic-panel/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
        data = _parse_list(d["kind"], raw)
        if len(data) < d["min"]:
            return False
        with lists_lock:
            list_data[key] = data
            list_meta[key] = {"count": len(data), "updated_at": time.time()}
        _save_list_cache(key, data)
        return True
    except Exception:
        return False


def _list_updater():
    while True:
        try:
            now = time.time()
            for key, d in LIST_DEFS.items():
                with lists_lock:
                    updated = list_meta[key]["updated_at"]
                if now - updated >= d["interval"]:
                    _download_list(key)
        except Exception:
            pass
        time.sleep(1800)


def _domain_suffixes(domain):
    parts = [p for p in domain.lower().strip().strip(".").split(".") if p]
    return [".".join(parts[i:]) for i in range(max(0, len(parts) - 1))]


def _domain_signals(domain):
    if not domain:
        return None
    d = str(domain).strip().lower()
    if ":" in d:
        host, _, port = d.rpartition(":")
        if port.isdigit() and host:
            d = host
        else:
            return None
    if not d or all(c.isdigit() or c == "." for c in d):
        return None
    suffixes = _domain_suffixes(d)
    if not suffixes:
        return None
    with lists_lock:
        threat = any(s in list_data["threat"] or s in list_data["phishing"] for s in suffixes)
        tracker = any(s in list_data["tracker"] for s in suffixes)
        rank = None
        for s in suffixes:
            if s in list_data["tranco"]:
                rank = list_data["tranco"][s]
                break
    override = None
    with overrides_lock:
        for s in suffixes:
            if s in domain_overrides:
                override = domain_overrides[s]
                break
    if threat or tracker or rank is not None or override:
        return {"threat": threat, "tracker": tracker, "rank": rank, "override": override}
    return None


def domain_meta_for(domains):
    out = {}
    for dom in set(domains):
        sig = _domain_signals(dom)
        if sig:
            out[dom] = sig
    return out


def lists_status():
    with lists_lock:
        return [{"label": LIST_DEFS[k]["label"], "count": list_meta[k]["count"],
                 "updated_at": list_meta[k]["updated_at"]} for k in LIST_DEFS]


def do_domain_override(domain, name, cat, risk, clear):
    domain = (domain or "").strip().lower().strip(".")
    if not domain or "." not in domain or " " in domain or "/" in domain:
        return False, "域名格式不正确"
    with overrides_lock:
        if clear:
            domain_overrides.pop(domain, None)
        else:
            name = (name or "").strip()[:30]
            if not name:
                return False, "名称不能为空"
            if cat not in OVERRIDE_CATS:
                cat = "其他"
            if risk not in OVERRIDE_RISKS:
                risk = "风险未知"
            domain_overrides[domain] = {"name": name, "cat": cat, "risk": risk}
    save_overrides()
    return True, "已恢复默认标注" if clear else "已保存纠正"


def load_nicknames():
    global nicknames
    try:
        with open(NICK_FILE) as f:
            data = json.load(f)
        nicknames = data if isinstance(data, dict) else {}
    except Exception:
        nicknames = {}


def save_nicknames():
    try:
        tmp = NICK_FILE + ".tmp"
        with nick_lock:
            data = dict(nicknames)
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, NICK_FILE)
    except Exception:
        pass


def load_notify():
    global notify_cfg
    try:
        with open(NOTIFY_FILE) as f:
            data = json.load(f)
        notify_cfg = data if isinstance(data, dict) else {}
    except Exception:
        notify_cfg = {}


def save_notify():
    try:
        tmp = NOTIFY_FILE + ".tmp"
        with notify_lock:
            data = dict(notify_cfg)
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, NOTIFY_FILE)
    except Exception:
        pass


def load_closed():
    global closed_list
    try:
        with open(CLOSED_FILE) as f:
            data = json.load(f)
        if isinstance(data, list):
            closed_list = data[:20]
    except Exception:
        pass


def save_closed():
    try:
        tmp = CLOSED_FILE + ".tmp"
        with closed_lock:
            data = list(closed_list)
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, CLOSED_FILE)
    except Exception:
        pass


def _ip_record(ip):
    r = ipstats.get(ip)
    if r is None:
        r = {"services": [], "first_seen": None, "last_seen": None,
             "vless_conns": 0, "vless_up": 0, "vless_down": 0,
             "vless_dur": 0.0, "vless_longest": 0.0,
             "hy2_conns": 0, "hy2_last_count": 0, "domains": {}, "history": []}
        ipstats[ip] = r
    return r


def load_ipstats():
    global ipstats
    try:
        with open(IPSTATS_FILE) as f:
            data = json.load(f)
        if isinstance(data, dict):
            ipstats = data
    except Exception:
        ipstats = {}


def save_ipstats():
    try:
        now = time.time()
        with ipstats_lock:
            data = {ip: r for ip, r in ipstats.items()
                    if not r.get("last_seen") or now - r["last_seen"] <= 30 * 86400}
        tmp = IPSTATS_FILE + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, IPSTATS_FILE)
    except Exception:
        pass


def backfill_history():
    """把 closed.json 里最近断开的 VLESS 会话补进各 IP 的行为记录（按开始时间+网站去重，可重复跑）。"""
    with ipstats_lock:
        changed = False
        for c in closed_list:
            src = (c.get("src") or "").split(":")[0]
            if not src or src not in ipstats:
                continue
            when = c.get("closed") or time.time()
            dur = c.get("duration") or 0
            start = (when - dur) if dur else when
            site = c.get("website") or c.get("target") or "—"
            hist = ipstats[src].setdefault("history", [])
            if any(e.get("t") == start and e.get("site") == site for e in hist):
                continue
            hist.append({"t": start, "site": site,
                         "up": c.get("up_total") or 0, "down": c.get("down_total") or 0,
                         "dur": dur})
            hist.sort(key=lambda e: e["t"])
            del hist[:-50]
            changed = True
    # 注意：save_ipstats 内部也要拿 ipstats_lock，必须在锁释放后再调用，否则死锁
    if changed:
        save_ipstats()


def backfill_ipstats():
    """首次上线时，用最近断开的 VLESS 记录和已知设备补一份历史统计（含行为记录）。"""
    if ipstats:
        return
    with ipstats_lock:
        for c in closed_list:
            src = (c.get("src") or "").split(":")[0]
            if not src:
                continue
            when = c.get("closed") or time.time()
            start = when - (c.get("duration") or 0)
            r = _ip_record(src)
            if "VLESS" not in r["services"]:
                r["services"].append("VLESS")
            r["first_seen"] = start if r["first_seen"] is None else min(r["first_seen"], start)
            r["last_seen"] = when if r["last_seen"] is None else max(r["last_seen"], when)
            r["vless_conns"] += 1
            r["vless_up"] += c.get("up_total") or 0
            r["vless_down"] += c.get("down_total") or 0
            r["vless_dur"] += c.get("duration") or 0
            if (c.get("duration") or 0) > r["vless_longest"]:
                r["vless_longest"] = c.get("duration") or 0
            if c.get("website"):
                r["domains"][c["website"]] = r["domains"].get(c["website"], 0) + 1
            hist = r.setdefault("history", [])
            hist.append({"t": start, "site": c.get("website") or c.get("target") or "—",
                         "up": c.get("up_total") or 0, "down": c.get("down_total") or 0,
                         "dur": c.get("duration") or 0})
            hist.sort(key=lambda e: e["t"])
            del hist[:-50]
        for ip, info in known_ips.items():
            if ip not in ipstats:
                r = _ip_record(ip)
                fs = (info or {}).get("first_seen")
                if fs:
                    r["first_seen"] = fs
                    r["last_seen"] = fs
    save_ipstats()


def _ip_merge_vless(src_ip, up, down, dur, website, site, when):
    if not src_ip:
        return
    with ipstats_lock:
        r = _ip_record(src_ip)
        if "VLESS" not in r["services"]:
            r["services"].append("VLESS")
        r["first_seen"] = when if r["first_seen"] is None else min(r["first_seen"], when)
        r["last_seen"] = when if r["last_seen"] is None else max(r["last_seen"], when)
        r["vless_conns"] += 1
        r["vless_up"] += up or 0
        r["vless_down"] += down or 0
        r["vless_dur"] += dur or 0
        if dur and dur > r["vless_longest"]:
            r["vless_longest"] = dur
        if website:
            r["domains"][website] = r["domains"].get(website, 0) + 1
        hist = r.setdefault("history", [])
        hist.append({"t": (when - dur) if dur else when,
                     "site": site or website or "—",
                     "up": up or 0, "down": down or 0, "dur": dur or 0})
        del hist[:-50]


def _ip_merge_hy2(ip, count_24h, when):
    with ipstats_lock:
        r = _ip_record(ip)
        if "HY2" not in r["services"]:
            r["services"].append("HY2")
        prev = r.get("hy2_last_count", 0)
        r["hy2_conns"] = count_24h
        r["hy2_last_count"] = count_24h
        if count_24h > prev:
            r["last_seen"] = when if r["last_seen"] is None else max(r["last_seen"], when)
        if r["first_seen"] is None:
            r["first_seen"] = when


def ipstats_summary(live_ips):
    now = time.time()
    out = []
    with ipstats_lock:
        items = list(ipstats.items())
    for ip, r in items:
        if r.get("last_seen") and now - r["last_seen"] > 30 * 86400:
            continue
        domains = sorted((r.get("domains") or {}).items(), key=lambda kv: -kv[1])
        out.append({
            "ip": ip, "geo": geo_cache.get(ip),
            "nick": nicknames.get(ip, ""),
            "services": r.get("services", []),
            "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
            "vless_conns": r.get("vless_conns", 0), "hy2_conns": r.get("hy2_conns", 0),
            "up": r.get("vless_up", 0), "down": r.get("vless_down", 0),
            "dur": r.get("vless_dur", 0), "longest": r.get("vless_longest", 0),
            "domains": [{"d": d, "n": n} for d, n in domains[:8]],
            "domain_count": len(domains),
            "history": list(reversed(r.get("history") or [])),
            "online": ip in live_ips,
        })
    out.sort(key=lambda x: (x["down"] + x["up"]), reverse=True)
    return {"ips": out,
            "total_ips": len(out),
            "total_conns": sum(x["vless_conns"] + x["hy2_conns"] for x in out),
            "total_down": sum(x["down"] for x in out),
            "total_up": sum(x["up"] for x in out),
            "total_dur": sum(x["dur"] for x in out)}


SVC_UNITS = [("x-ui", "x-ui"), ("Komari agent", "komari-agent"),
             ("SSH", "ssh"), ("fail2ban", "fail2ban")]


def service_status():
    global xray_ok
    now = time.time()
    if now - svc_cache["time"] < 30 and svc_cache["status"]:
        return svc_cache["status"]
    status = {}
    try:
        out = subprocess.run(["systemctl", "is-active"] + [u for _n, u in SVC_UNITS],
                             capture_output=True, text=True, timeout=10).stdout.splitlines()
        for (name, _u), line in zip(SVC_UNITS, out):
            status[name] = line.strip() == "active"
    except Exception:
        pass
    # xray runs as a child of x-ui (no own unit): check the process
    try:
        r = subprocess.run(["pgrep", "-f", "xray-linux"], capture_output=True, timeout=5)
        status["xray"] = r.returncode == 0
    except Exception:
        status["xray"] = False
    xray_ok = bool(status.get("xray"))
    # stable display order: x-ui, xray, then the rest
    ordered = {}
    for name in ("x-ui", "xray", "Komari agent", "SSH", "fail2ban"):
        if name in status:
            ordered[name] = status[name]
    status = ordered
    if status:
        svc_cache.update({"time": now, "status": status})
    return status


_hw_cache = {"time": 0, "data": None}
_cpu_prev = {"total": 0, "idle": 0}


def _cpu_pct():
    """从 /proc/stat 两次读数的差值算 CPU 使用率（百分比）；第一次调用无前值，返回 None。"""
    try:
        with open("/proc/stat") as f:
            parts = f.readline().split()
        vals = [int(x) for x in parts[1:]]
        total = sum(vals)
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        pct = None
        if _cpu_prev["total"] and total > _cpu_prev["total"]:
            dt = total - _cpu_prev["total"]
            di = idle - _cpu_prev["idle"]
            pct = max(0.0, min(100.0, 100.0 * (1 - di / dt)))
        _cpu_prev.update({"total": total, "idle": idle})
        return pct
    except Exception:
        return None


def hw_info():
    """VPS 硬件负载：负载均值、CPU 使用率、内存、Swap、磁盘、运行时间。5 秒缓存。"""
    now = time.time()
    if _hw_cache["data"] and now - _hw_cache["time"] < 5:
        return _hw_cache["data"]
    hw = {}
    try:
        with open("/proc/loadavg") as f:
            p = f.read().split()
        hw["load1"], hw["load5"], hw["load15"] = float(p[0]), float(p[1]), float(p[2])
    except Exception:
        pass
    hw["cpus"] = os.cpu_count() or 1
    pct = _cpu_pct()
    if pct is not None:
        hw["cpu_pct"] = round(pct, 1)
    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                mem[k.strip()] = int(v.split()[0]) * 1024
        total = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        hw["mem_total"] = total
        hw["mem_used"] = max(0, total - avail)
        hw["mem_avail"] = avail
        if total:
            hw["mem_pct"] = round(100.0 * hw["mem_used"] / total, 1)
        st, sf = mem.get("SwapTotal", 0), mem.get("SwapFree", 0)
        hw["swap_total"] = st
        hw["swap_used"] = max(0, st - sf)
        if st:
            hw["swap_pct"] = round(100.0 * hw["swap_used"] / st, 1)
    except Exception:
        pass
    try:
        du = shutil.disk_usage("/")
        hw["disk_total"], hw["disk_used"], hw["disk_free"] = du.total, du.used, du.free
        if du.total:
            hw["disk_pct"] = round(100.0 * du.used / du.total, 1)
    except Exception:
        pass
    try:
        with open("/proc/uptime") as f:
            hw["uptime"] = int(float(f.read().split()[0]))
    except Exception:
        pass
    _hw_cache.update({"time": now, "data": hw})
    return hw


_xui_cache = {"time": 0, "data": None}


def xui_db_info():
    """Read the 3x-ui sqlite DB (read-only, 10s cache): inbound, client
    traffic, and the node link + subscription URL generated on-server.
    The link/sub contain credentials and are only served after login."""
    global xui_ok
    now = time.time()
    if _xui_cache["data"] and now - _xui_cache["time"] < 10:
        return _xui_cache["data"]
    info = {"ok": False}
    try:
        con = sqlite3.connect(f"file:{XUI_DB}?mode=ro", uri=True, timeout=5)
        con.row_factory = sqlite3.Row
        settings = {r["key"]: r["value"] for r in con.execute("select key, value from settings")}
        ib = con.execute(
            "select * from inbounds where enable=1 order by id limit 1").fetchone()
        if ib is None:
            ib = con.execute("select * from inbounds order by id limit 1").fetchone()
        clients = []
        ct_up = ct_down = 0
        last_online = 0
        if ib is not None:
            for r in con.execute(
                    "select coalesce(sum(up),0) u, coalesce(sum(down),0) d, "
                    "coalesce(max(last_online),0) lo, count(*) n "
                    "from client_traffics where inbound_id=?", (ib["id"],)):
                ct_up, ct_down, last_online = r["u"], r["d"], r["lo"]
            clients = json.loads(ib["settings"] or "{}").get("clients", [])
        con.close()
        if ib is not None:
            stream = json.loads(ib["stream_settings"] or "{}")
            rs = stream.get("realitySettings") or {}
            rset = rs.get("settings") or {}
            cl = clients[0] if clients else {}
            sni = rset.get("serverName") or ((rs.get("serverNames") or [""])[0])
            flow = cl.get("flow") or ""
            link = ""
            if cl.get("id") and PANEL_DOMAIN:
                params = [("encryption", "none")]
                if flow:
                    params.append(("flow", flow))
                params += [("security", "reality"), ("sni", sni),
                           ("fp", rset.get("fingerprint") or "chrome"),
                           ("pbk", rset.get("publicKey") or ""),
                           ("sid", ((rs.get("shortIds") or [""])[0]))]
                if rset.get("spiderX"):
                    params.append(("spx", rset["spiderX"]))
                params.append(("type", stream.get("network") or "tcp"))
                qs = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in params)
                link = (f"vless://{cl['id']}@{PANEL_DOMAIN}:{ib['port']}?{qs}"
                        f"#{urllib.parse.quote(ib['remark'] or 'VLESS', safe='')}")
            sub_url = ""
            if cl.get("subId") and PANEL_DOMAIN:
                sub_port = settings.get("subPort") or "2096"
                sub_path = (settings.get("subPath") or "/sub/").strip("/")
                sub_url = f"https://{PANEL_DOMAIN}:{sub_port}/{sub_path}/{cl['subId']}"
            info = {"ok": True, "remark": ib["remark"] or "VLESS",
                    "protocol": ib["protocol"], "port": ib["port"],
                    "enable": bool(ib["enable"]),
                    "up": ib["up"] or 0, "down": ib["down"] or 0,
                    "client_up": ct_up, "client_down": ct_down,
                    "clients": len(clients),
                    "last_online": (last_online / 1000) if last_online else 0,
                    "sni": sni, "flow": flow, "link": link, "sub_url": sub_url}
        xui_ok = bool(info.get("ok"))
    except Exception:
        xui_ok = False
    _xui_cache.update({"time": now, "data": info})
    return info


def node_info(dy, sv):
    t = (dy or {}).get("today", {}) or {}
    v = t.get("vless", {}) or {}
    xi = xui_db_info()
    if not xi.get("ok"):
        return {"nodes": [], "sub": {"url": "", "count": 0}}
    detail = f"Reality · SNI {xi['sni']}"
    if xi.get("flow"):
        detail += f" · {xi['flow']}"
    detail += (f" · 累计 ↓{_fmt_bytes(xi['down'])} ↑{_fmt_bytes(xi['up'])}"
               f" · {xi['clients']} 个客户端")
    nodes = [
        {"name": xi["remark"], "scheme": "vless",
         "addr": f"{PANEL_DOMAIN}:{xi['port']}",
         "proto": "VLESS + Reality",
         "detail": detail,
         "up": bool(sv.get("xray")) and xi["enable"],
         "today_up": v.get("up", 0), "today_down": v.get("down", 0),
         "link": xi["link"]},
    ]
    return {"nodes": nodes, "sub": {"url": xi["sub_url"], "count": 1}}


_qr_cache = {}


def qr_svg(text):
    """把一段文字编成二维码，返回 SVG 字符串（白底黑码，带 4 格静区）。"""
    if not _QR_OK or not text:
        return None
    if text in _qr_cache:
        return _qr_cache[text]
    try:
        qr = QrCode.encode_text(text, QrCode.Ecc.MEDIUM)
        n = qr.get_size()
        border = 4
        size = n + border * 2
        parts = []
        for y in range(n):
            x = 0
            while x < n:
                if qr.get_module(x, y):
                    x0 = x
                    while x < n and qr.get_module(x, y):
                        x += 1
                    parts.append("M%d,%d h%dv1h-%dz" % (x0 + border, y + border, x - x0, x - x0))
                else:
                    x += 1
        svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
               'shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/>'
               '<path d="%s" fill="#000"/></svg>') % (size, size, size, size, "".join(parts))
        _qr_cache[text] = svg
        return svg
    except Exception:
        return None


def push_check(day):
    """Background push triggers (runs every 5s in the accumulator, even when
    the panel page is closed): new device, traffic anomaly, service down/up."""
    now = time.time()
    # --- new device (only after known devices were seeded, to avoid
    # false positives on a fresh install where known_ips is still empty) ---
    if known_ips:
        live_ips = set()
        for info in list(vless_seen.values()):
            ip = info.get("src_ip")
            # 只推真正用代理的设备：有访问域名或流量超过 50KB，
            # 纯扫描探测 443 端口的连接不告警
            if ip and (info.get("website") or
                       (info.get("up") or 0) + (info.get("down") or 0) >= 50000):
                live_ips.add(ip)
        for ip in live_ips:
            if ip and ip not in known_ips and ip not in notified_new:
                notified_new.add(ip)
                notify("发现新设备", ip + " 首次通过代理连接")
    # --- traffic anomaly ---
    with daily_lock:
        today = (daily.get("days") or {}).get(day) or {}
    devs = today.get("devices") or {}
    for ip, t in devs.items():
        if t.get("down", 0) > ANOMALY_IP_DAY_GB * 1024 ** 3:
            k = (day, "ip:" + ip)
            if k not in notified_anomaly:
                notified_anomaly.add(k)
                notify("流量异常", ip + " 今日已下载 " + _fmt_bytes(t["down"]))
    m = today.get("machine") or {}
    if m.get("down", 0) > ANOMALY_MACHINE_DAY_GB * 1024 ** 3:
        k = (day, "machine")
        if k not in notified_anomaly:
            notified_anomaly.add(k)
            notify("流量异常", "今日整机下载已达 " + _fmt_bytes(m["down"]))
    # --- service down / recovery (service_status is cached 30s) ---
    try:
        st = service_status()
    except Exception:
        st = {}
    for name, up in st.items():
        was_down = notified_svc.get(name, False)
        if not up and not was_down:
            notified_svc[name] = True
            notify("服务异常", name + " 已停止运行")
        elif up and was_down:
            notified_svc[name] = False
            notify("服务恢复", name + " 已恢复运行")


def accumulate_once():
    day = _today()
    now = time.time()
    try:
        rx, tx = dev_bytes()
        last = acc_last["machine"]
        if last is None or rx < last[0] or tx < last[1]:
            acc_last["machine"] = (rx, tx)
        else:
            _add(day, "machine", tx - last[1], rx - last[0])
            acc_last["machine"] = (rx, tx)
    except Exception:
        pass
    access_log_refresh()
    # VLESS inbound flows from ss (local port 443): per-IP daily traffic,
    # closed-connection records and IP stats. rx = client upload,
    # tx = client download (server socket counters).
    live = set()
    for f in tcp_flows():
        _lip, lport = parse_addr(f["local"])
        if lport != 443:
            continue
        key = (f["local"], f["remote"])
        live.add(key)
        src_ip = ip_of(f["remote"])
        up, down = f["rx"], f["tx"]
        last = acc_last["vless"].get(key)
        if last is None or up < last[0] or down < last[1]:
            acc_last["vless"][key] = (up, down, now)
        else:
            _add(day, "vless", up - last[0], down - last[1], device=src_ip or None)
            acc_last["vless"][key] = (up, down, now)
        if key not in vless_seen:
            vless_seen[key] = {"first_up": up, "first_down": down,
                               "start": FLOW_SEEN.get(key, now)}
        site = access_domain(f["remote"]) or vless_seen[key].get("website")
        vless_seen[key].update({"src": f["remote"], "src_ip": src_ip,
                                "target": "MALAIXIYA-1 · 443", "website": site,
                                "up": up, "down": down})
    for key in list(vless_seen):
        if key not in live:
            info = vless_seen.pop(key)
            acc_last["vless"].pop(key, None)
            start = info.get("start")
            # traffic before the first sample: count it at close, but only
            # for connections that began after the panel started (a flow
            # first seen right at startup may predate it by hours)
            if start is not None and start > ACC_START + 15:
                _add(day, "vless", info["first_up"], info["first_down"],
                     device=info.get("src_ip") or None)
            dur = (now - start) if start else None
            with closed_lock:
                closed_list.insert(0, {"kind": "vless", "service": "VLESS",
                                       "src": info["src"], "target": info["target"],
                                       "website": info.get("website"),
                                       "up_total": info["up"], "down_total": info["down"],
                                       "duration": dur, "closed": now})
                del closed_list[20:]
            _ip_merge_vless(info.get("src_ip") or "", info.get("up") or 0,
                            info.get("down") or 0, dur or 0,
                            info.get("website"),
                            info.get("website") or "VLESS 连接", now)
    for k in list(acc_last["vless"]):
        if now - acc_last["vless"][k][2] > 300:
            del acc_last["vless"][k]
    try:
        push_check(day)
    except Exception:
        pass


def accumulator():
    load_daily()
    load_known()
    load_closed()
    load_sessions()
    load_ipstats()
    load_nicknames()
    load_notify()
    load_blocked()
    apply_blocked()
    load_overrides()
    load_lists_cache()
    load_geo_cache()
    threading.Thread(target=_list_updater, daemon=True).start()
    threading.Thread(target=_stream_scheduler, daemon=True).start()
    threading.Thread(target=_ip_drop_scheduler, daemon=True).start()
    backfill_ipstats()
    backfill_history()
    n = 0
    while True:
        try:
            accumulate_once()
        except Exception:
            pass
        n += 1
        if n % 12 == 0:
            save_daily()
            save_closed()
            save_ipstats()
        time.sleep(5)


def daily_summary():
    today = _today()
    with daily_lock:
        days = {k: v for k, v in daily["days"].items()}
    empty = {"machine": {"up": 0, "down": 0}, "vless": {"up": 0, "down": 0},
             "hy2": {"up": 0, "down": 0}, "devices": {}}
    out = {"today": days.get(today, empty), "history": []}
    for d in sorted(days)[-7:]:
        m = days[d].get("machine", {})
        out["history"].append({"date": d, "up": m.get("up", 0), "down": m.get("down", 0)})
    return out


def _fmt_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.2f} TB"


def cert_info():
    now = time.time()
    if cert_cache["info"] and now - cert_cache["time"] < 3600:
        return cert_cache["info"]
    info = None
    try:
        out = subprocess.run(["openssl", "x509", "-in", CERT_FILE, "-noout", "-enddate"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        raw = out.split("=", 1)[1].strip()
        end = datetime.datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
        end_ts = end.replace(tzinfo=datetime.timezone.utc).timestamp()
        days = int((end_ts - now) / 86400)
        info = {"end": time.strftime("%Y-%m-%d", time.gmtime(end_ts)), "days": days}
    except Exception:
        info = None
    cert_cache.update({"time": now, "info": info})
    return info


_f2b_cache = {"time": 0, "data": None}


def fail2ban_info():
    """SSH jail status from fail2ban-client (15s cache)."""
    global f2b_ok
    now = time.time()
    if _f2b_cache["data"] and now - _f2b_cache["time"] < 15:
        return _f2b_cache["data"]
    info = {"ok": False, "banned": [], "currently_failed": 0,
            "total_failed": 0, "currently_banned": 0, "total_banned": 0}
    try:
        out = subprocess.run(["fail2ban-client", "status", "sshd"],
                             capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            line = line.strip().lstrip("|-` ").strip()
            if line.startswith("Currently failed:"):
                info["currently_failed"] = int(line.rsplit(":", 1)[1])
            elif line.startswith("Total failed:"):
                info["total_failed"] = int(line.rsplit(":", 1)[1])
            elif line.startswith("Currently banned:"):
                info["currently_banned"] = int(line.rsplit(":", 1)[1])
            elif line.startswith("Total banned:"):
                info["total_banned"] = int(line.rsplit(":", 1)[1])
            elif line.startswith("Banned IP list:"):
                ips = line.split(":", 1)[1].split()
                info["banned"] = [{"ip": ip} for ip in ips]
        info["ok"] = True
        f2b_ok = True
    except Exception:
        f2b_ok = False
    _f2b_cache.update({"time": now, "data": info})
    return info


# ---------- xray access log (visited domains) ----------
_alog = {"offset": None, "inode": None, "by_src": {}, "domains": {}}
_alog_lock = threading.Lock()
_ALOG_RE = re.compile(
    r"from (\S+) accepted (tcp|udp):(\S+) \[inbound-\d+")


def _norm_src(src):
    return re.sub(r"^\[::ffff:(\d+\.\d+\.\d+\.\d+)\]:", r"\1:", src)


def access_log_refresh():
    """Incrementally parse xray access log: map source ip:port -> domain
    and aggregate per-domain connection counts. First run reads the tail
    (up to 2 MB) so 热门网站 has history immediately."""
    global access_ok
    try:
        st = os.stat(XRAY_ACCESS_LOG)
    except Exception:
        access_ok = False
        return
    access_ok = True
    with _alog_lock:
        if _alog["offset"] is None:
            _alog["offset"] = max(0, st.st_size - 2 * 1024 * 1024)
            _alog["inode"] = st.st_ino
        if st.st_ino != _alog["inode"] or st.st_size < _alog["offset"]:
            _alog["offset"] = 0
            _alog["inode"] = st.st_ino
        if st.st_size == _alog["offset"]:
            return
        try:
            with open(XRAY_ACCESS_LOG, "rb") as fh:
                fh.seek(_alog["offset"])
                chunk = fh.read()
        except Exception:
            access_ok = False
            return
        # only consume complete lines; keep a partial tail for next time
        cut = chunk.rfind(b"\n")
        if cut < 0:
            return
        _alog["offset"] += cut + 1
        now = time.time()
        for line in chunk[:cut].decode("utf-8", "replace").splitlines():
            m = _ALOG_RE.search(line)
            if not m:
                continue
            src = _norm_src(m.group(1))
            target = m.group(3)
            host, sep, port = target.rpartition(":")
            if not sep:
                continue
            host = host.strip("[]")
            is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host)) or ":" in host
            domain = None if is_ip else host
            _alog["by_src"][src] = {"domain": domain, "target": target,
                                    "proto": m.group(2), "ts": now}
            if domain:
                src_ip = src.rpartition(":")[0].strip("[]")
                e = _alog["domains"].setdefault(domain, {"n": 0, "ips": set()})
                e["n"] += 1
                e["ips"].add(src_ip)
        if len(_alog["by_src"]) > 5000:
            for k in sorted(_alog["by_src"],
                            key=lambda k: _alog["by_src"][k]["ts"])[:2000]:
                del _alog["by_src"][k]


def access_domain(src):
    """Domain for a live inbound flow source (ip:port), or None."""
    with _alog_lock:
        e = _alog["by_src"].get(_norm_src(src))
    return e["domain"] if e else None


def top_domains(limit=10):
    access_log_refresh()
    with _alog_lock:
        items = [(d, v["n"], len(v["ips"]))
                 for d, v in _alog["domains"].items()]
    items.sort(key=lambda x: -x[1])
    return [{"d": d, "n": n, "ips": ips} for d, n, ips in items[:limit]]


def notify_send(cfg, title, body):
    """Synchronous push; returns True on apparent success, False otherwise."""
    kind = cfg.get("type", "bark")
    try:
        if kind == "bark":
            key = (cfg.get("bark_key") or "").strip()
            if not key:
                return False
            base = key.rstrip("/") if key.startswith("http") else "https://api.day.app/" + key
            url = (base + "/" + urllib.parse.quote(title, safe="") + "/"
                   + urllib.parse.quote(body, safe=""))
            urllib.request.urlopen(url, timeout=10).read()
            return True
        if kind == "telegram":
            token = (cfg.get("tg_token") or "").strip()
            chat = str(cfg.get("tg_chat_id") or "").strip()
            if not token or not chat:
                return False
            data = json.dumps({"chat_id": chat, "text": title + "\n" + body}).encode()
            req = urllib.request.Request(
                "https://api.telegram.org/bot" + token + "/sendMessage",
                data=data, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
            return True
        if kind == "webhook":
            url = (cfg.get("webhook_url") or "").strip()
            if not url:
                return False
            data = json.dumps({"title": title, "body": body}).encode()
            req = urllib.request.Request(url, data=data,
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
            return True
    except Exception:
        return False
    return False


def notify(title, body):
    """Push via the configured channel (bark/telegram/webhook).
    Runs in a short-lived thread so a slow push never blocks the panel."""
    with notify_lock:
        cfg = dict(notify_cfg)
    if not cfg.get("enabled"):
        return
    threading.Thread(target=notify_send, args=(cfg, title, body), daemon=True).start()


def _post_json(url, payload, headers=None, timeout=10):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


# ---------- reverse DNS ----------
ptr_cache = {}
ptr_pending = set()
ptr_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)


def parse_addr(addr):
    ip, _, port = addr.rpartition(":")
    ip = ip.strip("[]")
    if port.isdigit():
        return ip, int(port)
    try:
        return ip, socket.getservbyname(port)
    except Exception:
        return ip, None


def ptr_ensure(ip):
    if not _is_public_ip(ip) or ip in ptr_cache or ip in ptr_pending:
        return
    ptr_pending.add(ip)

    def work():
        try:
            host = socket.gethostbyaddr(ip)[0]
        except Exception:
            host = None
        ptr_cache[ip] = host
        ptr_pending.discard(ip)

    ptr_pool.submit(work)


# ---------- geo ----------
COUNTRY_ZH = {
    "China": "中国", "Hong Kong": "香港", "Taiwan": "台湾", "Macao": "澳门",
    "Australia": "澳大利亚", "United States": "美国", "Japan": "日本",
    "South Korea": "韩国", "Singapore": "新加坡", "United Kingdom": "英国",
    "Germany": "德国", "France": "法国", "Canada": "加拿大", "Russia": "俄罗斯",
    "India": "印度", "Brazil": "巴西", "Netherlands": "荷兰", "Italy": "意大利",
    "Spain": "西班牙", "Turkey": "土耳其", "Thailand": "泰国", "Vietnam": "越南",
    "Malaysia": "马来西亚", "Indonesia": "印度尼西亚", "Philippines": "菲律宾",
    "New Zealand": "新西兰", "Ireland": "爱尔兰", "Sweden": "瑞典",
    "Norway": "挪威", "Finland": "芬兰", "Denmark": "丹麦", "Poland": "波兰",
    "Ukraine": "乌克兰", "Mexico": "墨西哥", "Argentina": "阿根廷",
    "South Africa": "南非", "Egypt": "埃及", "Israel": "以色列",
    "United Arab Emirates": "阿联酋", "Saudi Arabia": "沙特阿拉伯",
}
CITY_ZH = {
    "Beijing": "北京", "Shanghai": "上海", "Guangzhou": "广州", "Shenzhen": "深圳",
    "Kunming": "昆明", "Chengdu": "成都", "Chongqing": "重庆", "Hangzhou": "杭州",
    "Nanjing": "南京", "Wuhan": "武汉", "Xi'an": "西安", "Tianjin": "天津",
    "Suzhou": "苏州", "Changsha": "长沙", "Zhengzhou": "郑州", "Qingdao": "青岛",
    "Dalian": "大连", "Xiamen": "厦门", "Fuzhou": "福州", "Harbin": "哈尔滨",
    "Shenyang": "沈阳", "Jinan": "济南", "Hefei": "合肥", "Nanchang": "南昌",
    "Nanning": "南宁", "Guiyang": "贵阳", "Lanzhou": "兰州", "Taiyuan": "太原",
    "Shijiazhuang": "石家庄", "Changchun": "长春", "Haikou": "海口",
    "Sydney": "悉尼", "Melbourne": "墨尔本", "Brisbane": "布里斯班",
    "Tokyo": "东京", "Osaka": "大阪", "Seoul": "首尔", "Singapore": "新加坡",
    "London": "伦敦", "Paris": "巴黎", "New York": "纽约",
    "Los Angeles": "洛杉矶", "San Francisco": "旧金山",
    "Mountain View": "山景城", "Frankfurt": "法兰克福",
    "Amsterdam": "阿姆斯特丹", "Hong Kong": "香港", "Taipei": "台北",
}
REGION_ZH = {
    "Yunnan": "云南", "Guangdong": "广东", "Zhejiang": "浙江", "Jiangsu": "江苏",
    "Sichuan": "四川", "Hunan": "湖南", "Hubei": "湖北", "Fujian": "福建",
    "Shandong": "山东", "Henan": "河南", "Hebei": "河北", "Beijing": "北京",
    "Shanghai": "上海", "Tianjin": "天津", "Chongqing": "重庆",
    "Anhui": "安徽", "Jiangxi": "江西", "Guangxi": "广西", "Guizhou": "贵州",
    "Shaanxi": "陕西", "Shanxi": "山西", "Liaoning": "辽宁", "Jilin": "吉林",
    "Heilongjiang": "黑龙江", "Inner Mongolia": "内蒙古", "Xinjiang": "新疆",
    "Tibet": "西藏", "Hainan": "海南", "Ningxia": "宁夏", "Qinghai": "青海",
    "Gansu": "甘肃", "Hong Kong": "香港", "Taiwan": "台湾",
    "New South Wales": "新南威尔士州", "Victoria": "维多利亚州",
    "Queensland": "昆士兰州", "California": "加利福尼亚州",
    "Tokyo": "东京都", "Osaka": "大阪府",
}
ISP_ZH = [
    ("chinanet", "中国电信"), ("china telecom", "中国电信"),
    ("china unicom", "中国联通"), ("china mobile", "中国移动"),
    ("google", "谷歌"), ("cloudflare", "Cloudflare"),
    ("amazon", "亚马逊"), ("microsoft", "微软"),
    ("alibaba", "阿里巴巴"), ("tencent", "腾讯"),
    ("baidu", "百度"), ("facebook", "脸书"), ("meta", "Meta"),
    ("apple", "苹果"), ("netflix", "奈飞"),
]


def zh_geo(item):
    """Translate ip-api.com geo fields to Chinese where known; keep the
    English original for anything unmapped, and keep AS + timezone."""
    country = item.get("country") or ""
    region = item.get("regionName") or ""
    city = item.get("city") or ""
    isp = item.get("isp") or ""
    isp_zh = isp
    low = isp.lower()
    for key, val in ISP_ZH:
        if key in low:
            isp_zh = val
            break
    return {
        "country": COUNTRY_ZH.get(country, country),
        "region": REGION_ZH.get(region, region),
        "city": CITY_ZH.get(city, city),
        "isp": isp_zh,
        "as": item.get("as") or "",
        "timezone": item.get("timezone") or "",
    }


def _is_public_ip(ip):
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
        a = tuple(int(x) for x in ip.split("."))
        if a[0] in (10, 127) or a[0] == 0:
            return False
        if a[0] == 172 and 16 <= a[1] <= 31:
            return False
        if a[0] == 192 and a[1] == 168:
            return False
        if a[0] == 169 and a[1] == 254:
            return False
        return True
    if ":" in ip:  # IPv6: skip loopback, link-local and unique-local
        low = ip.lower()
        return not (low in ("::1",) or low.startswith(("fe8", "fe9", "fea", "feb", "fc", "fd")))
    return False


def geo_ensure(ips):
    global geo_last_batch
    with geo_lock:
        todo = [ip for ip in set(ips) if _is_public_ip(ip) and ip not in geo_cache]
        now = time.time()
        if not todo or now - geo_last_batch < 10:
            return
        geo_last_batch = now

    def run():
        global geo_ok
        for i in range(0, len(todo), 100):
            chunk = todo[i:i + 100]
            try:
                body = json.dumps([{"query": ip, "fields": "status,country,regionName,city,isp,as,timezone,query"}
                                   for ip in chunk]).encode()
                req = urllib.request.Request(GEO_URL, data=body, method="POST",
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=15) as r:
                    res = json.load(r)
                geo_ok = True
                with geo_lock:
                    for item in res:
                        if item.get("status") == "success":
                            geo_cache[item["query"]] = zh_geo(item)
                        else:
                            geo_cache[item["query"]] = None
                save_geo_cache()
            except Exception:
                geo_ok = False

    threading.Thread(target=run, daemon=True).start()



# ---------- streaming unlock check ----------
# 从本机 IP 实际请求各平台页面，按响应信号判断解锁状态；结果缓存 3 个月。
STREAM_FILE = "/etc/traffic-panel/stream_unlock.json"
STREAM_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
REGION_ZH = {"MY": "马来西亚", "US": "美国", "SG": "新加坡", "JP": "日本",
             "HK": "香港", "TW": "台湾", "GB": "英国", "AU": "澳大利亚",
             "KR": "韩国", "DE": "德国", "NL": "荷兰", "CA": "加拿大",
             "IN": "印度", "ID": "印尼", "TH": "泰国", "VN": "越南",
             "PH": "菲律宾", "CN": "中国", "FR": "法国", "BR": "巴西"}
stream_state = {"time": 0, "items": [], "checking": False}
stream_lock = threading.Lock()


def _stream_fetch(url, limit=400000):
    req = urllib.request.Request(url, headers={
        "User-Agent": STREAM_UA, "Accept-Language": "en-US,en;q=0.9"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.geturl(), r.read(limit).decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit).decode("utf-8", "ignore")
        except Exception:
            body = ""
        return e.code, e.geturl(), body
    except Exception:
        return None, url, ""


def _stream_item(name, status, region="", detail=""):
    return {"name": name, "status": status, "region": region,
            "region_zh": REGION_ZH.get(region, ""), "detail": detail}


def _check_netflix():
    s1, f1, _ = _stream_fetch("https://www.netflix.com/title/81280792")
    s2, f2, _ = _stream_fetch("https://www.netflix.com/title/80018499")
    m = re.search(r"netflix\.com/([a-z]{2})-en/", f1 or f2 or "")
    region = m.group(1).upper() if m else ""
    if s1 == 200 or s2 == 200:
        return _stream_item("Netflix", "ok", region)
    if s1 == 404 and s2 == 404:
        return _stream_item("Netflix", "partial", region, "仅自制剧")
    if s1 == 403 or s2 == 403:
        return _stream_item("Netflix", "no", region)
    return _stream_item("Netflix", "unknown", region)


def _check_disney():
    s, f, b = _stream_fetch("https://www.disneyplus.com/")
    low = b.lower()
    if "not available in your region" in low or "isn't available" in low:
        return _stream_item("Disney+", "no")
    if s == 200 and ("log in" in low or "sign up" in low):
        detail = "页面为美国站" if "u.s. site" in low else ""
        return _stream_item("Disney+", "ok", "", detail)
    return _stream_item("Disney+", "unknown")


def _check_youtube():
    s, f, b = _stream_fetch("https://www.youtube.com/premium")
    low = b.lower()
    if "not available in your country" in low:
        return _stream_item("YouTube Premium", "no")
    if s == 200 and "premium" in low:
        return _stream_item("YouTube Premium", "ok")
    return _stream_item("YouTube Premium", "unknown")


def _check_max():
    s, f, b = _stream_fetch("https://www.max.com/")
    low = b.lower()
    if "not available" in low or "isn't available" in low:
        return _stream_item("HBO Max", "no")
    if s == 200 and "sign in" in low:
        return _stream_item("HBO Max", "ok")
    return _stream_item("HBO Max", "unknown")


def _check_prime():
    s, f, b = _stream_fetch("https://www.primevideo.com/")
    m = re.search(r'"currentTerritory":"([A-Z]{2})"', b)
    region = m.group(1) if m else ""
    if s == 200:
        return _stream_item("Prime Video", "ok", region)
    return _stream_item("Prime Video", "unknown", region)


def _check_spotify():
    s, f, b = _stream_fetch(
        "https://www.spotify.com/api/content/v1/country-selector?platform=web")
    m = re.search(r"spotify\.com/([a-z]{2})-", f or "")
    region = m.group(1).upper() if m else ""
    if s == 200:
        return _stream_item("Spotify", "ok", region)
    return _stream_item("Spotify", "unknown", region)


def _check_tiktok():
    s, f, b = _stream_fetch("https://www.tiktok.com/", limit=900000)
    m = re.search(r'"region":"([A-Z]{2})"', b)
    region = m.group(1) if m else ""
    if s == 200:
        return _stream_item("TikTok", "ok", region)
    return _stream_item("TikTok", "unknown", region)


def _check_appletv():
    s, f, b = _stream_fetch("https://tv.apple.com/")
    if s == 200 and "sign in" in b.lower():
        return _stream_item("Apple TV+", "ok")
    return _stream_item("Apple TV+", "unknown")


def _check_chatgpt():
    s, f, b = _stream_fetch("https://chatgpt.com/cdn-cgi/trace")
    m = re.search(r"loc=([A-Z]{2})", b)
    region = m.group(1) if m else ""
    s2, f2, b2 = _stream_fetch("https://chatgpt.com/")
    low = b2.lower()
    if "not available in your country" in low or "unsupported_country" in low:
        return _stream_item("ChatGPT", "no", region)
    if s2 == 200:
        return _stream_item("ChatGPT", "ok", region)
    return _stream_item("ChatGPT", "unknown", region)


def _check_gemini():
    s, f, b = _stream_fetch("https://gemini.google.com/")
    low = b.lower()
    if "not available" in low or "unsupported" in low:
        return _stream_item("Gemini", "no")
    if s == 200:
        return _stream_item("Gemini", "ok")
    return _stream_item("Gemini", "unknown")


def _check_claude():
    s, f, b = _stream_fetch("https://claude.ai/")
    low = b.lower()
    if s == 403 and "just a moment" in low:
        return _stream_item("Claude", "unknown", "", "检测被平台拦截")
    if "not available" in low:
        return _stream_item("Claude", "no")
    if s == 200:
        return _stream_item("Claude", "ok")
    return _stream_item("Claude", "unknown")



def _check_bbc():
    s, f, b = _stream_fetch("https://www.bbc.co.uk/userinfo")
    try:
        info = json.loads(b)
    except Exception:
        info = {}
    region = (info.get("X-Country") or "").upper()
    if info.get("X-Ip_is_uk_combined") == "yes":
        return _stream_item("BBC iPlayer", "ok", region or "GB")
    if info.get("X-Ip_is_uk_combined") == "no":
        return _stream_item("BBC iPlayer", "no", region, "仅英国可看")
    return _stream_item("BBC iPlayer", "unknown", region)


def _check_bilibili():
    # 港澳台限定番剧播放权测试：取一集 ep_id 请求播放地址
    s, f, b = _stream_fetch(
        "https://api.bilibili.com/pgc/view/web/season?season_id=26801")
    try:
        eps = json.loads(b).get("result", {}).get("episodes") or []
        ep_id = eps[0].get("id") if eps else None
    except Exception:
        ep_id = None
    if not ep_id:
        return _stream_item("Bilibili 港澳台", "unknown")
    s2, f2, b2 = _stream_fetch(
        "https://api.bilibili.com/pgc/player/web/playurl?ep_id=%s&qn=64&fnval=16"
        % ep_id)
    try:
        code = json.loads(b2).get("code")
    except Exception:
        code = None
    if code == 0:
        return _stream_item("Bilibili 港澳台", "ok")
    if code == -10403:
        return _stream_item("Bilibili 港澳台", "no", "", "所在地区不可观看")
    return _stream_item("Bilibili 港澳台", "unknown")


def _check_abema():
    s, f, b = _stream_fetch("https://api.abema.io/v1/ip/check?device=web")
    if s == 403 and "anonymous_ip" in b:
        return _stream_item("AbemaTV", "no", "", "机房 IP 被识别")
    if s == 200:
        return _stream_item("AbemaTV", "ok", "JP")
    return _stream_item("AbemaTV", "unknown")


def _check_paramount():
    s, f, b = _stream_fetch("https://www.paramountplus.com/")
    if f and "/intl/" in f:
        return _stream_item("Paramount+", "no", "", "跳转国际版页面")
    if s == 200 and "sign in" in b.lower():
        return _stream_item("Paramount+", "ok")
    return _stream_item("Paramount+", "unknown")


def _check_peacock():
    s, f, b = _stream_fetch("https://www.peacocktv.com/")
    if f and "unavailable" in f:
        return _stream_item("Peacock", "no", "", "所在地区不可用")
    if s == 200:
        return _stream_item("Peacock", "ok")
    return _stream_item("Peacock", "unknown")


def _check_crunchyroll():
    s, f, b = _stream_fetch("https://www.crunchyroll.com/")
    low = b.lower()
    if s == 403 and "just a moment" in low:
        return _stream_item("Crunchyroll", "unknown", "", "检测被平台拦截")
    if "not available" in low:
        return _stream_item("Crunchyroll", "no")
    if s == 200:
        return _stream_item("Crunchyroll", "ok")
    return _stream_item("Crunchyroll", "unknown")


def _check_viu():
    s, f, b = _stream_fetch("https://www.viu.com/")
    m = re.search(r"viu\.com/ott/([a-z]{2})", f or "")
    region = m.group(1).upper() if m else ""
    if s == 200 and region:
        return _stream_item("Viu", "ok", region)
    if s == 200:
        return _stream_item("Viu", "ok")
    return _stream_item("Viu", "unknown", region)


def _check_iqiyi():
    s, f, b = _stream_fetch("https://www.iq.com/")
    if s == 200 and "sign in" in b.lower():
        return _stream_item("iQIYI 国际版", "ok")
    return _stream_item("iQIYI 国际版", "unknown")


def _check_wetv():
    s, f, b = _stream_fetch("https://wetv.vip/")
    if s == 200:
        return _stream_item("WeTV", "ok")
    return _stream_item("WeTV", "unknown")



def _check_steam():
    s, f, b = _stream_fetch("https://store.steampowered.com/")
    for symbol, region, currency in (
            ("RM", "MY", "MYR"), ("HK$", "HK", "HKD"), ("NT$", "TW", "TWD"),
            ("S$", "SG", "SGD"), ("JP¥", "JP", "JPY"), ("₩", "KR", "KRW"),
            ("€", "", "EUR"), ("£", "GB", "GBP"), ("$", "US", "USD")):
        if re.search(re.escape(symbol) + r"\s?\d", b):
            return _stream_item("Steam 商店", "ok", region, "货币 " + currency)
    if s == 200:
        return _stream_item("Steam 商店", "unknown", "", "未识别商店货币")
    return _stream_item("Steam 商店", "unknown")


def _check_googleplay():
    # Google Play 服务端页面不带可靠地区/货币信号，不误报地区
    s, f, b = _stream_fetch("https://play.google.com/store")
    if s == 200:
        return _stream_item("Google Play", "unknown", "", "商店可打开，地区未验证")
    return _stream_item("Google Play", "unknown")

def _check_kktv():
    s, f, b = _stream_fetch("https://www.kktv.me/")
    if s == 403:
        return _stream_item("KKTV", "no", "", "地區限制（403）")
    if s == 200:
        return _stream_item("KKTV", "ok", "TW")
    return _stream_item("KKTV", "unknown")


def _homepage_only(name, url, block_markers):
    # 首页能打开不等于能播放；没有可靠播放信号时标检测受限，不误报解锁
    s, f, b = _stream_fetch(url)
    for marker in block_markers:
        if marker in b:
            return _stream_item(name, "no", "", "地區限制")
    if s == 200:
        return _stream_item(name, "unknown", "", "首页可打开，播放未验证")
    return _stream_item(name, "unknown")


def _check_linetv():
    return _homepage_only("Line TV", "https://www.linetv.tw/",
                          ("僅限台灣", "地區限制"))


def _check_unext():
    return _homepage_only("U-NEXT", "https://video.unext.jp/",
                          ("海外から", "ご利用いただけません"))


def _check_tver():
    return _homepage_only("TVer", "https://tver.jp/",
                          ("海外から", "ご利用いただけません"))


def _check_wavve():
    return _homepage_only("Wavve", "https://www.wavve.com/",
                          ("해외에서", "국내에서만"))


def _check_tving():
    return _homepage_only("TVING", "https://www.tving.com/",
                          ("해외에서", "국내에서만"))


def _check_mytv():
    return _homepage_only("myTV SUPER", "https://www.mytvsuper.com/home/",
                          ("not available in your region",))



PUBLIC_DNS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
              "149.112.112.112", "2001:4860:4860::8888",
              "2001:4860:4860::8844", "2606:4700:4700::1111"}


def _dns_unlock_suspected():
    """系统 DNS 不是公共解析器且 Netflix 解析结果与公共 DoH 不一致时，
    疑似用了 DNS 解锁解析器。CDN 边缘 IP 不同不算（只看 Netflix）。"""
    try:
        servers = []
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
        if not servers or all(s in PUBLIC_DNS for s in servers):
            return False
    except Exception:
        return False
    try:
        system_ips = set(socket.gethostbyname_ex("www.netflix.com")[2])
        req = urllib.request.Request(
            "https://cloudflare-dns.com/dns-query?name=www.netflix.com&type=A",
            headers={"accept": "application/dns-json",
                     "User-Agent": STREAM_UA})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r)
        doh_ips = {a["data"] for a in data.get("Answer", [])
                   if a.get("type") == 1}
        return bool(system_ips and doh_ips and not (system_ips & doh_ips))
    except Exception:
        return False


def _own_country():
    s, f, b = _stream_fetch("https://chatgpt.com/cdn-cgi/trace")
    m = re.search(r"loc=([A-Z]{2})", b)
    return m.group(1) if m else ""


def _unlock_method(item, own_country, dns_suspected):
    if item.get("status") not in ("ok", "partial"):
        return ""
    if dns_suspected:
        return "DNS 解锁"
    region = item.get("region") or ""
    if region and own_country and region != own_country:
        return "地区不一致"
    return "原生解锁"


STREAM_CHECKS = [_check_netflix, _check_disney, _check_youtube, _check_max,
                 _check_prime, _check_paramount, _check_peacock, _check_bbc,
                 _check_spotify, _check_tiktok, _check_appletv,
                 _check_bilibili, _check_abema, _check_crunchyroll,
                 _check_viu, _check_iqiyi, _check_wetv,
                 _check_kktv, _check_linetv, _check_unext, _check_tver,
                 _check_wavve, _check_tving, _check_mytv,
                 _check_steam, _check_googleplay,
                 _check_chatgpt, _check_gemini, _check_claude]


def run_stream_check():
    with stream_lock:
        if stream_state["checking"]:
            return
        stream_state["checking"] = True
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            items = list(ex.map(lambda fn: fn(), STREAM_CHECKS))
        _own = _own_country()
        _dns_suspected = _dns_unlock_suspected()
        for _it in items:
            _it["method"] = _unlock_method(_it, _own, _dns_suspected)
        with stream_lock:
            stream_state["items"] = items
            stream_state["time"] = time.time()
        try:
            tmp = STREAM_FILE + ".tmp"
            with open(tmp, "w") as fh:
                json.dump({"time": stream_state["time"], "items": items},
                          fh, ensure_ascii=False)
            os.replace(tmp, STREAM_FILE)
            os.chmod(STREAM_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    finally:
        with stream_lock:
            stream_state["checking"] = False


def load_stream_cache():
    try:
        with open(STREAM_FILE) as fh:
            data = json.load(fh)
        with stream_lock:
            stream_state["time"] = data.get("time", 0)
            stream_state["items"] = data.get("items", [])
    except Exception:
        pass


def _stream_scheduler():
    load_stream_cache()
    while True:
        try:
            if time.time() - stream_state["time"] > 90 * 24 * 3600:
                run_stream_check()
        except Exception:
            pass
        time.sleep(600)


def stream_snapshot():
    with stream_lock:
        return {"time": stream_state["time"],
                "items": list(stream_state["items"]),
                "checking": stream_state["checking"]}


# ---------- IP risk assessment ----------
# 本地信号综合判定：Spamhaus DROP 名单（本地下载匹配，不外发 IP）+
# 机房/云服务商识别 + 国外 IP + 未知设备 + 疑似扫描行为。
IP_DROP_FILE = "/etc/traffic-panel/lists/ip_drop.txt"
OWN_IPS = set(SECRETS.get("own_ips", []))  # installer fills in own IPs
HOSTING_KEYWORDS = (
    "cloud", "hosting", "data center", "datacenter", "server", "vps",
    "amazon", "aws", "google cloud", "azure", "digitalocean", "linode",
    "vultr", "ovh", "hetzner", "ip volume", "mevspace", "hostgnome",
    "acedatacenters", "xTom", "passion only", "contabo", "leaseweb",
    "choopa", "m247", "datacamp", "pfcloud", "gcore", "cdn77")
ip_drop_intervals = []
ip_drop_lock = threading.Lock()
ip_drop_time = 0.0


def _ip_to_int(ip):
    try:
        return int(ipaddress.ip_address(ip))
    except Exception:
        return None


def _load_ip_drop():
    global ip_drop_intervals, ip_drop_time
    intervals = []
    try:
        with open(IP_DROP_FILE) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    net = ipaddress.ip_network(line)
                    intervals.append((int(net.network_address),
                                      int(net.broadcast_address)))
                except Exception:
                    continue
        ip_drop_time = os.path.getmtime(IP_DROP_FILE)
    except Exception:
        intervals = []
    intervals.sort()
    with ip_drop_lock:
        ip_drop_intervals = intervals


def _download_ip_drop():
    global ip_drop_time
    try:
        req = urllib.request.Request(
            "https://www.spamhaus.org/drop/drop.txt",
            headers={"User-Agent": STREAM_UA})
        with urllib.request.urlopen(req, timeout=20) as r:
            text = r.read().decode("utf-8", "ignore")
        nets = []
        for line in text.splitlines():
            line = line.split(";")[0].strip()
            if not line:
                continue
            try:
                ipaddress.ip_network(line)
                nets.append(line)
            except Exception:
                continue
        if len(nets) < 500:
            return
        os.makedirs(os.path.dirname(IP_DROP_FILE), exist_ok=True)
        tmp = IP_DROP_FILE + ".tmp"
        with open(tmp, "w") as fh:
            fh.write("\n".join(nets))
        os.replace(tmp, IP_DROP_FILE)
        _load_ip_drop()
        ip_drop_time = time.time()
    except Exception:
        pass


def _ip_drop_scheduler():
    _load_ip_drop()
    while True:
        try:
            if time.time() - ip_drop_time > 12 * 3600:
                _download_ip_drop()
        except Exception:
            pass
        time.sleep(1800)


def _in_ip_drop(ip):
    val = _ip_to_int(ip)
    if val is None or ":" in ip:
        return False
    with ip_drop_lock:
        intervals = ip_drop_intervals
    lo, hi = 0, len(intervals) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        start, end = intervals[mid]
        if val < start:
            hi = mid - 1
        elif val > end:
            lo = mid + 1
        else:
            return True
    return False


def ip_risk(ip, kind="client", record=None, banned=None):
    """kind: client=VLESS 客户端/IP 统计；sys=系统连接对端（软判定）。"""
    if not ip:
        return {"level": "unknown", "label": "未知", "reasons": []}
    if ip in OWN_IPS:
        return {"level": "low", "label": "自有节点", "reasons": ["自有服务器 IP"]}
    with blocked_lock:
        is_blocked = ip in blocked_ips
    if is_blocked:
        return {"level": "blocked", "label": "已拒绝",
                "reasons": ["已被拒绝连接"]}
    reasons = []
    score = 0
    if _in_ip_drop(ip):
        score += 5
        reasons.append("命中 Spamhaus DROP 恶意网段名单")
    if banned and ip in banned:
        score += 5
        reasons.append("已被 fail2ban 封禁")
    geo = geo_cache.get(ip) or {}
    isp = (geo.get("isp") or "")
    country = geo.get("country") or ""
    with nick_lock:
        nick = nicknames.get(ip)
    if nick and score == 0:
        return {"level": "low", "label": "可信设备",
                "reasons": ["已备注的自有设备"]}
    if kind != "sys":
        low_isp = isp.lower()
        if any(k in low_isp for k in HOSTING_KEYWORDS):
            score += 2
            reasons.append("机房/云服务商 IP（" + isp + "）")
        if country and country != "中国":
            score += 1
            reasons.append("国外 IP（" + country + "）")
        if country == "中国" and any(k in isp for k in ("电信", "联通", "移动")):
            score -= 1
            reasons.append("国内住宅宽带")
        if ip not in known_ips and not nick:
            score += 1
            reasons.append("未知设备")
        if record:
            conns = record.get("vless_conns") or 0
            traffic = (record.get("down") or 0) + (record.get("up") or 0)
            domains = record.get("domains") or []
            if conns >= 5 and traffic < 200 * 1024 and not domains:
                score += 2
                reasons.append("多次连接但流量极小且无访问内容，疑似扫描探测")
            elif conns >= 20:
                score += 1
                reasons.append("连接次数频繁（" + str(conns) + " 次）")
    score = max(0, score)
    if score >= 4:
        level, label = "high", "高风险"
    elif score >= 2:
        level, label = "medium", "中风险"
    else:
        level, label = "low", "低风险"
    if not reasons:
        reasons.append("未发现风险信号")
    return {"level": level, "label": label, "reasons": reasons, "score": score}

# ---------- sources ----------
_flows_cache = {"time": 0, "flows": []}
FLOW_SEEN = {}   # (local, remote) -> first seen ts (for durations)


def tcp_flows():
    now = time.time()
    if now - _flows_cache["time"] < 1.5:
        return _flows_cache["flows"]
    try:
        out = subprocess.run(["ss", "-tiep", "state", "established"],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return _flows_cache["flows"]
    flows, cur = [], None
    for line in out.splitlines():
        m = re.match(r"^\d+\s+\d+\s+(\S+)\s+(\S+)(.*)$", line)
        if m:
            proc = ""
            mu = re.search(r'users:\(\("([^"]+)"', m.group(3))
            if mu:
                proc = mu.group(1)
            else:
                mc = re.search(r"cgroup:/system\.slice/([a-z0-9-]+)\.service", m.group(3))
                if mc:
                    proc = mc.group(1)
            if m.group(1).startswith(("127.", "[::1]")) and m.group(2).startswith(("127.", "[::1]")):
                cur = None
                continue
            # normalize IPv4-mapped IPv6 ([::ffff:1.2.3.4]:443 -> 1.2.3.4:443)
            # so geo / IP stats / nicknames key on the plain IPv4 address
            local = re.sub(r"^\[::ffff:(\d+\.\d+\.\d+\.\d+)\]:", r"\1:", m.group(1))
            remote = re.sub(r"^\[::ffff:(\d+\.\d+\.\d+\.\d+)\]:", r"\1:", m.group(2))
            cur = {"local": local, "remote": remote,
                   "proc": proc, "rx": 0, "tx": 0}
            flows.append(cur)
        elif cur is not None and line.startswith("\t"):
            m1 = re.search(r"bytes_received:(\d+)", line)
            m2 = re.search(r"bytes_acked:(\d+)", line)
            if m1:
                cur["rx"] = int(m1.group(1))
            if m2:
                cur["tx"] = int(m2.group(1))
    live = set()
    for f in flows:
        key = (f["local"], f["remote"])
        live.add(key)
        if key not in FLOW_SEEN:
            FLOW_SEEN[key] = now
    for key in list(FLOW_SEEN):
        if key not in live:
            del FLOW_SEEN[key]
    _flows_cache.update({"time": now, "flows": flows})
    return flows


def ip_of(addr):
    return addr.rsplit(":", 1)[0].strip("[]")


def port_of(addr):
    return addr.rsplit(":", 1)[-1]


# ---------- unified sample ----------
def sample():
    global prev_dev, prev_dev_t, seed_done
    now = time.time()
    rx, tx = dev_bytes()
    if prev_dev is None:
        down = up = 0.0
    else:
        dt = max(now - prev_dev_t, 0.001)
        down = max(0.0, (rx - prev_dev[0]) / dt)
        up = max(0.0, (tx - prev_dev[1]) / dt)
    prev_dev, prev_dev_t = (rx, tx), now

    rows = []
    geo_ips = []
    client_list = []
    xi = xui_db_info()
    node_label = (xi.get("remark") or "VLESS") + " · 443"
    access_log_refresh()

    for f in tcp_flows():
        lip, lport = parse_addr(f["local"])
        rip, rport = parse_addr(f["remote"])
        proc = f["proc"]
        key = (f["local"], f["remote"])
        old = prev_flow.get(key)
        if old:
            dt = max(now - old[0], 0.001)
            r_rx = max(0.0, (f["rx"] - old[1]) / dt)
            r_tx = max(0.0, (f["tx"] - old[2]) / dt)
        else:
            r_rx = r_tx = 0.0
        prev_flow[key] = (now, f["rx"], f["tx"])
        dur = max(0.0, now - FLOW_SEEN.get(key, now))
        geo_ips.append(rip)
        if lport == 443:
            # VLESS inbound: rx = client upload, tx = client download
            client_list.append((rip, "VLESS", f["remote"]))
            site = access_domain(f["remote"])
            rows.append({
                "kind": "vless", "key": f["remote"], "src": f["remote"],
                "service": "VLESS", "target": node_label,
                "proto": "TCP",
                "up_total": f["rx"], "down_total": f["tx"],
                "up": r_rx, "down": r_tx, "duration": dur,
                "owner": "xray · vless-reality", "proc": "xray",
                "killable": True, "geo_ip": rip, "website": site,
                "detail": {
                    "访问网站": site or "—",
                    "节点": xi.get("remark") or "VLESS",
                    "来源端口": str(rport or ""),
                    "本地端口": "443",
                    "进程": proc or "xray",
                },
            })
            continue
        if proc.startswith("xray"):
            service, owner, killable = "VLESS 出口", "xray · 出站", True
        elif lport == 39625:
            service, owner, killable = "3x-ui 面板", "x-ui", False
        elif lport == 2096:
            service, owner, killable = "订阅", "x-ui", False
        elif lport == PORT:
            service, owner, killable = "监控面板", "traffic-panel", False
        elif proc == "sshd" or lport == 22:
            service, owner, killable = "SSH", "sshd", False
        elif proc in ("agent", "komari-agent") or proc.startswith("komari"):
            service, owner, killable = "探针 agent", proc, False
        elif proc:
            service, owner, killable = "系统", proc, True
        else:
            service, owner, killable = "系统", "—", True
        ptr_ensure(rip)
        rows.append({
            "kind": "sys", "key": f["remote"], "src": f["local"],
            "service": service, "target": f["remote"],
            "proto": "TCP",
            "up_total": f["tx"], "down_total": f["rx"],
            "up": r_tx, "down": r_rx, "duration": dur,
            "owner": owner, "proc": proc,
            "killable": killable, "geo_ip": rip, "website": None,
            "detail": {
                "反向解析": ptr_cache.get(rip) or "—",
            },
        })
    for k in list(prev_flow):
        if now - prev_flow[k][0] > 10:
            del prev_flow[k]

    f2b = fail2ban_info()
    geo_ips.extend(b["ip"] for b in f2b.get("banned", []))
    geo_ensure(geo_ips)
    with geo_lock:
        for r in rows:
            r["geo"] = geo_cache.get(r.get("geo_ip", ""))
        for b in f2b.get("banned", []):
            b["geo"] = geo_cache.get(b["ip"])

    if not seed_done and not known_ips and client_list:
        for _ip, _s, _k in client_list:
            if _ip:
                known_ips[_ip] = {"first_seen": now, "seed": True}
        save_known()
        seed_done = True
    alerts = []
    _real_ips = set()
    for _r in rows:
        if _r.get("kind") in ("vless", "hy2") and (
                _r.get("website") or
                (_r.get("up_total") or 0) + (_r.get("down_total") or 0) >= 50000):
            _real_ips.add(_r.get("geo_ip"))
    for _ip, _svc, _key in client_list:
        if _ip not in _real_ips and _svc == "VLESS":
            continue
        if not _ip or _ip in known_ips:
            new_seen.pop(_ip, None)
            continue
        if _ip not in new_seen:
            new_seen[_ip] = now
        alerts.append({"kind": "device", "key": _ip, "ip": _ip, "service": _svc,
                       "geo": geo_cache.get(_ip), "first_seen": new_seen[_ip]})

    rows.sort(key=lambda r: (r["down"] + r["up"]), reverse=True)
    counts = {"vless": sum(1 for r in rows if r["kind"] == "vless"),
              "hy2": 0,
              "sys": sum(1 for r in rows if r["kind"] == "sys")}
    with closed_lock:
        closed = list(closed_list)
    dy = daily_summary()
    sv = service_status()
    _today = (dy.get("today") or {})
    _devs = _today.get("devices") or {}
    for _ip, _t in sorted(_devs.items(), key=lambda kv: -kv[1].get("down", 0)):
        if _t.get("down", 0) > ANOMALY_IP_DAY_GB * 1024 ** 3:
            alerts.append({"kind": "anomaly", "key": "anomaly:ip:" + _ip,
                           "msg": "流量异常：" + _ip + " 今日已下载 "
                           + _fmt_bytes(_t["down"]) + "（超过 "
                           + str(ANOMALY_IP_DAY_GB) + " GB）"})
    _m = _today.get("machine") or {}
    if _m.get("down", 0) > ANOMALY_MACHINE_DAY_GB * 1024 ** 3:
        alerts.append({"kind": "anomaly", "key": "anomaly:machine",
                       "msg": "流量异常：今日整机下载已达 "
                       + _fmt_bytes(_m["down"]) + "（超过 "
                       + str(ANOMALY_MACHINE_DAY_GB) + " GB）"})
    live_ips = {ip for ip, _svc, _key in client_list if _svc == "VLESS"}
    _ips = ipstats_summary(live_ips)
    # IP 统计里的历史 IP 也补查位置（异步批量查询，查到后下一次刷新显示）
    geo_ensure([_r["ip"] for _r in _ips["ips"]])
    with geo_lock:
        for _r in _ips["ips"]:
            if not _r.get("geo"):
                _r["geo"] = geo_cache.get(_r["ip"])
    _banned = {b["ip"] for b in f2b.get("banned", [])}
    _rec_by_ip = {}
    for _r in _ips["ips"]:
        _r["risk"] = ip_risk(_r["ip"], kind="client", record=_r, banned=_banned)
        _rec_by_ip[_r["ip"]] = _r
    for _row in rows:
        _gip = _row.get("geo_ip", "")
        _row["risk"] = ip_risk(_gip, kind=_row.get("kind", "sys"),
                               record=_rec_by_ip.get(_gip), banned=_banned)
    _tops = top_domains()
    _doms = []
    for _r in _ips["ips"]:
        _doms.extend(x["d"] for x in _r.get("domains", []))
        _doms.extend(e.get("site", "") for e in _r.get("history", []))
    _doms.extend(t["d"] for t in _tops)
    with overrides_lock:
        _overrides = dict(domain_overrides)
    return {"time": now, "down": down, "up": up, "rows": rows, "counts": counts,
            "daily": dy, "alerts": alerts,
            "services": sv,
            "sources": {"x-ui 数据库": xui_ok, "xray": xray_ok,
                        "访问日志": access_ok,
                        "fail2ban": f2b_ok, "geo": geo_ok},
            "closed": closed,
            "nodes": node_info(dy, sv),
            "ipstats": _ips,
            "stream": stream_snapshot(),
            "nicknames": dict(nicknames),
            "blocked_ips": sorted(blocked_ips.keys()),
            "fail2ban": f2b,
            "top_domains": _tops,
            "domain_meta": domain_meta_for(_doms),
            "overrides": _overrides,
            "lists_status": lists_status(),
            "cert": cert_info(),
            "hw": hw_info()}


# ---------- kill ----------
def _ss_kill(remote):
    ip, port = remote.rsplit(":", 1)
    ip = ip.strip("[]")
    if not port.isdigit():
        return False, "bad port"
    # safety: never kill SSH / panel / 3x-ui management flows
    for f in tcp_flows():
        if f["remote"] == remote:
            _lip, lport = parse_addr(f["local"])
            if lport in (22, PORT, 39625, 2096) or f["proc"] == "sshd":
                return False, "管理通道连接不可断开"
    try:
        r = subprocess.run(["ss", "-K", "dst", ip, "dport", port],
                           capture_output=True, text=True, timeout=10)
        closed = re.search(r"(\d+) sockets? closed", r.stdout or "")
        if r.returncode == 0 and closed and int(closed.group(1)) > 0:
            return True, "socket closed"
        # inbound sockets may be IPv4-mapped IPv6; retry in mapped form
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
            r = subprocess.run(["ss", "-K", "dst", "::ffff:" + ip, "dport", port],
                               capture_output=True, text=True, timeout=10)
            closed = re.search(r"(\d+) sockets? closed", r.stdout or "")
            if r.returncode == 0 and closed and int(closed.group(1)) > 0:
                return True, "socket closed"
        if r.returncode == 0:
            return False, "没有找到这条连接（可能已经断开）"
        return False, (r.stderr or "ss -K failed").strip()
    except Exception as e:
        return False, str(e)


def do_kill(kind, key):
    if kind in ("vless", "sys"):
        return _ss_kill(key)
    return False, "unknown kind"


def do_kill_ip(ip):
    """断开某 IP 的全部实时 VLESS 连接（只动 443 入站，不碰该 IP 的
    SSH / 面板连接）。返回 (killed_count, detail)。"""
    killed = 0
    for f in tcp_flows():
        _lip, lport = parse_addr(f["local"])
        if lport != 443 or ip_of(f["remote"]) != ip:
            continue
        ok, _d = _ss_kill(f["remote"])
        if ok:
            killed += 1
    if killed:
        return killed, f"已断开 {killed} 条 VLESS 连接"
    return 0, "该 IP 当前没有实时 VLESS 连接"


RESTARTABLE = {"x-ui": "x-ui", "Komari agent": "komari-agent",
               "fail2ban": "fail2ban"}


def do_restart(name):
    unit = RESTARTABLE.get(name)
    if not unit:
        return False, "不允许重启该服务（面板自身不可从面板重启）"
    try:
        r = subprocess.run(["systemctl", "restart", unit],
                           capture_output=True, text=True, timeout=30)
        svc_cache["time"] = 0  # 让下次采样立刻重新读取服务状态
        if r.returncode == 0:
            return True, name + " 已重启"
        return False, (r.stderr or "restart failed").strip()
    except Exception as e:
        return False, str(e)


def export_csv(kind):
    """Return (filename, csv_text) for daily / ipstats / history."""
    buf = io.StringIO()
    w = csv.writer(buf)
    if kind == "daily":
        w.writerow(["日期", "整机上传(B)", "整机下载(B)", "VLESS上传(B)", "VLESS下载(B)"])
        with daily_lock:
            days = dict(daily.get("days") or {})
        for d in sorted(days):
            v = days[d]
            m = v.get("machine") or {}
            vl = v.get("vless") or {}
            w.writerow([d, m.get("up", 0), m.get("down", 0),
                        vl.get("up", 0), vl.get("down", 0)])
        return "daily-traffic.csv", buf.getvalue()
    if kind == "ipstats":
        w.writerow(["IP", "备注", "服务", "VLESS连接数",
                    "上传(B)", "下载(B)", "总时长(秒)", "最长单次(秒)",
                    "首次出现", "最近出现"])
        with ipstats_lock:
            items = list(ipstats.items())
        for ip, r in sorted(items, key=lambda kv: -(kv[1].get("vless_down", 0))):
            w.writerow([ip, nicknames.get(ip, ""), " ".join(r.get("services") or []),
                        r.get("vless_conns", 0),
                        r.get("vless_up", 0), r.get("vless_down", 0),
                        round(r.get("vless_dur", 0), 1), round(r.get("vless_longest", 0), 1),
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["first_seen"]))
                        if r.get("first_seen") else "",
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["last_seen"]))
                        if r.get("last_seen") else ""])
        return "ip-stats.csv", buf.getvalue()
    if kind == "history":
        w.writerow(["IP", "时间", "目标", "上传(B)", "下载(B)", "时长(秒)"])
        with ipstats_lock:
            items = list(ipstats.items())
        rows = []
        for ip, r in items:
            for ev in (r.get("history") or []):
                rows.append((ev.get("t", 0), ip, ev))
        rows.sort(key=lambda x: -x[0])
        for t, ip, ev in rows:
            w.writerow([ip,
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else "",
                        ev.get("site", ""), ev.get("up", 0), ev.get("down", 0),
                        round(ev.get("dur", 0), 1)])
        return "behavior-history.csv", buf.getvalue()
    return None, ""


# ---------- auth ----------
def verify_password(password):
    try:
        h = hashlib.scrypt(password.encode(), salt=PANEL_SALT, n=16384, r=8, p=1)
        return secrets.compare_digest(h, PANEL_HASH)
    except Exception:
        return False


def client_ip(handler):
    # direct HTTPS (no reverse proxy): the peer address is the real client;
    # X-Real-IP would be spoofable here, so it is ignored
    return handler.client_address[0]


def authed(handler):
    cookie = handler.headers.get("Cookie") or ""
    m = re.search(r"panel_session=([A-Za-z0-9_\-]+)", cookie)
    if not m:
        return False
    exp = sessions.get(m.group(1))
    if exp and exp > time.time():
        return True
    if m.group(1) in sessions:
        sessions.pop(m.group(1), None)
        save_sessions()
    return False


def new_captcha():
    a = secrets.randbelow(19) + 2
    b = secrets.randbelow(19) + 2
    if secrets.randbelow(2):
        q, ans = f"{a} + {b}", a + b
    else:
        big, small = max(a, b), min(a, b)
        q, ans = f"{big} - {small}", big - small
    cid = secrets.token_urlsafe(12)
    captchas[cid] = (ans, time.time() + 300)
    return cid, q


def do_login(handler, payload):
    ip = client_ip(handler)
    now = time.time()
    count, locked_until = failures.get(ip, (0, 0))
    if locked_until > now:
        return 429, {"ok": False, "detail": "尝试次数过多，请 5 分钟后再试"}
    cid = payload.get("captcha_id", "")
    entry = captchas.pop(cid, None)
    try:
        given = int(str(payload.get("captcha_answer", "")).strip())
    except (TypeError, ValueError):
        given = None
    if not entry or entry[1] < now or given != entry[0]:
        failures[ip] = (count + 1, now + 300 if count + 1 >= 5 else 0)
        return 401, {"ok": False, "detail": "人机验证不对，请重试"}
    if payload.get("username") != PANEL_USER or not verify_password(payload.get("password") or ""):
        failures[ip] = (count + 1, now + 300 if count + 1 >= 5 else 0)
        return 401, {"ok": False, "detail": "账号或密码不对"}
    failures.pop(ip, None)
    token = secrets.token_urlsafe(32)
    sessions[token] = now + SESSION_TTL
    save_sessions()
    return 200, {"ok": True, "token": token}


class Handler(BaseHTTPRequestHandler):
    def _normalize_path(self):
        """Only the random panel path exists; everything else 404s.
        Strips the prefix so routing below matches the Sydney panel."""
        path, sep, query = self.path.partition("?")
        if path == PANEL_PATH.rstrip("/"):
            path = PANEL_PATH
        if not path.startswith(PANEL_PATH):
            return False
        rest = path[len(PANEL_PATH):]
        self.path = "/" + rest + (sep + query if sep else "")
        return True

    def _not_found(self):
        self.send_response(404)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _headers(self, ctype, length, extra=None):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _unauthorized(self):
        body = json.dumps({"error": "unauthorized"}).encode()
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._normalize_path():
            self._not_found()
            return
        if self.path == "/manifest.json":
            body = json.dumps({
                "name": "连接总览",
                "short_name": "连接总览",
                "display": "standalone",
                "background_color": "#111827",
                "theme_color": "#111827",
                "scope": PANEL_PATH,
                "start_url": PANEL_PATH,
                "icons": [
                    {"src": "icon-192.png", "sizes": "192x192", "type": "image/png"},
                    {"src": "icon-512.png", "sizes": "512x512", "type": "image/png"},
                ],
            }, ensure_ascii=False).encode()
            self._headers("application/manifest+json", len(body))
            self.wfile.write(body)
        elif self.path in ("/icon-192.png", "/apple-touch-icon.png"):
            self._headers("image/png", len(ICONS[192]))
            self.wfile.write(ICONS[192])
        elif self.path == "/icon-512.png":
            self._headers("image/png", len(ICONS[512]))
            self.wfile.write(ICONS[512])
        elif self.path == "/api/captcha":
            cid, q = new_captcha()
            body = json.dumps({"id": cid, "question": q}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
        elif self.path in ("/", "/index.html"):
            body = (PAGE if authed(self) else LOGIN_PAGE).encode()
            self._headers("text/html; charset=utf-8", len(body))
            self.wfile.write(body)
        elif self.path.startswith("/api/qr"):
            if not authed(self):
                self._unauthorized()
                return
            kind = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query).get("kind", [""])[0]
            _xi = xui_db_info()
            text = {"vless": _xi.get("link", ""),
                    "sub": _xi.get("sub_url", "")}.get(kind, "")
            svg = qr_svg(text) if text else None
            if svg:
                body = json.dumps({"ok": True, "svg": svg}).encode()
            else:
                body = json.dumps({"ok": False, "detail": "二维码不可用"}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
        elif self.path.startswith("/api/export"):
            if not authed(self):
                self._unauthorized()
                return
            kind = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query).get("kind", [""])[0]
            fname, text = export_csv(kind)
            if not fname:
                body = json.dumps({"ok": False, "detail": "未知的导出类型"}).encode()
                self._headers("application/json", len(body))
                self.wfile.write(body)
                return
            body = text.encode()
            self._headers("text/csv; charset=utf-8", len(body),
                          {"Content-Disposition": 'attachment; filename="' + fname + '"'})
            self.wfile.write(body)
        elif self.path == "/api/notify_config":
            if not authed(self):
                self._unauthorized()
                return
            with notify_lock:
                cfg = dict(notify_cfg)
            body = json.dumps({"ok": True, "config": cfg}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
        elif self.path in ("/api", "/api/unified"):
            if not authed(self):
                self._unauthorized()
                return
            body = json.dumps(sample()).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    def do_POST(self):
        if not self._normalize_path():
            self._not_found()
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            payload = {}
        if self.path == "/api/login":
            status, result = do_login(self, payload)
            body = json.dumps(result).encode()
            extra = {}
            if status == 200:
                extra["Set-Cookie"] = (
                    f"panel_session={result['token']}; Path={PANEL_PATH}; "
                    f"HttpOnly; SameSite=Lax; Secure; Max-Age={SESSION_TTL}")
                result = {"ok": True}
                body = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/logout":
            cookie = self.headers.get("Cookie") or ""
            m = re.search(r"panel_session=([A-Za-z0-9_\-]+)", cookie)
            if m:
                sessions.pop(m.group(1), None)
                save_sessions()
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie",
                f"panel_session=; Path={PANEL_PATH}; HttpOnly; SameSite=Lax; Secure; Max-Age=0")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/reboot":
            if not authed(self):
                self._unauthorized()
                return
            # 重启前先保存面板全部状态，避免丢失最近一分钟的统计
            for _save in (save_daily, save_ipstats, save_known, save_closed,
                          save_nicknames, save_notify, save_blocked,
                          save_overrides, save_geo_cache, save_sessions):
                try:
                    _save()
                except Exception:
                    pass
            try:
                # 延迟 3 秒重启，确保响应先返回浏览器；systemctl reboot 为
                # 正常关机流程，各服务干净停止、开机后由 systemd 自动拉起
                subprocess.Popen(["systemd-run", "--on-active=3s", "--collect",
                                  "--unit=panel-reboot", "systemctl", "reboot"],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
                ok, detail = True, "reboot scheduled"
            except Exception as e:
                ok, detail = False, str(e)
            body = json.dumps({"ok": ok, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/stream_refresh":
            if not authed(self):
                self._unauthorized()
                return
            with stream_lock:
                _checking = stream_state["checking"]
                _age = time.time() - stream_state["time"]
            if _checking:
                ok, detail = False, "正在检测中，请稍后再看"
            elif _age < 300:
                ok, detail = False, "刚检测过，5 分钟后再试"
            else:
                threading.Thread(target=run_stream_check, daemon=True).start()
                ok, detail = True, "已开始检测，约 15 秒后自动刷新"
            body = json.dumps({"ok": ok, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/trust":
            if not authed(self):
                self._unauthorized()
                return
            ip = payload.get("ip", "")
            if ip:
                known_ips[ip] = {"first_seen": time.time()}
                new_seen.pop(ip, None)
                save_known()
            body = json.dumps({"ok": True}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/kill":
            if not authed(self):
                self._unauthorized()
                return
            try:
                ok, detail = do_kill(payload.get("kind"), payload.get("key"))
            except Exception as e:
                ok, detail = False, str(e)
            body = json.dumps({"ok": ok, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/kill_ip":
            if not authed(self):
                self._unauthorized()
                return
            ip = (payload.get("ip") or "").strip()
            if not ip:
                body = json.dumps({"ok": False, "detail": "缺少 IP"}).encode()
            else:
                try:
                    n, detail = do_kill_ip(ip)
                except Exception as e:
                    n, detail = 0, str(e)
                body = json.dumps({"ok": n > 0, "killed": n, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/block_ip":
            if not authed(self):
                self._unauthorized()
                return
            ip = (payload.get("ip") or "").strip()
            block = bool(payload.get("block"))
            try:
                ok, detail = do_block_ip(ip, block)
            except Exception as e:
                ok, detail = False, str(e)
            body = json.dumps({"ok": ok, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/domain_override":
            if not authed(self):
                self._unauthorized()
                return
            try:
                ok, detail = do_domain_override(payload.get("domain"), payload.get("name"),
                                                payload.get("cat"), payload.get("risk"),
                                                bool(payload.get("clear")))
            except Exception as e:
                ok, detail = False, str(e)
            body = json.dumps({"ok": ok, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/nickname":
            if not authed(self):
                self._unauthorized()
                return
            ip = (payload.get("ip") or "").strip()
            name = (payload.get("name") or "").strip()[:20]
            if ip:
                with nick_lock:
                    if name:
                        nicknames[ip] = name
                    else:
                        nicknames.pop(ip, None)
                save_nicknames()
            body = json.dumps({"ok": True}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/restart":
            if not authed(self):
                self._unauthorized()
                return
            try:
                ok, detail = do_restart(payload.get("service", ""))
            except Exception as e:
                ok, detail = False, str(e)
            body = json.dumps({"ok": ok, "detail": detail}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/notify_config":
            if not authed(self):
                self._unauthorized()
                return
            cfg = payload if isinstance(payload, dict) else {}
            with notify_lock:
                notify_cfg.clear()
                notify_cfg.update({
                    "enabled": bool(cfg.get("enabled")),
                    "type": cfg.get("type") if cfg.get("type") in ("bark", "telegram", "webhook") else "bark",
                    "bark_key": str(cfg.get("bark_key") or "").strip(),
                    "tg_token": str(cfg.get("tg_token") or "").strip(),
                    "tg_chat_id": str(cfg.get("tg_chat_id") or "").strip(),
                    "webhook_url": str(cfg.get("webhook_url") or "").strip(),
                })
            save_notify()
            body = json.dumps({"ok": True}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        if self.path == "/api/notify_test":
            if not authed(self):
                self._unauthorized()
                return
            with notify_lock:
                cfg = dict(notify_cfg)
            if not cfg.get("enabled"):
                body = json.dumps({"ok": False, "detail": "通知未启用"}).encode()
            else:
                ok = notify_send(cfg, "面板通知测试", "这是一条测试推送，说明通知通道已接通。")
                body = json.dumps({"ok": ok,
                                   "detail": "已发送，请查看手机" if ok else "发送失败，请检查配置"}).encode()
            self._headers("application/json", len(body))
            self.wfile.write(body)
            return
        else:
            self.send_response(404)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    def log_message(self, *args):
        pass



def _save_all_state():
    for _fn in (save_daily, save_ipstats, save_known, save_closed,
                save_nicknames, save_notify, save_blocked,
                save_overrides, save_geo_cache, save_sessions):
        try:
            _fn()
        except Exception:
            pass


def _sigterm_handler(signum, frame):
    # systemd 重启/停止面板时先落盘状态，再退出
    _save_all_state()
    os._exit(0)


signal.signal(signal.SIGTERM, _sigterm_handler)
signal.signal(signal.SIGINT, _sigterm_handler)

if __name__ == "__main__":
    threading.Thread(target=accumulator, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
