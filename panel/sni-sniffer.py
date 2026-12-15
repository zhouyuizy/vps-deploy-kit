#!/usr/bin/env python3
"""SNI sniffer (stdlib only).

Passively reads the domain (SNI) from TLS ClientHello packets on eth0
and maps the TCP 4-tuple (src, sport, dst, dport) -> domain. Only the
handshake is read; no payload content is captured or stored.
Serves the map on 127.0.0.1:9093/sni as JSON. Entries expire after 15 min.
"""
import json
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
PORT = 9093
TTL = 900

sni_map = {}  # (src, sport, dst, dport) -> (domain, ts)
lock = threading.Lock()


def parse_client_hello(payload):
    """Return the SNI domain from a TLS ClientHello record, or None."""
    try:
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        rec_len = struct.unpack(">H", payload[3:5])[0]
        body = payload[5:5 + rec_len]
        if len(body) < 4 or body[0] != 0x01:  # handshake: client_hello
            return None
        p = 4 + 2 + 32  # handshake hdr + version + random
        if len(body) < p + 1:
            return None
        sid_len = body[p]
        p += 1 + sid_len
        if len(body) < p + 2:
            return None
        cs_len = struct.unpack(">H", body[p:p + 2])[0]
        p += 2 + cs_len
        if len(body) < p + 1:
            return None
        comp_len = body[p]
        p += 1 + comp_len
        if len(body) < p + 2:
            return None
        ext_len = struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        end = min(p + ext_len, len(body))
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", body[p:p + 4])
            p += 4
            if p + elen > len(body):
                break
            if etype == 0x0000:  # server_name
                ext = body[p:p + elen]
                if len(ext) >= 5:
                    nlen = struct.unpack(">H", ext[3:5])[0]
                    return ext[5:5 + nlen].decode("utf-8", "replace")
                return None
            p += elen
    except Exception:
        return None
    return None


def handle(pkt):
    if len(pkt) < 14:
        return
    etype = struct.unpack(">H", pkt[12:14])[0]
    off = 14
    if etype == 0x8100:  # VLAN tag
        if len(pkt) < 18:
            return
        etype = struct.unpack(">H", pkt[16:18])[0]
        off = 18
    if etype == 0x0800:  # IPv4
        if len(pkt) < off + 20:
            return
        ihl = (pkt[off] & 0x0F) * 4
        if pkt[off + 9] != 6:  # TCP only
            return
        src = socket.inet_ntoa(pkt[off + 12:off + 16])
        dst = socket.inet_ntoa(pkt[off + 16:off + 20])
        off += ihl
    elif etype == 0x86DD:  # IPv6
        if len(pkt) < off + 40:
            return
        if pkt[off + 6] != 6:
            return
        src = socket.inet_ntop(socket.AF_INET6, pkt[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, pkt[off + 24:off + 40])
        off += 40
    else:
        return
    if len(pkt) < off + 20:
        return
    sport, dport = struct.unpack(">HH", pkt[off:off + 4])
    if dport not in (443, 8443):
        return
    doff = (pkt[off + 12] >> 4) * 4
    payload = pkt[off + doff:]
    if not payload:
        return
    domain = parse_client_hello(payload)
    if domain:
        with lock:
            sni_map[(src, sport, dst, dport)] = (domain, time.time())


def sniff():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((IFACE, 0))
    while True:
        try:
            pkt, _ = s.recvfrom(65535)
        except Exception:
            continue
        handle(pkt)


def prune():
    while True:
        time.sleep(60)
        now = time.time()
        with lock:
            for k in list(sni_map):
                if now - sni_map[k][1] > TTL:
                    del sni_map[k]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/sni":
            now = time.time()
            with lock:
                items = [{"src": k[0], "sport": k[1], "dst": k[2], "dport": k[3],
                          "domain": v[0], "seen": v[1]}
                         for k, v in sni_map.items() if now - v[1] <= TTL]
            body = json.dumps(items).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=sniff, daemon=True).start()
    threading.Thread(target=prune, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
