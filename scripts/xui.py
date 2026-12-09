#!/usr/bin/env python3
"""
ladder-vpn helper for the 3x-ui panel API (stdlib only, run on the server).

  setup       create the VLESS+Reality inbound (+ clients) and apply rules/server-routing.json
  links       print vless:// links for every client
  add-client  add a client to the inbound and print its link
  del-client  remove a client by name

Credentials: XUI_USER / XUI_PASS env vars (or --user/--pass).
Panel URL:   --panel (default http://127.0.0.1:2053), include the web base path if one is set.

Examples
  # Mode A (Xray owns :443), third-party Reality target
  XUI_USER=... XUI_PASS=... ./scripts/xui.py setup --public-host 203.0.113.7 \\
      --port 443 --target www.example.com:443 --sni www.example.com --clients phone,laptop

  # Mode B (behind nginx, self-steal), nginx in Docker
  XUI_USER=... XUI_PASS=... ./scripts/xui.py setup --public-host 203.0.113.7 \\
      --port 8443 --proxy-protocol --target my-nginx:8444 --sni cdn.example.com --clients phone,laptop

Tested against 3x-ui 3.12 (CSRF-protected API under /panel/api/...).
"""
import argparse
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REMARK = "ladder-reality"


class Panel:
    def __init__(self, base, user, password):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.token = None
        self._refresh_token("/")
        r = self._post("/login", form={"username": user, "password": password})
        if not r.get("success"):
            sys.exit(f"login failed: {r.get('msg')}")
        self._refresh_token("/panel/")  # session (and token) rotate after login

    def _refresh_token(self, path):
        html = self.http.open(self.base + path).read().decode()
        m = re.search(r'name="csrf-token" content="([^"]+)"', html)
        if not m:
            sys.exit(f"no CSRF token on {path} — wrong --panel URL / web base path?")
        self.token = m.group(1)

    def _req(self, method, path, form=None, body=None, allow_404=False):
        headers = {"X-CSRF-Token": self.token, "Origin": self.base, "Referer": self.base + "/panel/"}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            raw = self.http.open(req).read().decode()
        except urllib.error.HTTPError as e:
            if allow_404 and e.code == 404:
                return None
            sys.exit(f"{method} {path}: HTTP {e.code}")
        return json.loads(raw) if raw else {}

    def _post(self, path, **kw):
        return self._req("POST", path, **kw)

    def _get(self, path):
        return self._req("GET", path)

    # --- API ---------------------------------------------------------------
    def inbounds(self):
        return self._get("/panel/api/inbounds/list")["obj"] or []

    def add_inbound(self, payload):
        return self._post("/panel/api/inbounds/add", body=payload)

    # 3x-ui >= 3.x: /panel/api/clients/*   older 2.x: /panel/api/inbounds/addClient|delClient
    def add_client(self, inbound_id, client):
        r = self._post("/panel/api/clients/add", body={"client": client, "inboundIds": [inbound_id]},
                       allow_404=True)
        if r is None:
            r = self._post("/panel/api/inbounds/addClient",
                           body={"id": inbound_id, "settings": json.dumps({"clients": [client]})})
        return r

    def del_client(self, inbound_id, client):
        r = self._post("/panel/api/clients/del?" + urllib.parse.urlencode({"email": client["email"]}),
                       allow_404=True)
        if r is None:
            r = self._post(f"/panel/api/inbounds/{inbound_id}/delClient/{client['id']}")
        return r

    def xray_settings(self):
        obj = _j(self._post("/panel/api/xray/")["obj"])
        return _j(obj["xraySetting"]), obj.get("outboundTestUrl") or ""

    def update_xray(self, setting, test_url):
        return self._post("/panel/api/xray/update",
                          form={"xraySetting": json.dumps(setting), "outboundTestUrl": test_url})

    def restart_xray(self):
        return self._post("/panel/api/server/restartXrayService")


def _j(v):
    return json.loads(v) if isinstance(v, str) else v


def new_client(name):
    return {"id": str(uuid.uuid4()), "flow": "xtls-rprx-vision", "email": name, "limitIp": 0,
            "totalGB": 0, "expiryTime": 0, "enable": True, "tgId": 0, "subId": secrets.token_hex(8),
            "comment": "", "reset": 0}


def x25519(container):
    out = subprocess.run(["docker", "exec", container, "sh", "-c", "/app/bin/xray-linux-* x25519"],
                         check=True, capture_output=True, text=True).stdout
    vals = [l.split(":", 1)[1].strip() for l in out.splitlines() if ":" in l]
    return vals[0], vals[1]  # private, public ("Password (PublicKey)")


def find_inbound(panel):
    for i in panel.inbounds():
        if i.get("remark") == REMARK:
            return i
    sys.exit(f"inbound '{REMARK}' not found — run setup first")


def links(inbound, only=None):
    st = _j(inbound["streamSettings"])
    r = st["realitySettings"]
    ext = (st.get("externalProxy") or [{}])[0]
    host, port = ext.get("dest"), ext.get("port") or inbound["port"]
    if not host:
        sys.exit("inbound has no externalProxy — cannot tell the public address")
    out = []
    for c in _j(inbound["settings"])["clients"]:
        if only and c["email"] != only:
            continue
        q = urllib.parse.urlencode({
            "encryption": "none", "flow": c.get("flow", ""), "security": "reality",
            "sni": r["serverNames"][0], "fp": r["settings"].get("fingerprint", "chrome"),
            "pbk": r["settings"]["publicKey"], "sid": r["shortIds"][0], "type": "tcp"})
        out.append(f"vless://{c['id']}@{host}:{port}?{q}#ladder-{c['email']}")
    return out


# --- commands ---------------------------------------------------------------
def cmd_setup(p, a):
    if any(i.get("remark") == REMARK for i in p.inbounds()):
        print(f"inbound '{REMARK}' already exists — skipping creation")
    else:
        priv, pub = x25519(a.container)
        clients = [new_client(n) for n in a.clients.split(",") if n]
        stream = {
            "network": "tcp", "security": "reality",
            # public address used in generated links / QR (clients always hit :443 by IP)
            "externalProxy": [{"forceTls": "same", "dest": a.public_host, "port": a.public_port, "remark": ""}],
            "realitySettings": {
                "show": False, "xver": 0, "target": a.target, "serverNames": [a.sni],
                "privateKey": priv, "minClientVer": "", "maxClientVer": "", "maxTimediff": 0,
                "shortIds": [secrets.token_hex(8), secrets.token_hex(4)], "mldsa65Seed": "",
                "settings": {"publicKey": pub, "fingerprint": "chrome", "serverName": "",
                             "spiderX": "/", "mldsa65Verify": ""}},
            "tcpSettings": {"acceptProxyProtocol": a.proxy_protocol, "header": {"type": "none"}},
        }
        r = p.add_inbound({
            "up": 0, "down": 0, "total": 0, "remark": REMARK, "enable": True, "expiryTime": 0,
            "listen": "", "port": a.port, "protocol": "vless",
            "settings": json.dumps({"clients": clients, "decryption": "none", "fallbacks": []}),
            "streamSettings": json.dumps(stream),
            "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"],
                                    "metadataOnly": False, "routeOnly": True}),
        })
        if not r.get("success"):
            sys.exit(f"inbound creation failed: {r.get('msg')}")
        print(f"created inbound '{REMARK}' on :{a.port} (proxy protocol {'on' if a.proxy_protocol else 'off'})")

    if not a.skip_rules:
        setting, test_url = p.xray_settings()
        with open(os.path.join(REPO, "rules", "server-routing.json")) as f:
            setting["routing"]["rules"] = json.load(f)["rules"]
        r = p.update_xray(setting, test_url)
        if not r.get("success"):
            sys.exit(f"routing update failed: {r.get('msg')}")
        print("applied rules/server-routing.json")
    p.restart_xray()
    print("xray restarted\n")
    print("\n".join(links(find_inbound(p))))


def cmd_links(p, a):
    print("\n".join(links(find_inbound(p))))


def cmd_add_client(p, a):
    inb = find_inbound(p)
    if any(c["email"] == a.name for c in _j(inb["settings"])["clients"]):
        sys.exit(f"client '{a.name}' already exists")
    r = p.add_client(inb["id"], new_client(a.name))
    if not r.get("success"):
        sys.exit(f"add client failed: {r.get('msg')}")
    print("\n".join(links(find_inbound(p), only=a.name)))


def cmd_del_client(p, a):
    inb = find_inbound(p)
    c = next((c for c in _j(inb["settings"])["clients"] if c["email"] == a.name), None)
    if not c:
        sys.exit(f"client '{a.name}' not found")
    r = p.del_client(inb["id"], c)
    print("deleted" if r.get("success") else f"failed: {r.get('msg')}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--panel", default=os.environ.get("XUI_PANEL", "http://127.0.0.1:2053"))
    ap.add_argument("--user", default=os.environ.get("XUI_USER"))
    ap.add_argument("--pass", dest="password", default=os.environ.get("XUI_PASS"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup", help="create inbound + clients, apply server routing rules")
    s.add_argument("--public-host", required=True, help="server public IP used in links")
    s.add_argument("--public-port", type=int, default=443)
    s.add_argument("--port", type=int, required=True, help="inbound port = XRAY_PORT from .env (443 Mode A, 8443 Mode B)")
    s.add_argument("--proxy-protocol", action="store_true", help="Mode B: nginx sends PROXY protocol")
    s.add_argument("--target", required=True, help="Reality target host:port")
    s.add_argument("--sni", required=True, help="Reality server name")
    s.add_argument("--clients", default="phone,laptop", help="comma-separated client names")
    s.add_argument("--container", default=os.environ.get("XUI_CONTAINER", "3x-ui"))
    s.add_argument("--skip-rules", action="store_true", help="don't touch server routing rules")
    sub.add_parser("links", help="print client links")
    s = sub.add_parser("add-client", help="add a client and print its link"); s.add_argument("name")
    s = sub.add_parser("del-client", help="delete a client"); s.add_argument("name")

    a = ap.parse_args()
    if not a.user or not a.password:
        sys.exit("set XUI_USER and XUI_PASS (or --user/--pass)")
    p = Panel(a.panel, a.user, a.password)
    {"setup": cmd_setup, "links": cmd_links, "add-client": cmd_add_client, "del-client": cmd_del_client}[a.cmd](p, a)


if __name__ == "__main__":
    main()
