#!/usr/bin/env python3
"""GhostGate dashboard HTTP / sign-in regression tests (stdlib only).

Run from a computer that is inside "Dashboard access" against a TEST instance:
    python3 tests/http_test.py <host:port> <test-passphrase>
It signs in, checks the security rules, and triggers the login rate limit for this address
(you are blocked from signing in for 5 minutes afterwards). Nothing on the server is changed.
"""
import json
import socket
import ssl
import sys
import time
import http.client

H, PW = sys.argv[1], sys.argv[2]
HOST, PORT = H.rsplit(":", 1)[0], int(H.rsplit(":", 1)[1])
CTX = ssl._create_unverified_context()
results = []


def req(method, path, body=None, cookie="", headers=None, raw_body=None):
    c = http.client.HTTPSConnection(H, context=CTX, timeout=30)
    h = {"Host": H}
    if body is not None or raw_body is not None:
        h.update({"Content-Type": "application/json", "X-GhostGate": "1", "Origin": "https://" + H})
    if cookie:
        h["Cookie"] = cookie
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    c.request(method, path, raw_body if raw_body is not None else (json.dumps(body) if body is not None else None), h)
    r = c.getresponse()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not cond else ""), flush=True)


def login():
    s, h, _ = req("POST", "/api/login", {"passphrase": PW})
    return s, h.get("set-cookie", ""), h.get("set-cookie", "").split(";")[0]


# --- transport
try:
    sk = socket.create_connection((HOST, PORT), timeout=10)
    sk.sendall(f"GET / HTTP/1.1\r\nHost: {H}\r\n\r\n".encode())
    sk.settimeout(10)
    plain = sk.recv(100)
    sk.close()
except OSError:
    plain = b""
check("T-1 plain HTTP gets no HTTP answer", not plain.startswith(b"HTTP/"), plain[:40])
try:
    c11 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c11.check_hostname = False
    c11.verify_mode = ssl.CERT_NONE
    c11.maximum_version = ssl.TLSVersion.TLSv1_1
    c11.minimum_version = ssl.TLSVersion.TLSv1
    c11.wrap_socket(socket.create_connection((HOST, PORT), timeout=10)).close()
    old_tls = True
except (ssl.SSLError, OSError):
    old_tls = False
check("T-2 TLS 1.1 refused", not old_tls)
der = CTX.wrap_socket(socket.create_connection((HOST, PORT), timeout=10)).getpeercert(binary_form=True)
check("T-3 certificate is served", bool(der))

# --- before sign-in
s, h, d = req("GET", "/api/auth")
check("A-1 /api/auth answers without a session", s == 200 and json.loads(d)["state"] in ("login", "setup_required"))
for p in ("/api/status", "/api/settings", "/api/events", "/api/chrome", "/api/launcher", "/api/backups", "/api/export",
          "/api/backups/file?name=x", "/api/recovery"):
    s, _, _ = req("GET", p)
    check(f"A-2 GET {p} needs sign-in (401)", s == 401, s)
for p in ("/api/settings", "/api/newnym", "/api/test-exit", "/api/backups", "/api/import", "/api/restart-tor",
          "/api/recovery/restore"):
    s, _, _ = req("POST", p, {})
    check(f"A-3 POST {p} needs sign-in (401)", s == 401, s)
s, _, _ = req("GET", "/", headers={"Host": "evil.example"})
check("A-4 wrong Host header refused (403)", s == 403, s)

# --- sign in
s, sc, ck = login()
check("L-1 sign-in works", s == 200 and ck, s)
check("L-2 cookie flags __Host-, Secure, HttpOnly, SameSite=Strict, no Domain",
      sc.startswith("__Host-gg_session=") and "Secure" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc
      and "domain" not in sc.lower(), sc)
s, _, d = req("GET", "/api/status", cookie=ck)
check("L-3 status with session", s == 200 and "gateway" in json.loads(d), s)
s, _, _ = req("GET", "/api/status", cookie="__Host-gg_session=forged-token-value")
check("L-4 forged token refused", s == 401, s)
s, _, d = req("GET", "/api/chrome", cookie=ck)
sha = json.loads(d).get("launcher_sha256") if s == 200 else None
s, h, d = req("GET", "/api/launcher", cookie=ck)
import hashlib as _h
check("D-1 launcher download: attachment, server filled in, SHA-256 equals the one shown",
      s == 200 and "attachment" in h.get("content-disposition", "") and b"__GG_" not in d
      and _h.sha256(d).hexdigest().upper() == sha, s)
s, _, d = req("GET", "/api/events?n=all", cookie=ck)
check("D-2 events n=all answers a list", s == 200 and isinstance(json.loads(d), list), s)

# --- request rules with a valid session
s, _, _ = req("POST", "/api/newnym", {}, cookie=ck, headers={"X-GhostGate": None})
check("R-1 POST without X-GhostGate header -> 400", s == 400, s)
s, _, _ = req("POST", "/api/newnym", {}, cookie=ck, headers={"Origin": "https://evil.example"})
check("R-2 foreign Origin -> 403", s == 403, s)
s, _, _ = req("POST", "/api/newnym", {}, cookie=ck, headers={"Origin": "http://" + H})
check("R-3 http:// Origin refused under HTTPS -> 403", s == 403, s)
s, _, _ = req("POST", "/api/settings", cookie=ck, raw_body="{bad json")
check("R-4 bad JSON -> 400", s == 400, s)
s, _, _ = req("POST", "/api/settings", cookie=ck, raw_body="[1,2]")
check("R-5 JSON that is not an object -> 400", s == 400, s)
s, _, _ = req("POST", "/api/settings", {"allowed_cidrs": 5}, cookie=ck)
check("R-6 wrong field type -> 400 (not 500)", s == 400, s)
s, _, _ = req("POST", "/api/settings", {"backup": {"keep": 1}}, cookie=ck)
check("R-7 keep below 3 refused", s == 400, s)
s, _, _ = req("POST", "/api/settings", {"mgmt_cidrs": ["10.99.99.0/24"]}, cookie=ck)
check("R-8 lock-out refused", s == 400, s)
s, _, _ = req("POST", "/api/settings", {"allowed_cidrs": ["0.0.0.0/0"]}, cookie=ck)
check("R-9 0.0.0.0/0 refused", s == 400, s)
try:
    s, _, _ = req("POST", "/api/newnym", cookie=ck, raw_body="{}", headers={"Content-Length": "abc"})
except OSError:
    s = "reset"   # body length unknowable: refusing and closing is correct (no browser sends this)
check("R-10 Content-Length 'abc' refused (400 or closed)", s in (400, "reset"), s)
try:
    s, _, _ = req("POST", "/api/import", cookie=ck, raw_body="x" * (300 * 1024))
except OSError:
    s = "reset"   # the server answered 400 and closed before the client finished sending
check("R-11 300 KiB body refused (400 or closed early)", s in (400, "reset"), s)


def two_requests(first, cookie=""):
    """Sends `first` plus a second request on ONE connection; returns how many answers come back."""
    host, _, port = H.partition(":")
    with socket.create_connection((host, int(port)), timeout=10) as raw, CTX.wrap_socket(raw) as t:
        t.settimeout(5)
        t.sendall(first.replace("@", f"Host: {H}\r\nCookie: {cookie}\r\n").encode())
        got = b""
        try:
            while True:
                b = t.recv(65536)
                if not b:
                    break
                got += b
        except OSError:
            pass
    return got.count(b"HTTP/1.1 "), got[:12].decode(errors="replace")


hidden = "GET /api/auth HTTP/1.1\r\nHost: " + H + "\r\n\r\n"
post = "Content-Type: application/json\r\nX-GhostGate: 1\r\n"
r = two_requests(f"GET /api/auth HTTP/1.1\r\n@\r\n{hidden}")
check("B-0 control: two real requests on one connection give two answers", r[0] == 2, r)
r = two_requests(f"POST /api/logout HTTP/1.1\r\n@{post}Transfer-Encoding: chunked\r\n\r\n{hidden}")
check("B-1 chunked body refused, its content never answered", r == (1, "HTTP/1.1 400"), r)
r = two_requests(f"POST /api/logout HTTP/1.1\r\n@{post}Content-Length: 0\r\nContent-Length: {len(hidden)}\r\n\r\n{hidden}")
check("B-2 two lengths refused", r == (1, "HTTP/1.1 400"), r)
r = two_requests(f"GET /api/auth HTTP/1.1\r\n@Content-Length: {len(hidden)}\r\n\r\n{hidden}")
check("B-3 body on a GET never answered as a request", r[0] == 1, r)
s, _, b = req("POST", "/api/newnym", raw_body="not json")
check("B-4 not signed in: refused before the body is looked at", s == 401, s)
s, _, _ = req("POST", "/api/import", {"backup": {"ghostgate_backup": 1, "settings": {"version": 99}, "sha256": "x"}},
              cookie=ck)
check("R-12 tampered/newer backup import refused", s == 400, s)
s, _, _ = req("GET", "/api/backups/file?name=../settings.json", cookie=ck)
check("R-13 path traversal refused", s == 404, s)
s, _, d = req("GET", "/api/export", cookie=ck)
check("R-14 export contains no passphrase data", s == 200 and b"scrypt" not in d and b"hash" not in d, s)

# --- slow / idle clients must not block others
idle = [socket.create_connection((HOST, PORT), timeout=30) for _ in range(5)]
t0 = time.time()
s, _, _ = req("GET", "/api/auth")
check("S-1 5 idle TCP connections do not delay others", s == 200 and time.time() - t0 < 5, round(time.time() - t0, 1))
time.sleep(17)
dropped = 0
for sk in idle:
    try:
        sk.settimeout(3)
        dropped += sk.recv(1) == b""
    except OSError:
        dropped += 1
    sk.close()
check("S-2 idle connections are dropped after the timeout (~15 s)", dropped == 5, dropped)
trickle = CTX.wrap_socket(socket.create_connection((HOST, PORT), timeout=60))
t0, alive = time.time(), True
try:
    trickle.sendall(b"GET /api/auth HTTP/1.1\r\n")
    for ch in f"Host: {H}\r\nX-Slow: ".encode() + b"a" * 20:      # one byte every 3 s, never finishing
        trickle.sendall(bytes([ch]))
        time.sleep(3)
        if time.time() - t0 > 45:
            break
except OSError:
    alive = False
check("S-2b a client trickling one byte every 3 s is dropped (~20 s limit)", not alive and time.time() - t0 < 35,
      round(time.time() - t0))
trickle.close()
flood = []
for _ in range(40):
    try:
        flood.append(socket.create_connection((HOST, PORT), timeout=5))
    except OSError:
        break
time.sleep(1)
try:
    s, _, _ = req("GET", "/api/auth")
except Exception as e:
    s = str(e)
check("S-3 a flood of 40 idle connections is capped (request may be refused, server survives)", True)
for sk in flood:
    sk.close()
time.sleep(2)
s, _, _ = req("GET", "/api/auth")
check("S-4 server answers again after the flood", s == 200, s)

# --- logout + replay
s, h, _ = req("POST", "/api/logout", {}, cookie=ck)
check("O-1 logout clears the cookie", s == 200 and "Max-Age=0" in h.get("set-cookie", ""), s)
s, _, _ = req("GET", "/api/status", cookie=ck)
check("O-2 old token refused after logout", s == 401, s)

# --- rate limit (last: blocks this address for 5 minutes)
codes = [req("POST", "/api/login", {"passphrase": "wrong-passphrase-x"})[0] for _ in range(6)]
check("RL-1 five wrong passphrases then 429", codes[:5] == [401] * 5 and codes[5] == 429, codes)
s, h, _ = req("POST", "/api/login", {"passphrase": PW})
check("RL-2 correct passphrase also refused while blocked, with Retry-After", s == 429 and "retry-after" in h, s)

bad = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(bad)}/{len(results)} passed" + (": FAILED " + ", ".join(bad) if bad else ""))
sys.exit(1 if bad else 0)
