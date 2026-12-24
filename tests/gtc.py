#!/usr/bin/env python3
"""Tiny dashboard client for stack tests, run INSIDE the web container (source: its own internal address):
  docker exec -i -e GT_PW=... ghostgate-web python3 - GET /api/status < tests/gtc.py
GG_CTL_WEB_IP/32 must be in the TEST instance's Dashboard access and GG_WEB_HOSTNAMES must contain localhost:8080."""
import http.client
import json
import os
import ssl
import sys

H = os.environ.get("GT_HOST", "localhost:8080")
ctx = ssl._create_unverified_context()


def req(m, p, body=None, ck=""):
    c = http.client.HTTPSConnection(os.environ["GG_CTL_WEB_IP"], 8080, context=ctx, timeout=90)
    h = {"Host": H}
    if body is not None:
        h.update({"Content-Type": "application/json", "X-GhostGate": "1", "Origin": "https://" + H})
    if ck:
        h["Cookie"] = ck
    c.request(m, p, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    return r.status, r.getheader("Set-Cookie") or "", r.read()


s, sc, _ = req("POST", "/api/login", {"passphrase": os.environ["GT_PW"]})
if s != 200:
    print(json.dumps({"_status": s, "_error": "login failed"}))
    sys.exit(1)
ck = sc.split(";")[0]
s, _, d = req(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else None, ck)
try:
    out = json.loads(d)
except ValueError:
    out = {"_raw": d[:200].decode("utf-8", "replace")}
if isinstance(out, dict):
    out["_status"] = s
print(json.dumps(out))
