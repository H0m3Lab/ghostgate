"""GhostGate functional checks that must run inside the dashboard container (fed on stdin by verify.sh).

  docker exec -i ghostgate-web python3 - <lan-gateway-or-empty> <saved-settings-b64-or-empty> < tools/verify_inside.py

Prints one line per check: "PASS|FAIL|SKIP <id> <text>". Uses only helpers that exist in every GhostGate dashboard
since 0.3.0 (parse_settings_file, expected_policy, kv, LINK), so a rollback to an older version is checked the same
way as an update. Prints no addresses or settings values - only whether they match."""
import base64
import http.client
import importlib.util
import ipaddress
import json
import socket
import ssl
import sys

gw, saved_b64 = (sys.argv[1:] + ["", ""])[:2]
results = []


def out(ok, cid, text):
    results.append(ok)
    print(f"{'PASS' if ok is True else 'SKIP' if ok is None else 'FAIL'} {cid} {text}", flush=True)


spec = importlib.util.spec_from_file_location("ggapp", "/app/app.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)            # module import only: main() is not run

# 1. configuration: the settings file is usable and (after update/rollback) equals the copy taken before
try:
    s = m.parse_settings_file()
    out(True, "settings-usable", "settings.json reads and validates")
except Exception as e:
    s = None
    out(False, "settings-usable", f"settings.json unusable ({e})")
if saved_b64 and s is not None:
    try:
        before = m.validate_settings(json.loads(base64.b64decode(saved_b64)), strict=False)
        keys = ("allowed_cidrs", "mgmt_cidrs", "exit_countries", "exclude_exits", "backup")
        same = all(before.get(k) == s.get(k) for k in keys)
        out(same, "settings-kept", "settings equal the copy taken before" if same else
            "settings DIFFER from the copy taken before: " + ", ".join(k for k in keys if before.get(k) != s.get(k)))
    except Exception as e:
        out(False, "settings-kept", f"could not compare with the copy taken before ({e})")
else:
    out(None, "settings-kept", "no copy to compare with (manual run)")

# 2. Tor runs exactly the saved settings (access limit + exit countries) - read live from Tor
if s is not None:
    try:
        conf = m.kv(m.LINK.cmd("GETCONF SocksPolicy ExitNodes StrictNodes"))
        policy = [v for k, v in conf if k == "SocksPolicy" and v]
        exits = (next((v for k, v in conf if k == "ExitNodes"), None) or "").lower()
        strict = next((v for k, v in conf if k == "StrictNodes"), None) or "0"
        want_exits = ",".join("{%s}" % c for c in s["exit_countries"]).lower()
        out(policy == m.expected_policy(s), "tor-policy",
            "Tor's live proxy access limit equals the saved settings" if policy == m.expected_policy(s)
            else "Tor's live proxy access limit DIFFERS from the saved settings")
        ok = exits == want_exits and (strict == "1") == bool(want_exits)
        if hasattr(m, "GETCONF_LINE"):                       # 0.3.5+: excluded exit blocks too
            live = m.conf_from_getconf(m.kv(m.LINK.cmd(m.GETCONF_LINE)))
            ok = ok and live["exclude"] == m.want_conf(s)["exclude"]
        out(ok, "tor-exits", "Tor's live exit setting equals the saved settings" if ok
            else "Tor's live exit setting DIFFERS from the saved settings")
        ok = policy[-2:] == ["reject *4", "reject6 *6"]
        out(ok, "tor-reject-last", "Tor's policy ends with reject-all rules" if ok else "reject-all rules are NOT last")
    except Exception as e:
        out(False, "tor-policy", f"cannot read Tor's live settings ({e})")

# 3. dashboard works and is not open: page served, API needs a login, outside addresses get no TLS at all
ctx = ssl._create_unverified_context()
host = f"{m.BIND_IP}:{m.WEB_PORT}"        # the name every install accepts (the dashboard refuses unknown Host names)


def get(path):
    c = http.client.HTTPSConnection("127.0.0.1", 8080, context=ctx, timeout=5)
    try:
        c.request("GET", path, headers={"Host": host})
        return c.getresponse().status
    finally:
        c.close()


try:   # from the settings parsed above - never m.mgmt_networks(), which may set a damaged file aside
    nets = [ipaddress.ip_network(c) for c in s["mgmt_cidrs"]] if s else []
    loopback_in = any(ipaddress.ip_address("127.0.0.1") in n for n in nets)
except Exception:
    loopback_in = False
try:
    if loopback_in:      # test setups: 127.0.0.1 is in Dashboard access -> page served, API needs a sign-in
        st = get("/")
        out(st == 200, "web-page", "dashboard page is served" if st == 200 else f"dashboard page answered {st}")
        st = get("/api/status")
        out(st == 401, "web-login", "the API refuses requests without a login" if st == 401
            else f"the API answered {st} without a login (expected 401)")
    else:                # normal setup: only the admin computer may use the dashboard -> the server itself is refused
        st = get("/healthz")
        out(st == 200, "web-page", "dashboard answers (health page)" if st == 200 else f"health page answered {st}")
        a, b = get("/"), get("/api/status")
        out(a == 403 and b == 403, "web-refuses-outside-app",
            "an address outside Dashboard access is refused (page and API)" if a == 403 and b == 403
            else f"an address outside Dashboard access got page {a} / API {b} (expected 403)")
        out(None, "web-login", "sign-in requirement not checkable from the server (it is outside Dashboard access); "
            "checked from an allowed computer by tests/http_test.py")
except Exception as e:
    out(False, "web-page", f"dashboard did not answer ({e})")
own = getattr(m, "WEB_CTL_IP", "")
if own:
    try:   # from the dashboard's internal address, which is never in Dashboard access
        raw = socket.create_connection((own, 8080), timeout=5)
    except OSError as e:     # not listening there: the access filter was not exercised - proves nothing
        raw = None
        out(None, "web-refuses-outside", f"could not connect to test the access filter ({e.strerror or e})")
    if raw is not None:
        try:
            ctx.wrap_socket(raw, server_hostname="x").close()
            out(False, "web-refuses-outside", "an address outside Dashboard access completed a TLS handshake")
        except socket.timeout:
            out(False, "web-refuses-outside", "no answer (timeout) - the access filter did not visibly drop it")
        except (ssl.SSLError, OSError):
            out(True, "web-refuses-outside", "an address outside Dashboard access is dropped before TLS")
else:
    out(None, "web-refuses-outside", "GG_CTL_WEB_IP not set")

# 4. Tor will not carry a connection to the LAN (no pivot through the proxy)
tor_ip, port = getattr(m, "TOR_CTL_IP", ""), getattr(m, "SOCKS_PORT", 9050)
if gw and tor_ip:
    try:
        c = socket.create_connection((tor_ip, port), timeout=10)
        c.settimeout(40)
        c.sendall(b"\x05\x01\x00")
        c.recv(2)
        h = gw.encode()
        c.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + (53).to_bytes(2, "big"))
        rep = c.recv(4)
        c.close()
        ok = len(rep) > 1 and rep[1] != 0
        out(ok, "tor-no-lan", "Tor refuses a connection to the LAN router" if ok
            else "Tor CONNECTED to the LAN router through the proxy")
    except OSError as e:
        out(False, "tor-no-lan", f"SOCKS check could not run ({e})")
else:
    out(None, "tor-no-lan", "no LAN router known")

sys.exit(1 if False in results else 0)
