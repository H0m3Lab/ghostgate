#!/usr/bin/env python3
"""GhostGate leak watch (optional): counts what a computer on the whole-device gateway sends past Tor.

How it knows: traffic to the gateway stays inside the home network. So anything from that computer to an internet address that
the ROUTER sees did not go through Tor. The router has one rule that counts exactly that; this program reads the counter once a
minute, and writes the result to a RAM volume for the dashboard (web/app.py watch_status).

Reads:  the router's statistics over HTTPS (untrusted input), the gateway's status.json (RAM volume, read-only)
Writes: /run/ggwatch/status.json (codes and numbers for the dashboard), /data/watch.json (when something went past Tor)
It changes nothing on the router and blocks nothing. It never stores addresses, names or how much normal traffic there was.

A failure is never "no leaks": each reading must show that the rule is still the right one, else the result is "can't tell".
Proven: tests/watch_test.py
"""
import base64
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import time

STATUS_F = os.environ.get("GG_WATCH_STATUS", "/run/ggwatch/status.json")
DATA_F = os.environ.get("GG_WATCH_DATA", "/data/watch.json")
GATEWAY_F = os.environ.get("GG_DEVICE_STATUS", "/run/gggw/status.json")
INTERVAL = 60
MAX_BODY = 4 * 1024 * 1024
IDLE = 600                    # the gateway saw nothing for this long: GhostGate looks switched off on the computer
MERGE = 600                   # packets less than this apart are one event
KEEP = 90 * 86400
API = "/api/diagnostics/firewall/pf_statistics/rules"


class Unknown(Exception):
    """No usable reading. Carries only a code from this file, never text from the router."""


# --------------------------------------------------------------------------------------------- the router (OPNsense)
class OPNsense:
    """Another router type needs one class like this: read() returns (packets, evaluations) or raises Unknown."""

    def __init__(self, url, rule, address, alias, key_file, ca_file):
        m = re.fullmatch(r"https://([A-Za-z0-9.-]+)(?::(\d{1,5}))?/?", url)
        if not m:
            raise SystemExit("GhostGate watch: GG_WATCH_ROUTER must look like https://192.0.2.1")
        self.host, self.port = m.group(1), int(m.group(2) or 443)
        if not re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", rule):
            raise SystemExit("GhostGate watch: GG_WATCH_RULE must be the ID of the router's rule (see the README)")
        if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", alias):
            raise SystemExit("GhostGate watch: GG_WATCH_HOME_ALIAS must be the name of a router alias")
        self.rule, self.alias = rule, alias
        self.address = ipaddress.IPv4Address(address)
        with open(key_file, encoding="ascii") as f:
            pairs = dict(x.strip().split("=", 1) for x in f if "=" in x)
        # Joins two variables from the key file. There is no secret in the code.
        self.auth = base64.b64encode(f"{pairs['key']}:{pairs['secret']}".encode()).decode()  # guard:allow
        # Safety: only a certificate from this file counts, and its name must match. There is no unverified fallback.
        self.tls = ssl.create_default_context(cafile=ca_file)

    def fetch(self):
        c = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=self.tls)      # never follows a redirect
        try:
            c.request("GET", API, headers={"Authorization": "Basic " + self.auth, "Accept": "application/json"})
            r = c.getresponse()
            if r.status in (401, 403):
                raise Unknown("key_refused")
            if r.status != 200:
                raise Unknown("router_answer")
            body = r.read(MAX_BODY + 1)
        except ssl.SSLError:
            raise Unknown("router_certificate")
        except (OSError, http.client.HTTPException):
            raise Unknown("router_unreachable")
        finally:
            c.close()
        if len(body) > MAX_BODY:
            raise Unknown("router_answer")
        return body

    def read(self):
        return self.parse(self.fetch())

    def parse(self, body):
        try:
            rules = json.loads(body)["rules"]["filter rules"]
            texts = [(re.sub(r"^@\d+ ", "", k), v) for k, v in
                     sorted(rules.items(), key=lambda kv: int(re.match(r"@(\d+) ", kv[0]).group(1)))]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Unknown("router_answer")
        mine = [i for i, (t, _) in enumerate(texts) if f'label "{self.rule}"' in t]
        if not mine:
            raise Unknown("rule_missing")
        if len(mine) > 1:
            raise Unknown("rule_twice")
        text, numbers = texts[mine[0]]
        # Safety: a rule that was edited counts something else, so its 0 would mean nothing.
        m = re.match(rf"pass in (?:log )?quick on (\S+) (?:route-to \([^)]*\) |reply-to \([^)]*\) )?inet from {re.escape(str(self.address))} "
                     rf"to ! <{self.alias}(?::\d+)?> (.*)", text)
        if not m or re.search(r"\b(port|proto|tagged)\b", m.group(2).split("label")[0]):
            raise Unknown("rule_changed")
        if any(self.takes(t, m.group(1)) for t, _ in texts[:mine[0]]):
            raise Unknown("rule_order")
        try:
            packets, evaluations = int(numbers["packets"]), int(numbers["evaluations"])
        except (KeyError, TypeError, ValueError):
            raise Unknown("router_answer")
        if packets < 0 or evaluations < 0:
            raise Unknown("router_answer")
        return packets, evaluations

    def takes(self, text, card):
        """True when an earlier pass rule would take this computer's internet traffic, so ours never counts it. Safety: a rule this
        can't read counts as one that does ("can't tell"). Only a source alias (<NAME>) is let through, because what is in it
        can't be seen from here: the README says to keep the computer out of those."""
        m = re.match(r"pass (?:in )?(?:log )?quick (?:on (\S+) )?(.*)", text)
        if not m:
            return False                               # a block rule, outgoing, or not final: ours still gets the traffic
        on, rest = m.groups()
        # Another network card. A name without a number is a group that may hold ours, except the router's own VPN groups.
        if on and on != card and (re.search(r"\d", on) or on in ("openvpn", "wireguard", "ipsec")):
            return False
        if re.search(r"\binet6\b|\bipv6-icmp\b", rest):
            return False
        rest = re.sub(r"^(?:route-to|reply-to) \([^)]*\) ", "", rest)
        m = re.match(r"(?:inet )?(?:proto \S+ )?(?:all\b|from (! )?(\S+)(?: port \S+ \S+)? to (! )?(\S+))", rest)
        if not m:
            return True
        not_source, source, not_target, target = m.groups()
        if source and source.startswith("<"):
            return False
        if source and not (source == "any" or source.startswith("(")):
            try:
                if (self.address in ipaddress.ip_network(source, strict=False)) == bool(not_source):
                    return False
            except ValueError:
                return True
        if target and not not_target:
            if target.startswith(("(", f"<{self.alias}:", f"<{self.alias}>")):
                return False                           # to the router itself or to the home networks
            try:
                return ipaddress.ip_network(target, strict=False).is_global
            except ValueError:
                return True
        return True


# --------------------------------------------------------------------------------------------- the gateway's own numbers
def gateway_counts(now, path=None):
    """(web, dns) packets the gateway got from its computers, or None when it has no current report."""
    try:
        with open(path or GATEWAY_F, encoding="utf-8") as f:
            r = json.loads(f.read(4096))
        if not -5 <= now - float(r["t"]) <= 60:
            return None
        return int(r["web_packets"]), int(r["dns_packets"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


# --------------------------------------------------------------------------------------------- what the numbers mean
class Watch:
    def __init__(self, data=None):
        d = data if isinstance(data, dict) else {}
        self.prev = d.get("prev")                      # last [packets, evaluations] of the router's rule
        self.gw = None                                 # last (web, dns) of the gateway; after a restart it starts again
        self.web_seen = self.dns_seen = None
        self.gw_since = None
        self.since = d.get("since")                    # watched without a gap since then
        self.last = d.get("last")                      # last good reading
        self.gap = d.get("gap")                        # [start, end] of the last time that could not be watched
        self.events = [e for e in d.get("events", []) if isinstance(e, dict)]
        self.wrong_rule = d.get("wrong_rule") is True  # the rule was missing or wrong since the last good reading
        # Safety: the dashboard remembers which number was "seen". A new record starts at the clock, never again at 1, or its
        # first leaks would count as seen.
        self.next_id = int(d.get("next_id") or time.time())

    def data(self):
        return {"format": 1, "prev": self.prev, "since": self.since, "last": self.last, "gap": self.gap, "events": self.events,
                "wrong_rule": self.wrong_rule, "next_id": self.next_id}

    def step(self, now, reading, gw):
        """One minute. reading = (packets, evaluations) or an error code. Returns what the dashboard gets."""
        self.see_gateway(now, gw)
        if self.last and now - self.last < 86400:      # after a jump of the clock nothing is thrown away
            self.events = [e for e in self.events if e["end"] > now - KEEP]
        if isinstance(reading, str):
            self.wrong_rule |= reading.startswith("rule_")
            return self.report(now, "unknown", reading)
        packets, evaluations = reading
        before = self.last or now
        if self.prev is None:
            new, self.since = 0, now                   # first reading: what was counted before is not ours
        elif packets < self.prev[0] or evaluations < self.prev[1]:
            # The router loaded its rules again and counts from 0. What came between the last reading and that moment is lost:
            # say so, and never let "since" reach over it.
            new, self.gap, self.since = packets, [self.last, now], now
        else:
            new = packets - self.prev[0]
            if self.wrong_rule:                        # what is in the counter is real, but not everything was counted
                self.gap, self.since = [self.last, now], now
        self.wrong_rule = False
        self.prev, self.last = [packets, evaluations], now
        if new:
            self.add(now, new, gw, before)
            self.since = now                           # "nothing since" never reaches back over something
            return self.report(now, "direct", "")
        busy = self.web_seen is not None and now - self.web_seen < 900
        return self.report(now, "ok" if busy else "quiet", "")

    def see_gateway(self, now, gw):
        if gw is None:
            self.gw = self.gw_since = None
            return
        if self.gw is None or gw[0] < self.gw[0] or gw[1] < self.gw[1]:      # first report, or the gateway restarted
            self.gw_since = now
        else:
            if gw[0] > self.gw[0]:
                self.web_seen = now
            if gw[1] > self.gw[1]:
                self.dns_seen = now
        self.gw = gw

    def add(self, now, new, gw, before):
        # Safety: "GhostGate looks off" only when the gateway could be read for the whole time and saw nothing, not even a name
        # lookup. In every other case it counts as a leak.
        off = gw is not None and self.gw_since is not None and now - self.gw_since >= IDLE and \
            all(t is None or now - t >= IDLE for t in (self.web_seen, self.dns_seen))
        kind = "off" if off else "leak"
        last = self.events[-1] if self.events else None
        same = last and last["kind"] == kind and (
            time.localtime(last["end"])[:3] == time.localtime(now)[:3] if off else now - last["end"] <= MERGE)
        if not same:
            last = {"id": self.next_id, "kind": kind, "start": before, "end": now}
            if not off:
                last["packets"] = 0
            self.events.append(last)
            self.next_id += 1
        elif not off:                                  # a leak that goes on after "Seen" shows again
            last["id"], self.next_id = self.next_id, self.next_id + 1
        last["end"] = now
        if not off:                                    # for normal use without GhostGate no amounts are kept
            last["packets"] += new

    def report(self, now, state, code):
        dns_quiet = bool(self.gw_since and now - self.gw_since > 3600 and self.web_seen and now - self.web_seen < 600 and
                         (self.dns_seen is None or now - self.dns_seen > 3600))
        return {"t": now, "state": state, "code": code, "since": self.since, "last": self.last, "gap": self.gap,
                "dns_quiet": dns_quiet, "events": self.events[-50:]}


# --------------------------------------------------------------------------------------------- run
def write(path, data, mode):
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load():
    try:
        with open(DATA_F, encoding="utf-8") as f:
            return Watch(json.load(f))
    except FileNotFoundError:
        return Watch()
    except (OSError, ValueError, TypeError, KeyError):
        kept = f"{DATA_F}.damaged-{int(time.time())}"
        os.replace(DATA_F, kept)                       # never thrown away
        print(f"GhostGate watch: the saved record was damaged. Kept as {os.path.basename(kept)}, starting a new one.", flush=True)
        return Watch()


def main():
    e = os.environ
    router = OPNsense(e.get("GG_WATCH_ROUTER", ""), e.get("GG_WATCH_RULE", "").strip().lower(), e.get("GG_WATCH_ADDRESS", ""),
                      e.get("GG_WATCH_HOME_ALIAS", ""), "/secrets/router-key.txt", "/secrets/router-ca.pem")
    w, said = load(), None
    print("GhostGate watch: started", flush=True)
    while True:
        started = time.monotonic()
        try:
            reading = router.read()
        except Unknown as x:
            reading = str(x)
        code = reading if isinstance(reading, str) else "ok"
        if code != said:
            print(f"GhostGate watch: {code}", flush=True)
            said = code
        now = int(time.time())
        status = w.step(now, reading, gateway_counts(now))
        try:
            write(DATA_F, w.data(), 0o600)             # first the record, then the display
        except OSError as x:
            print(f"GhostGate watch: can't save the record ({x.strerror})", flush=True)
            status.update(state="unknown", code="disk")
        write(STATUS_F, status, 0o644)
        time.sleep(max(5, INTERVAL - (time.monotonic() - started)))


def healthy():
    try:
        with open(STATUS_F, encoding="utf-8") as f:
            return abs(time.time() - json.load(f)["t"]) < 3 * INTERVAL
    except (OSError, ValueError, KeyError, TypeError):
        return False


if __name__ == "__main__":
    if sys.argv[1:] == ["health"]:
        sys.exit(0 if healthy() else 1)
    main()
