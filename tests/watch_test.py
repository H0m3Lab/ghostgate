#!/usr/bin/env python3
"""Leak watch tests (stdlib + openssl, no Tor, no real router): python -m unittest discover -s tests -p watch_test.py"""
import http.server
import importlib.util
import json
import os
import ssl
import subprocess
import tempfile
import threading
import unittest

spec = importlib.util.spec_from_file_location("watch", os.path.join(os.path.dirname(__file__), "..", "watch", "watch.py"))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

ID, OTHER = "11111111-2222-3333-4444-555555555555", "d0000000-0000-0000-0000-00000000000d"
PC = "10.20.30.25"
MINE = f'pass in quick on ixl0 inet from {PC} to ! <HOME_NETS:3> flags S/SA keep state label "{ID}"'
LAN = f'pass in quick on ixl0 inet from (ixl0:network:1) to any flags S/SA keep state label "{OTHER}"'
BEFORE = ['block drop in log quick on ixl0 inet from <bad:7> to any label "x"',
          'pass in log quick on ixl0 proto tcp from any to (self:6) port = https flags S/SA keep state label "x"',
          'pass in log quick inet6 proto ipv6-icmp all icmp6-type unreach keep state label "x"',
          'pass in quick on ixl1 inet from any to any flags S/SA keep state label "x"',
          'pass in quick on ixl0 route-to (ixl2 192.0.2.1) inet from <SERVERS:8> to ! <HOME_NETS:3> flags S/SA keep state label "x"']


def answer(rules, packets=0, evaluations=100):
    return json.dumps({"rules": {"filter rules": {f"@{i} {t}": {"evaluations": evaluations, "packets": packets if ID in t else 9,
                                                             "bytes": 5, "states": 0, "time": "x"} for i, t in enumerate(rules)}}}).encode()


class Files(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.key = os.path.join(self.d, "key")
        open(self.key, "w").write("key=abc\nsecret=s3cret==\n")
        self.ca = os.path.join(self.d, "ca.pem")
        self.cert(self.ca, "IP:127.0.0.1")
        self.r = self.router()

    def cert(self, path, san):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                        "-subj", "/CN=test", "-addext", "subjectAltName=" + san, "-keyout", path + ".key", "-out", path],
                       check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})

    def router(self, url="https://127.0.0.1"):
        return w.OPNsense(url, ID, PC, "HOME_NETS", self.key, self.ca)


class Rule(Files):
    def code(self, body):
        with self.assertRaises(w.Unknown) as c:
            self.r.parse(body)
        return str(c.exception)

    def test_right_rule_is_read(self):
        self.assertEqual(self.r.parse(answer(BEFORE + [MINE, LAN], 7, 100)), (7, 100))

    def test_missing_twice(self):
        self.assertEqual(self.code(answer(BEFORE + [LAN])), "rule_missing")
        self.assertEqual(self.code(answer([MINE, LAN, MINE.replace("ixl0", "ixl1")])), "rule_twice")

    def test_edited_rule_is_not_trusted(self):
        for bad in (MINE.replace(PC, "10.20.30.26"), MINE.replace(PC, "10.20.30.250"), MINE.replace("! <HOME_NETS:3>", "any"),
                    MINE.replace("! <", "<"), MINE.replace("HOME_NETS", "HOME_NETS2"), MINE.replace("pass in", "block drop in"),
                    MINE.replace("pass in", "pass out"), MINE.replace(" inet from", " inet proto tcp from"),
                    MINE.replace(" flags", " port = https flags"), MINE.replace("quick ", "")):
            self.assertEqual(self.code(answer([bad, LAN])), "rule_changed", bad)

    def test_rule_below_one_that_takes_the_traffic(self):
        for first in (LAN, f'pass in quick on ixl0 inet from {PC} to any flags S/SA label "x"', 'pass in quick inet all flags S/SA label "x"',
                      'pass in quick on ixl0 inet from 10.20.30.0/24 to any label "x"', 'pass in quick on ixl0 inet proto tcp from any to any port = https label "x"',
                      'pass quick on ixl0 inet from any to any label "x"', 'pass log quick inet from any to any label "x"',
                      'pass in quick on LANGROUP inet from any to any label "x"', 'pass in quick on ixl0 inet proto { tcp udp } from any to any label "x"',
                      'pass in quick on ixl0 inet from (ixl0:network:1) to <vpn_sites:4> label "x"', 'pass in quick on ixl0 inet from ! 192.0.2.5 to any label "x"',
                      'pass in quick on ixl0 inet from any to 8.8.8.8 label "x"', 'pass in quick on ixl0 something new'):
            self.assertEqual(self.code(answer([first, MINE])), "rule_order", first)

    def test_harmless_earlier_rules(self):
        for first in ('pass out quick on ixl0 inet all label "x"', 'pass in quick on ixl1 inet from any to any label "x"',
                      'pass in quick on wireguard inet from any to any label "x"', 'pass in on ixl0 inet from any to any label "x"',
                      f'pass in quick on ixl0 inet from ! {PC} to any label "x"', 'pass in quick on ixl0 inet from any to <HOME_NETS:3> label "x"',
                      'pass in quick on ixl0 inet proto udp from any to 10.20.30.1 port = domain label "x"',
                      'pass in log quick on ixl0 inet proto udp from any port = bootpc to 255.255.255.255 port = bootps label "x"'):
            self.assertEqual(self.r.parse(answer([first, MINE], 3)), (3, 100), first)

    def test_order_is_by_number_not_by_text(self):
        rules = [f'block drop in quick on ixl0 inet from 192.0.2.{i} to any label "x"' for i in range(12)]
        self.assertEqual(self.r.parse(answer(rules + [MINE, LAN], 3)), (3, 100))

    def test_wrong_answers(self):
        good = json.loads(answer([MINE]))
        k = next(iter(good["rules"]["filter rules"]))
        for change in ({"packets": "x"}, {"packets": -1}, {"evaluations": None}):
            good2 = json.loads(json.dumps(good))
            good2["rules"]["filter rules"][k].update(change)
            self.assertEqual(self.code(json.dumps(good2).encode()), "router_answer", change)
        for bad in (b"<html>login</html>", b"", b"[]", b"null", b'{"rules": []}', b'{"rules": {"filter rules": {"x": 1}}}', b"\xff",
                    b"[" * 200000):
            self.assertEqual(self.code(bad), "router_answer", bad)

    def test_wrong_settings_stop_the_start(self):
        for url in ("http://127.0.0.1", "https://127.0.0.1/x", "https://a b", "", "https://u:p@127.0.0.1"):
            with self.assertRaises(SystemExit):
                self.router(url)


class Https(Files):
    """A stand-in router with a real certificate."""
    def serve(self, status=200, body=None, headers=(), cert=None):
        seen = self.seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(body if body is not None else answer([MINE, LAN], 4))
                except OSError:
                    pass

            def log_message(self, *a):
                pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(cert or self.ca, (cert or self.ca) + ".key")
        s.socket = c.wrap_socket(s.socket, server_side=True)
        s.handle_error = lambda *a: None
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        return self.router(f"https://127.0.0.1:{s.server_address[1]}")

    def code(self, r):
        with self.assertRaises(w.Unknown) as c:
            r.read()
        self.assertRegex(str(c.exception), r"^[a-z_]+$")
        return str(c.exception)

    def test_reads_with_the_key(self):
        self.assertEqual(self.serve().read(), (4, 100))
        self.assertEqual(self.seen, [(w.API, "Basic YWJjOnMzY3JldD09")])

    def test_other_certificate_gets_no_key(self):
        other = os.path.join(self.d, "other.pem")
        self.cert(other, "IP:127.0.0.1")
        self.assertEqual(self.code(self.serve(cert=other)), "router_certificate")
        self.assertEqual(self.seen, [])

    def test_right_ca_but_wrong_name_gets_no_key(self):
        self.cert(self.ca, "IP:192.0.2.9")
        self.assertEqual(self.code(self.serve()), "router_certificate")
        self.assertEqual(self.seen, [])

    def test_refused_redirected_too_big_or_down(self):
        self.assertEqual(self.code(self.serve(401)), "key_refused")
        self.assertEqual(self.code(self.serve(403)), "key_refused")
        self.assertEqual(self.code(self.serve(302, b"", [("Location", "https://127.0.0.1:1/")])), "router_answer")
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.code(self.serve(body=b" " * (w.MAX_BODY + 10))), "router_answer")
        self.assertEqual(self.code(self.router("https://127.0.0.1:9")), "router_unreachable")


class Meaning(unittest.TestCase):
    T = 1_800_000_000

    def run_steps(self, steps, watch=None):
        """steps: (reading, gateway numbers); one per minute."""
        self.w = watch or w.Watch()
        for i, (reading, gw) in enumerate(steps):
            self.out = self.w.step(self.T + 60 * i, reading, gw)
        return self.out

    def busy(self, n, packets=0, start=0):
        return [((packets, 100 + i), (10 * (start + i), start + i)) for i in range(n)]

    def test_in_use_and_nothing_seen(self):
        o = self.run_steps(self.busy(5))
        self.assertEqual((o["state"], o["events"], o["since"]), ("ok", [], self.T))

    def test_no_sign_of_the_computer_is_not_ok(self):
        self.assertEqual(self.run_steps([((0, 100 + i), (50, 5)) for i in range(30)])["state"], "quiet")
        self.assertEqual(self.run_steps([((0, 100 + i), None) for i in range(5)])["state"], "quiet")

    def test_packets_from_before_the_watch_do_not_count(self):
        self.assertEqual(self.run_steps(self.busy(5, packets=900))["events"], [])

    def test_leak_next_to_the_gateway(self):
        o = self.run_steps(self.busy(5) + [((3, 200), (60, 6)), ((8, 201), (70, 7))])
        self.assertEqual([(e["kind"], e["packets"], e["start"], e["end"]) for e in o["events"]],
                         [("leak", 8, self.T + 240, self.T + 360)])

    def test_leaks_far_apart_are_two_events(self):
        o = self.run_steps(self.busy(3) + [((3, 200), (60, 6))] + [((3, 201 + i), (70 + i, 7 + i)) for i in range(12)] + [((4, 300), (99, 99))])
        self.assertEqual([e["packets"] for e in o["events"]], [3, 1])

    def test_gateway_gone_is_a_leak_not_switched_off(self):
        o = self.run_steps(self.busy(5) + [((50, 200 + i), None) for i in range(1)])
        self.assertEqual(o["events"][0]["kind"], "leak")
        # also when it is back, but was not readable for the whole time
        o = self.run_steps([((0, 100 + i), None) for i in range(20)] + [((5, 200), (0, 0))])
        self.assertEqual(o["events"][0]["kind"], "leak")

    def test_switched_off_keeps_no_amounts(self):
        idle = [((0, 100 + i), (50, 5)) for i in range(12)]
        o = self.run_steps(idle + [((10 * i, 200 + i), (50, 5)) for i in range(1, 300)])
        self.assertEqual([e["kind"] for e in o["events"]], ["off"])
        self.assertNotIn("packets", o["events"][0])
        self.assertLessEqual(len(json.dumps(self.w.data())), 400)

    def test_router_reloads_its_rules(self):
        o = self.run_steps(self.busy(5, packets=500) + [((2, 7), (90, 9))])
        self.assertEqual((o["events"][0]["packets"], o["gap"], o["since"]), (2, [self.T + 240, self.T + 300], self.T + 300))
        # more packets than before, but the other counter fell: also a reload
        o = self.run_steps(self.busy(5, packets=5) + [((9, 7), (90, 9))])
        self.assertEqual((o["events"][0]["packets"], o["since"]), (9, self.T + 300))

    def test_leak_that_goes_on_gets_a_new_number(self):
        a = self.run_steps(self.busy(3) + [((3, 200), (60, 6))])["events"][0]["id"]
        b = self.w.step(self.T + 240, (9, 201), (70, 7))["events"]
        self.assertEqual((len(b), b[0]["packets"]), (1, 9))
        self.assertGreater(b[0]["id"], a)

    def test_new_record_never_reuses_numbers(self):
        self.assertGreater(w.Watch().next_id, 1_700_000_000)

    def test_ok_never_reaches_back_over_something(self):
        o = self.run_steps(self.busy(3) + [((3, 200), (60, 6))])
        self.assertEqual((o["state"], o["since"]), ("direct", self.T + 180))
        o = self.w.step(self.T + 240, (3, 201), (70, 7))
        self.assertEqual((o["state"], o["since"]), ("ok", self.T + 180))

    def test_wrong_rule_breaks_since_also_with_a_higher_counter(self):
        self.run_steps(self.busy(3) + [("rule_order", (40, 4)), ("router_unreachable", (50, 5))])
        o = w.Watch(json.loads(json.dumps(self.w.data()))).step(self.T + 600, (0, 9999), (90, 9))
        self.assertEqual((o["gap"], o["since"], o["events"]), ([self.T + 120, self.T + 600], self.T + 600, []))

    def test_lookups_at_the_gateway_mean_it_is_on(self):
        o = self.run_steps([((0, 100 + i), (50, 5 + i)) for i in range(20)] + [((4, 200), (50, 30))])
        self.assertEqual(o["events"][0]["kind"], "leak")

    def test_clock_jump_keeps_events(self):
        self.run_steps(self.busy(3) + [((3, 200), (60, 6))])
        self.assertEqual(len(self.w.step(self.T + 900 * 86400, (3, 300), None)["events"]), 1)

    def test_failure_is_unknown_and_nothing_is_lost(self):
        o = self.run_steps(self.busy(3) + [("router_unreachable", (40, 4))] * 5)
        self.assertEqual((o["state"], o["code"]), ("unknown", "router_unreachable"))
        o = self.w.step(self.T + 600, (6, 300), (90, 9))
        self.assertEqual((o["events"][0]["packets"], o["events"][0]["start"]), (6, self.T + 120))

    def test_restart_keeps_the_record(self):
        self.run_steps(self.busy(3) + [((3, 200), (60, 6))])
        o = w.Watch(json.loads(json.dumps(self.w.data()))).step(self.T + 4000, (5, 900), None)
        self.assertEqual([e["packets"] for e in o["events"]], [3, 2])
        self.assertEqual(o["since"], self.T + 4000)

    def test_no_lookups_while_in_use(self):
        o = self.run_steps([((0, 100 + i), (10 * i, 0)) for i in range(70)])
        self.assertTrue(o["dns_quiet"])
        self.assertFalse(self.run_steps(self.busy(70))["dns_quiet"])

    def test_old_events_go_after_90_days(self):
        self.run_steps(self.busy(3) + [((3, 200), (60, 6))])
        for day in range(1, 92):
            o = self.w.step(self.T + day * 86300, (3, 300 + day), None)
        self.assertEqual(o["events"], [])

    def test_gateway_report(self):
        p = os.path.join(tempfile.mkdtemp(), "s.json")
        for text, want in (('{"t": 1000, "web_packets": 5, "dns_packets": 2}', (5, 2)), ('{"t": 900, "web_packets": 5, "dns_packets": 2}', None),
                           ('{"t": 1000}', None), ('{"t": 1000, "web_packets": null, "dns_packets": 2}', None), ("{oops", None)):
            open(p, "w").write(text)
            self.assertEqual(w.gateway_counts(1000, p), want, text)
        self.assertIsNone(w.gateway_counts(1000, p + "x"))


class Record(unittest.TestCase):
    def test_damaged_record_is_kept(self):
        w.DATA_F = os.path.join(tempfile.mkdtemp(), "watch.json")
        open(w.DATA_F, "w").write("{oops")
        self.assertEqual(w.load().events, [])
        self.assertEqual(len([f for f in os.listdir(os.path.dirname(w.DATA_F)) if "damaged" in f]), 1)


if __name__ == "__main__":
    unittest.main()
