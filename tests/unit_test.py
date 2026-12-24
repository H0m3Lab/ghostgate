#!/usr/bin/env python3
"""GhostGate dashboard unit tests (stdlib unittest, no Tor needed; Tor control is faked).

Run inside the dashboard image so the Python version matches:
  docker run --rm -v "$PWD/web:/app:ro" -v "$PWD/tests:/tests:ro" --entrypoint python3 ghostgate-web:0.3.0 \
      -m unittest discover -s /tests -p "unit_test.py" -v
"""
import datetime
import errno
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

# File permission bits (0600 etc.) exist only on POSIX file systems. GhostGate runs on Linux, where these checks always
# run; on Windows they are reported as SKIPPED (not passed, not failed) - run the suite on Linux for a release.
POSIX_MODES = os.name == "posix"
needs_posix_modes = unittest.skipUnless(POSIX_MODES, "needs POSIX file permissions (run on Linux)")

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.environ.get("GG_APP", "/app/app.py" if os.path.exists("/app/app.py") else os.path.join(HERE, "..", "web", "app.py"))


def load_app(tmp):
    os.environ.update({"GG_BIND_IP": "10.20.30.10", "GG_ALLOWED_CIDRS": "10.20.30.0/24", "GG_MGMT_CIDRS": "10.20.30.20/32",
                       "GG_CTL_WEB_IP": "10.253.53.3", "GG_CTL_TOR_IP": "10.253.53.2"})
    spec = importlib.util.spec_from_file_location("ggapp", APP)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.CONFIG_DIR = tmp + "/config"
    m.BACKUP_DIR = tmp + "/backups"
    os.makedirs(m.CONFIG_DIR)
    os.makedirs(m.BACKUP_DIR)
    for k in ("SETTINGS_F", "TORCONF_F", "EVENTS_F", "STATE_F", "AUTH_F", "SESSIONS_F"):
        setattr(m, k, m.CONFIG_DIR + "/" + os.path.basename(getattr(m, k)))
    m.RECOVERY = None
    return m


class FakeLink:
    """A fake Tor control link that keeps Tor's live config, so tests can check what Tor really runs.
    fail=True: every command fails (Tor down). refuse={verb: n}: the next n such commands are refused with no effect.
    lost={verb: n}: the next n take effect, then the reply is lost (connection drop). ignore_exits: SETCONF silently
    leaves ExitNodes/StrictNodes unchanged (Tor running something other than what was asked).
    It replaces TorLink, whose single automatic retry is not modelled: on real Tor one lost reply is re-sent (harmless,
    SETCONF is idempotent), so lost={"SETCONF": 1} here stands for "the retry failed too"."""

    def __init__(self, fail=False, refuse=None, lost=None, ignore_exits=False, conf=None):
        self.fail, self.sent = fail, []
        self.refuse, self.lost, self.ignore_exits = dict(refuse or {}), dict(lost or {}), ignore_exits
        self.conf = conf or {"policy": [], "exit_nodes": "", "strict": "0", "exclude": ""}
        self.conf.setdefault("exclude", "")

    @staticmethod
    def verb(line):
        w = line.split(" ")
        return " ".join(w[:2]) if w[0] == "SIGNAL" else w[0]

    def _take(self, d, v):
        if d.get(v):
            d[v] -= 1
            return True
        return False

    def cmd(self, line):
        self.sent.append(line)
        v = self.verb(line)
        if self.fail:
            raise m_err("Tor is not running")
        if self._take(self.refuse, v):
            raise APPMOD.TorReply("Tor: 552 refused")
        if v == "SETCONF":
            self.conf["policy"] = re.findall(r'SocksPolicy="([^"]*)"', line)
            if not self.ignore_exits:
                e = re.search(r'(?<!Exclude)ExitNodes="([^"]*)"', line)
                self.conf["exit_nodes"] = e.group(1).lower() if e else ""
                st = re.search(r"StrictNodes=(\d)", line)
                self.conf["strict"] = st.group(1) if st else "0"
                x = re.search(r'ExcludeExitNodes="([^"]*)"', line)
                self.conf["exclude"] = x.group(1).lower() if x else ""
        if self._take(self.lost, v):
            raise m_err("Tor closed the control connection")
        if v == "GETCONF":
            c = self.conf
            return ([f"SocksPolicy={p}" for p in c["policy"]] +
                    [f"ExitNodes={c['exit_nodes']}" if c["exit_nodes"] else "ExitNodes", f"StrictNodes={c['strict']}",
                     f"ExcludeExitNodes={c['exclude']}"])
        return ["OK"]


def m_err(msg):
    return APPMOD.GGError(msg)


APPMOD = None


class Base(unittest.TestCase):
    def setUp(self):
        global APPMOD
        self.tmp = tempfile.mkdtemp()
        self.m = APPMOD = load_app(self.tmp)
        self.s = self.m.env_settings()
        self.m.write_settings_files(self.s)
        self.m.LINK = self.tor()

    def tor(self, **kw):
        """A fake Tor that currently runs the saved settings."""
        return FakeLink(conf=dict(self.m.want_conf(self.s)), **kw)


class Validation(Base):
    def test_types_are_400_not_500(self):
        for bad in ({"allowed_cidrs": 5, "mgmt_cidrs": ["10.20.30.20/32"]},
                    {"allowed_cidrs": ["10.20.30.0/24"], "mgmt_cidrs": ["10.20.30.20/32"], "backup": [1]},
                    {"allowed_cidrs": ["10.20.30.0/24"], "mgmt_cidrs": ["10.20.30.20/32"], "exit_countries": 7}):
            with self.assertRaises(self.m.GGError):
                self.m.validate_settings(bad)

    def test_refuses_open_and_public(self):
        for net in ("0.0.0.0/0", "8.8.8.0/24", "fd00::/8"):
            with self.assertRaises(self.m.GGError):
                self.m.validate_settings({"allowed_cidrs": [net], "mgmt_cidrs": ["10.20.30.20/32"]})

    def test_min_keep(self):
        with self.assertRaises(self.m.GGError):
            self.m.validate_settings(dict(self.s, backup={"keep": 2}))

    def test_torconf_closed_even_for_older_versions(self):
        txt = self.m.render_torconf(dict(self.s, exit_countries=["us"]))
        self.assertIn("SocksPolicy accept 10.20.30.0/24", txt)
        self.assertTrue(txt.index("reject *4") > txt.index("accept 10.20.30.0/24"))
        self.assertIn("ExitNodes {us}", txt)


class Apply(Base):
    def test_revert_when_tor_refuses(self):
        before = {p: open(p).read() for p in (self.m.SETTINGS_F, self.m.TORCONF_F)}
        self.m.LINK = FakeLink(fail=True)
        with self.assertRaises(self.m.GGError):
            self.m.apply_settings(dict(self.s, exit_countries=["us"]), "test")
        self.assertEqual(before, {p: open(p).read() for p in before})

    def test_disk_full_leaves_files_intact(self):
        before = {p: open(p).read() for p in (self.m.SETTINGS_F, self.m.TORCONF_F)}
        real = self.m.write_atomic
        calls = []

        def full(path, text, mode=0o644):
            calls.append(path)
            if len(calls) == 2:          # tor-settings.conf written, settings.json hits "disk full"
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, text, mode)
        with mock.patch.object(self.m, "write_atomic", full):
            with self.assertRaises(self.m.GGError):
                self.m.apply_settings(dict(self.s, exit_countries=["us"]), "test")
        self.assertEqual(before, {p: open(p).read() for p in before})
        self.assertFalse([f for f in os.listdir(self.m.CONFIG_DIR) if f.endswith(".tmp")])

    def test_disk_stays_full_truth_unchanged_and_tor_untouched(self):
        """Every write after the first fails (a real full disk: the revert cannot write either)."""
        old_truth = open(self.m.SETTINGS_F).read()
        real = self.m.write_atomic
        calls = []

        def full(path, text, mode=0o644):
            calls.append(path)
            if len(calls) >= 2:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, text, mode)
        with mock.patch.object(self.m, "write_atomic", full):
            with self.assertRaises(self.m.GGError):
                self.m.apply_settings(dict(self.s, exit_countries=["us"]), "test")
        self.assertEqual(old_truth, open(self.m.SETTINGS_F).read())       # settings.json still the old truth
        self.assertFalse(any(x.startswith("SETCONF") for x in self.m.LINK.sent))   # Tor never changed live
        self.assertEqual(self.m.parse_settings_file(), self.s)              # no recovery needed

    def test_write_atomic_creates_with_final_mode(self):
        p = self.m.CONFIG_DIR + "/secret.json"
        seen = []
        real_open = os.open

        def spy(path, flags, mode=0o777, *a, **k):
            seen.append(mode)
            return real_open(path, flags, mode, *a, **k)
        with mock.patch("os.open", spy):
            self.m.write_atomic(p, "{}", 0o600)
        self.assertEqual(seen, [0o600])                  # created with the final mode (no chmod race), every platform

    @needs_posix_modes
    def test_write_atomic_file_has_mode_0600(self):
        p = self.m.CONFIG_DIR + "/secret.json"
        self.m.write_atomic(p, "{}", 0o600)
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_write_atomic_cleans_tmp_on_error(self):
        p = self.m.CONFIG_DIR + "/x.json"
        with mock.patch("os.replace", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaises(OSError):
                self.m.write_atomic(p, "{}")
        self.assertFalse(os.path.exists(p + ".tmp"))

    def test_newnym_only_when_exits_change(self):
        self.m.apply_settings(dict(self.s), "same")
        self.assertFalse(any("NEWNYM" in x for x in self.m.LINK.sent))
        self.m.apply_settings(dict(self.s, exit_countries=["us"]), "exits")
        self.assertTrue(any("NEWNYM" in x for x in self.m.LINK.sent))


class ApplyTransaction(Base):
    """0.3.3 (independent review, finding 1): a change is confirmed against Tor's live config; a failed change is
    undone in Tor too and the undo is confirmed; anything unconfirmed is reported as such."""

    def files(self):
        return {p: open(p).read() for p in (self.m.SETTINGS_F, self.m.TORCONF_F)}

    def new(self):
        return dict(self.s, exit_countries=["us"])

    def test_review_repro_newnym_failure_no_longer_says_nothing_changed(self):
        """The reported case: SETCONF ok, NEWNYM fails. Old: files restored, Tor kept {us}, 'Nothing was changed'.
        Now: NEWNYM is a separate step - the change stays (saved AND live, confirmed) and a warning says so."""
        t = self.m.LINK = self.tor(refuse={"SIGNAL NEWNYM": 1})
        saved, warning = self.m.apply_settings(self.new(), "test")
        self.assertEqual(self.m.parse_settings_file()["exit_countries"], ["us"])
        self.assertEqual(t.conf, self.m.want_conf(saved))
        self.assertIn("new circuits could not be requested", warning)
        self.assertIsNone(self.m.UNCERTAIN)

    def test_success_is_confirmed_by_reading_tor_back(self):
        t = self.m.LINK = self.tor()
        _, warning = self.m.apply_settings(self.new(), "test")
        self.assertIsNone(warning)
        i = next(i for i, x in enumerate(t.sent) if x.startswith("SETCONF"))
        self.assertTrue(any(x.startswith("GETCONF") for x in t.sent[i + 1:]))

    def test_refused_setconf_is_undone_and_confirmed(self):
        before = self.files()
        t = self.m.LINK = self.tor(refuse={"SETCONF": 1})
        with self.assertRaises(self.m.GGError) as cm:
            self.m.apply_settings(self.new(), "test")
        self.assertIn("Tor was checked and still runs the previous settings", str(cm.exception))
        self.assertEqual(before, self.files())
        self.assertEqual(t.conf, self.m.want_conf(self.s))
        self.assertIsNone(self.m.UNCERTAIN)

    def test_lost_reply_after_tor_applied_is_undone_and_confirmed(self):
        """Partial success: Tor took the new config but the reply never came."""
        t = self.m.LINK = self.tor(lost={"SETCONF": 1})
        with self.assertRaises(self.m.GGError) as cm:
            self.m.apply_settings(self.new(), "test")
        self.assertIn("Nothing was changed", str(cm.exception))
        self.assertEqual(t.conf, self.m.want_conf(self.s))         # really back on the old settings
        self.assertEqual(self.m.parse_settings_file(), self.s)

    def test_tor_running_something_else_is_detected_and_undone(self):
        t = self.m.LINK = self.tor(ignore_exits=True)
        with self.assertRaises(self.m.GGError) as cm:
            self.m.apply_settings(self.new(), "test")
        self.assertIn("different live settings", str(cm.exception))
        self.assertEqual(t.conf, self.m.want_conf(self.s))

    def test_failed_undo_reports_unconfirmed_state(self):
        """Rollback failure: Tor took the change, the reply was lost, and the undo fails too."""
        t = self.m.LINK = self.tor(lost={"SETCONF": 1})
        real = t.cmd

        def undo_fails(line):                       # the first SETCONF is the change; the second (undo) fails
            if line.startswith("SETCONF") and sum(x.startswith("SETCONF") for x in t.sent) >= 1:
                t.sent.append(line)
                raise m_err("Tor closed the control connection")
            return real(line)
        t.cmd = undo_fails
        with self.assertRaises(self.m.GGError) as cm:
            self.m.apply_settings(self.new(), "test")
        msg = str(cm.exception)
        self.assertNotIn("Nothing was changed", msg)
        self.assertIn("could not confirm what Tor runs now", msg)
        self.assertIsNotNone(self.m.UNCERTAIN)
        self.assertEqual(self.m.parse_settings_file(), self.s)     # saved truth stays the old settings

    def test_unreadable_after_change_is_unconfirmed(self):
        """Uncertain runtime state: SETCONF answered, then Tor cannot be asked at all."""
        t = self.m.LINK = self.tor()
        real = t.cmd

        def dies_after_setconf(line):
            if any(x.startswith("SETCONF") for x in t.sent) and not line.startswith("SETCONF"):
                t.sent.append(line)
                raise m_err("Tor is not running")
            return real(line)
        t.cmd = dies_after_setconf
        with self.assertRaises(self.m.GGError) as cm:
            self.m.apply_settings(self.new(), "test")
        self.assertIn("could not confirm", str(cm.exception))
        self.assertIsNotNone(self.m.UNCERTAIN)

    def test_tor_unreachable_before_change_touches_nothing(self):
        before = self.files()
        t = self.m.LINK = FakeLink(fail=True)
        with self.assertRaises(self.m.GGError) as cm:
            self.m.apply_settings(self.new(), "test")
        self.assertIn("Nothing was changed", str(cm.exception))
        self.assertEqual(before, self.files())
        self.assertFalse(any(x.startswith("SETCONF") for x in t.sent))
        self.assertIsNone(self.m.UNCERTAIN)

    def test_unconfirmed_state_blocks_ready_and_is_shown(self):
        self.m.SNAP = Status.snap(self)
        self.m.PROBE.update(last_ok=time.time(), fails=0)
        self.assertEqual(self.m.build_status(self.s)["gateway"]["state"], "ready")
        self.m.mark_uncertain("test")
        st = self.m.build_status(self.s)
        self.assertNotEqual(st["gateway"]["state"], "ready")
        self.assertEqual([c["state"] for c in st["checks"] if c["id"] == "sync"], ["warn"])


class ApplyDiskFull(Base):
    """Review wave 8 (code-reviewer F1, security S-1, QA F2): when the files cannot be put back, never say "undone"."""

    def full_after(self, n):
        real, calls = self.m.write_atomic, []

        def w(path, text, mode=0o644):
            calls.append(path)
            if len(calls) > n:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, text, mode)
        return mock.patch.object(self.m, "write_atomic", w)

    def test_torconf_not_restored_tor_untouched_is_reported_and_converges(self):
        t = self.m.LINK = self.tor()
        with self.full_after(1):                 # tor-settings.conf written, then the disk is full
            with self.assertRaises(self.m.GGError) as cm:
                self.m.apply_settings(dict(self.s, exit_countries=["us"]), "test")
        msg = str(cm.exception)
        self.assertIn("Tor was not touched", msg)
        self.assertIn("tor-settings.conf could not be put back", msg)
        self.assertNotIn("undone", msg)
        self.assertIsNotNone(self.m.UNCERTAIN)
        self.m.reconcile()                       # disk has space again: the file is rewritten, then cleared
        self.assertEqual(open(self.m.TORCONF_F).read(), self.m.render_torconf(self.s))
        self.assertIsNone(self.m.UNCERTAIN)
        self.assertEqual(t.conf, self.m.want_conf(self.s))

    def test_settings_not_restored_after_send_says_new_may_become_active(self):
        new = dict(self.s, exit_countries=["us"])
        t = self.m.LINK = self.tor(refuse={"SETCONF": 1})
        with self.full_after(2):                 # both files written, SETCONF refused, the restore cannot write
            with self.assertRaises(self.m.GGError) as cm:
                self.m.apply_settings(new, "test")
            msg = str(cm.exception)
            self.assertIn("may still hold the NEW settings", msg)
            self.assertNotIn("Nothing was changed", msg)
            self.assertNotIn("undone", msg)
            self.assertIsNotNone(self.m.UNCERTAIN)
            self.assertEqual(t.conf, self.m.want_conf(self.s))      # Tor itself was put back and confirmed
            self.m.reconcile()                   # ...and the monitor then does what the message said
        saved = self.m.parse_settings_file()
        self.assertEqual(saved["exit_countries"], ["us"])
        self.assertEqual(t.conf, self.m.want_conf(saved))
        self.assertIsNone(self.m.UNCERTAIN)

    def test_confirmed_success_clears_unconfirmed(self):
        self.m.LINK = self.tor()
        self.m.mark_uncertain("earlier failure")
        self.m.apply_settings(dict(self.s, exit_countries=["us"]), "retry")
        self.assertIsNone(self.m.UNCERTAIN)


class ExcludeExits(Base):
    """0.3.5: excluded exit address blocks (ExcludeExitNodes)."""

    def test_validation_normalises(self):
        s = self.m.validate_settings(dict(self.s, exclude_exits=["204.8.96.7/24", " 23.191.200.0/24", "204.8.96.0/24",
                                                                 "198.51.99.5", ""]))
        self.assertEqual(s["exclude_exits"], ["204.8.96.0/24", "23.191.200.0/24", "198.51.99.5/32"])
        self.assertEqual(self.m.validate_settings(dict(self.s, exclude_exits="1.2.3.0/24\n5.6.7.0/24"))["exclude_exits"],
                         ["1.2.3.0/24", "5.6.7.0/24"])

    def test_validation_refuses(self):
        for bad in (["0.0.0.0/0"], ["8.0.0.0/7"], ["10.0.0.0/8"], ["172.16.5.0/24"], ["2001:db8::/32"],
                    ["2606:4700::/32"], ["abc"], ["1.2.3.0/24;ExitNodes x"], ["1.2.3.4/33"]):
            with self.assertRaises(self.m.GGError, msg=bad):
                self.m.validate_settings(dict(self.s, exclude_exits=bad))
        with self.assertRaises(self.m.GGError):
            self.m.validate_settings(dict(self.s, exclude_exits=[f"{i}.1.1.0/24" for i in range(11, 70)]))

    def test_old_settings_without_key(self):
        old = {k: v for k, v in self.s.items() if k != "exclude_exits"}
        self.assertEqual(self.m.validate_settings(old, strict=False)["exclude_exits"], [])

    def test_torconf_and_setconf(self):
        s = dict(self.s, exclude_exits=["204.8.96.0/24"])
        self.assertIn("ExcludeExitNodes 204.8.96.0/24", self.m.render_torconf(s))
        self.assertNotIn("ExcludeExitNodes", self.m.render_torconf(self.s))
        self.assertIn('ExcludeExitNodes="204.8.96.0/24"', self.m.setconf_line(s))
        self.assertRegex(self.m.setconf_line(self.s), r"ExcludeExitNodes$")       # bare key clears it

    def test_apply_confirms_and_requests_new_circuits(self):
        t = self.m.LINK = self.tor()
        new = self.m.validate_settings(dict(self.s, exclude_exits=["204.8.96.0/24"]))
        saved, warning = self.m.apply_settings(new, "test")
        self.assertEqual(t.conf["exclude"], "204.8.96.0/24")
        self.assertEqual(t.conf["exit_nodes"], "")                 # ExitNodes not confused with ExcludeExitNodes
        self.assertIn("SIGNAL NEWNYM", t.sent)
        self.assertIsNone(warning)
        self.assertIn("excluded exits -> 204.8.96.0/24", open(self.m.EVENTS_F, encoding="utf-8").read())
        self.assertIn("ExcludeExitNodes 204.8.96.0/24", open(self.m.TORCONF_F).read())

    def test_drift_in_exclusion_is_reapplied(self):
        s = self.m.validate_settings(dict(self.s, exclude_exits=["204.8.96.0/24"]))
        self.m.write_settings_files(s)
        t = self.m.LINK = self.tor()                               # Tor runs the OLD conf (no exclusion)
        self.m.reconcile()
        self.assertEqual(t.conf["exclude"], "204.8.96.0/24")

    def test_status_checks_exclusion(self):
        s = self.m.validate_settings(dict(self.s, exclude_exits=["204.8.96.0/24"]))
        base = {"t": time.time(), "reachable": True, "progress": 100, "network": "up", "socks_ok": True,
                "listener": True, "policy": self.m.expected_policy(s), "exit_nodes": "", "strict": "0"}
        self.m.PROBE.update(last_ok=time.time(), fails=0)
        self.m.SNAP = dict(base, exclude="")
        ex = next(c for c in self.m.build_status(s)["checks"] if c["id"] == "exits")
        self.assertEqual(ex["state"], "fail")
        self.m.SNAP = dict(base, exclude="204.8.96.0/24")
        ex = next(c for c in self.m.build_status(s)["checks"] if c["id"] == "exits")
        self.assertEqual(ex["state"], "ok")
        self.assertIn("excluding 204.8.96.0/24", ex["text"])

    def test_analysis(self):
        ns = []
        relays = [("204.8.96.1", 600, "Exit Fast Running Valid"), ("204.8.96.2", 100, "Exit Fast Running Valid"),
                  ("23.191.200.1", 200, "Exit Running Valid"), ("5.5.5.5", 100, "Exit Running Valid"),
                  ("6.6.6.6", 900, "Fast Running Valid"), ("7.7.7.7", 900, "BadExit Exit Running Valid")]
        for ip, bw, fl in relays:
            ns += [f"r nick AAAA BBBB 2026-11-27 00:00:00 {ip} 9001 0", f"s {fl}", f"w Bandwidth={bw}"]
        cc = {"204.8.96.1": "us", "204.8.96.2": "us", "23.191.200.1": "us", "5.5.5.5": "de"}

        class L:
            def cmd(self, line):
                if line == "GETINFO ns/all":
                    return ns
                return [f"{k}={cc.get(k.split('/', 1)[1], '')}" for k in line.split()[1:]]
        self.m.LINK = L()
        r = self.m.exit_analysis(dict(self.s, exit_countries=["us"], exclude_exits=[]), force=True)
        self.assertEqual(r["relays"], 3)
        self.assertEqual(r["top"][0], {"block": "204.8.96.0/24", "relays": 2, "excluded": False, "share": 77.8})
        r = self.m.exit_analysis(dict(self.s, exit_countries=["us"], exclude_exits=["204.8.96.0/24"]), force=True)
        self.assertEqual((r["relays_left"], r["excluded_share"], r["biggest_left_share"]), (1, 77.8, 100.0))
        self.assertTrue(r["top"][0]["excluded"])
        # one excluded address is not the whole block: the rest of it still counts and can still be excluded
        r = self.m.exit_analysis(dict(self.s, exit_countries=["us"], exclude_exits=["204.8.96.1/32"]), force=True)
        self.assertFalse(r["top"][0]["excluded"])
        self.assertEqual((r["relays_left"], r["excluded_share"], r["biggest_left_share"]), (2, 66.7, 66.7))
        r = self.m.exit_analysis(dict(self.s, exit_countries=["us"], exclude_exits=["204.8.96.2/32"]), force=True)
        self.assertEqual(r["biggest_left_share"], 75.0)
        r = self.m.exit_analysis(dict(self.s, exit_countries=[], exclude_exits=[]), force=True)
        self.assertEqual(r["relays"], 4)                           # BadExit and non-exits never count


class DriftMonitor(Base):
    """The monitor is the second line: it puts Tor back on the saved settings and only clears 'unconfirmed' after
    reading Tor back."""

    def test_drift_is_reapplied_and_confirmed(self):
        t = self.m.LINK = self.tor()
        t.conf.update(exit_nodes="{us}", strict="1")             # Tor drifted (e.g. an old failed change)
        self.m.reconcile()
        self.assertEqual(t.conf, self.m.want_conf(self.s))

    def test_strictnodes_alone_counts_as_drift(self):
        t = self.m.LINK = self.tor()
        t.conf["strict"] = "1"
        self.m.reconcile()
        self.assertEqual(t.conf["strict"], "0")

    def test_unconfirmed_clears_only_after_read_back(self):
        t = self.m.LINK = self.tor(ignore_exits=True)
        t.conf.update(exit_nodes="{us}", strict="1")
        self.m.reconcile()                                       # re-apply does not take -> stays unconfirmed
        self.assertIsNotNone(self.m.UNCERTAIN)
        t.ignore_exits = False
        self.m.reconcile()
        self.assertIsNone(self.m.UNCERTAIN)
        self.assertEqual(t.conf, self.m.want_conf(self.s))

    def test_matching_tor_clears_unconfirmed_without_pushing(self):
        t = self.m.LINK = self.tor()
        self.m.mark_uncertain("test")
        self.m.reconcile()
        self.assertIsNone(self.m.UNCERTAIN)
        self.assertFalse(any(x.startswith("SETCONF") for x in t.sent))


class Recovery(Base):
    def test_corrupt_file_enters_recovery_and_keeps_it(self):
        open(self.m.SETTINGS_F, "w").write('{"version": 1, "allowed_')
        tor_before = open(self.m.TORCONF_F).read()
        self.assertIsNone(self.m.current_settings())
        self.assertTrue(self.m.RECOVERY)
        kept = self.m.RECOVERY["kept_as"]
        self.assertTrue(os.path.exists(os.path.join(self.m.CONFIG_DIR, kept)))
        self.assertEqual(tor_before, open(self.m.TORCONF_F).read())

    def test_newer_version_enters_recovery(self):
        open(self.m.SETTINGS_F, "w").write(json.dumps(dict(self.s, version=2)))
        self.m.init_settings()
        self.assertIn("newer GhostGate", self.m.RECOVERY["reason"])

    def test_missing_settings_with_torconf_is_recovery_not_reseed(self):
        os.remove(self.m.SETTINGS_F)
        self.m.init_settings()
        self.assertTrue(self.m.RECOVERY)
        self.assertFalse(os.path.exists(self.m.SETTINGS_F))

    def test_restart_after_runtime_quarantine_points_at_the_kept_file(self):
        open(self.m.SETTINGS_F, "w").write("garbage")
        self.m.current_settings()                       # running dashboard notices and sets it aside
        kept = self.m.RECOVERY["kept_as"]
        self.m.RECOVERY = None                          # "restart"
        self.m.init_settings()
        self.assertEqual(self.m.RECOVERY["kept_as"], kept)

    def test_first_start_needs_mgmt(self):
        os.remove(self.m.SETTINGS_F)
        os.remove(self.m.TORCONF_F)
        with mock.patch.dict(os.environ, {"GG_MGMT_CIDRS": ""}):
            with self.assertRaises(SystemExit):
                self.m.init_settings()

    def test_recovery_mgmt_falls_back_to_env_only(self):
        open(self.m.SETTINGS_F, "w").write("garbage")
        nets = [str(n) for n in self.m.mgmt_networks()]
        self.assertEqual(nets, ["10.20.30.20/32"])


class Backups(Base):
    def test_old_v020_backup_restores(self):
        # exactly the 0.2.0 format (no "schema" fields)
        s = {"version": 1, "allowed_cidrs": ["10.20.30.0/24"], "mgmt_cidrs": ["10.20.30.0/24"], "exit_countries": ["us"],
             "backup": {"schedule": "daily", "time": "03:30", "weekday": 6, "keep": 14}}
        obj = {"ghostgate_backup": 1, "app_version": "0.2.0", "settings": s,
               "sha256": __import__("hashlib").sha256(self.m.canonical(s).encode()).hexdigest()}
        self.assertEqual(self.m.validate_backup(obj)["exit_countries"], ["us"])

    def test_v020_file_with_keep_1_is_not_recovery(self):
        """0.2.0 allowed keep=1; such a file must load (keep raised to 3), not be quarantined."""
        open(self.m.SETTINGS_F, "w").write(json.dumps(dict(self.s, backup=dict(self.s["backup"], keep=1))))
        self.m.init_settings()
        self.assertIsNone(self.m.RECOVERY)
        self.assertEqual(self.m.current_settings()["backup"]["keep"], 3)
        with self.assertRaises(self.m.GGError):            # but a NEW edit to 1 is refused
            self.m.validate_settings(dict(self.s, backup={"keep": 1}))

    def test_v020_file_with_non_tor_range_drops_it_not_recovery(self):
        open(self.m.SETTINGS_F, "w").write(json.dumps(dict(self.s, allowed_cidrs=["10.20.30.0/24", "169.254.0.0/16"])))
        self.m.init_settings()
        self.assertIsNone(self.m.RECOVERY)
        self.assertEqual(self.m.current_settings()["allowed_cidrs"], ["10.20.30.0/24"])
        self.assertTrue(any("169.254.0.0/16" in e["msg"] for e in self.m.read_events()))

    def test_proxy_range_follows_tor_rule(self):
        for net in ("169.254.0.0/16", "127.0.0.1/32", "198.18.0.0/15"):
            with self.assertRaises(self.m.GGError):
                self.m.validate_settings(dict(self.s, allowed_cidrs=[net]))

    def test_dashboard_range_is_home_only(self):
        for net in ("169.254.0.0/16", "203.0.113.0/24", "198.18.0.0/15"):
            with self.assertRaises(self.m.GGError):
                self.m.validate_settings(dict(self.s, mgmt_cidrs=[net]))
        # a file saved by an older version still opens
        s = self.m.validate_settings(dict(self.s, mgmt_cidrs=["169.254.0.0/16"]), strict=False)
        self.assertEqual(s["mgmt_cidrs"], ["169.254.0.0/16"])

    def test_newer_backup_refused(self):
        s = dict(self.s, version=2)
        obj = {"ghostgate_backup": 1, "settings": s,
               "sha256": __import__("hashlib").sha256(self.m.canonical(s).encode()).hexdigest()}
        with self.assertRaises(self.m.GGError):
            self.m.validate_backup(obj)

    def test_prune_keeps_minimum(self):
        for i in range(6):
            open(f"{self.m.BACKUP_DIR}/ghostgate-2026010{i}-000000.json", "w").write("{}")
        self.m.prune_backups(1)
        self.assertEqual(len(os.listdir(self.m.BACKUP_DIR)), 3)

    def test_backup_has_no_auth(self):
        self.m.write_atomic(self.m.AUTH_F, json.dumps({"hash": "scrypt$x", "epoch": 1}))
        n = self.m.make_backup("t")
        self.assertNotIn("scrypt", open(f"{self.m.BACKUP_DIR}/{n}").read())


class Scheduler(Base):
    def test_failure_retries_and_success_marks_day(self):
        now = datetime.datetime(2026, 11, 25, 3, 31)
        with mock.patch.object(self.m, "make_backup", side_effect=OSError("disk")):
            self.m.scheduler_tick(now)
        self.assertNotEqual(self.m.load_state().get("last_scheduled"), "2026-11-25")
        with mock.patch.object(self.m, "make_backup") as mb:
            self.m.scheduler_tick(now)                     # within 10 min: no retry yet
            mb.assert_not_called()
            st = self.m.load_state()
            st["last_scheduled_try"] -= 601
            self.m.save_state(st)
            self.m.scheduler_tick(now)
            mb.assert_called_once()
        self.assertEqual(self.m.load_state().get("last_scheduled"), "2026-11-25")


class Auth(Base):
    def test_hash_roundtrip_and_tamper(self):
        h = self.m.hash_pass("correct horse battery")
        self.assertTrue(self.m.check_pass("correct horse battery", h))
        self.assertFalse(self.m.check_pass("wrong", h))
        self.assertFalse(self.m.check_pass("x", "scrypt$broken"))
        self.assertNotIn("correct", h)

    def test_session_idle_absolute_epoch(self):
        self.m.write_atomic(self.m.AUTH_F, json.dumps({"hash": "scrypt$15$8$1$a$b", "epoch": 1}))
        t = 1000000.0
        tok = self.m.session_new(1, t)
        self.assertTrue(self.m.session_get(tok, t + 60))
        self.assertIsNone(self.m.session_get(tok, t + 60 + self.m.SESSION_IDLE + 1))
        tok = self.m.session_new(1, t)
        for i in range(1, 30):
            self.m.session_get(tok, t + i * 1500)            # active, but past the absolute limit eventually
        self.assertIsNone(self.m.session_get(tok, t + self.m.SESSION_MAX + 10))
        tok = self.m.session_new(1, t)
        self.m.write_atomic(self.m.AUTH_F, json.dumps({"hash": "scrypt$15$8$1$a$b", "epoch": 2}))
        self.assertIsNone(self.m.session_get(tok, t + 5))

    def test_reset_after_deleting_auth_does_not_revive_sessions(self):
        self.m.write_atomic(self.m.AUTH_F, json.dumps({"hash": "scrypt$15$8$1$a$b", "epoch": "aaaa"}))
        tok = self.m.session_new("aaaa", 1000.0)
        os.remove(self.m.AUTH_F)
        with mock.patch.object(self.m.getpass, "getpass", return_value="a new long passphrase"), \
                mock.patch.object(self.m.sys.stdin, "isatty", return_value=True):
            self.m.cli_set_passphrase()
        self.assertIsNone(self.m.session_get(tok, 1001.0))

    @needs_posix_modes
    def test_passphrase_file_has_mode_0600(self):
        if os.path.exists(self.m.AUTH_F):
            os.remove(self.m.AUTH_F)
        with mock.patch.object(self.m.getpass, "getpass", return_value="a new long passphrase"), \
                mock.patch.object(self.m.sys.stdin, "isatty", return_value=True):
            self.m.cli_set_passphrase()
        self.assertEqual(os.stat(self.m.AUTH_F).st_mode & 0o777, 0o600)

    def test_corrupt_auth_is_locked(self):
        open(self.m.AUTH_F, "w").write("{oops")
        self.assertIsNone(self.m.load_auth())

    def test_rate_limit(self):
        t = 5000.0
        for i in range(5):
            self.m.FAILS.setdefault("10.20.30.20", []).append(t + i)
        self.assertGreater(self.m.rate_limited("10.20.30.20", t + 10), 0)
        self.assertEqual(self.m.rate_limited("10.20.30.21", t + 10), 0)
        self.assertEqual(self.m.rate_limited("10.20.30.20", t + 400), 0)

    def test_parallel_attempts_cannot_pass_the_limit(self):
        import threading
        t, allowed = time.time(), []
        barrier = threading.Barrier(16)

        def go():
            barrier.wait()
            if self.m.login_attempt("10.20.30.20", t) == 0:
                allowed.append(1)
        th = [threading.Thread(target=go) for _ in range(16)]
        [x.start() for x in th]
        [x.join() for x in th]
        self.assertEqual(len(allowed), 5)

    def test_success_clears_own_attempts(self):
        t = time.time()
        for _ in range(4):
            self.m.login_attempt("10.20.30.20", t)
        self.m.login_succeeded("10.20.30.20", t)
        self.assertEqual(self.m.login_attempt("10.20.30.20", t + 1), 0)


class Sessions(Base):
    T = 1000000.0

    def setUp(self):
        super().setUp()
        self.auth("aaaa")
        self.tok = self.m.session_new("aaaa", self.T)
        self.key = self.m.hashlib.sha256(self.tok.encode()).hexdigest()

    def auth(self, epoch):
        self.m.write_atomic(self.m.AUTH_F, json.dumps({"hash": "scrypt$15$8$1$a$b", "epoch": epoch}))

    def restart(self, now):
        self.m.SESSIONS.clear()
        self.m.sessions_load(now)

    def test_sessions_survive_restart_but_never_revive(self):
        self.restart(self.T + 60)
        self.assertTrue(self.m.session_get(self.tok, self.T + 61))
        saved = open(self.m.SESSIONS_F).read()
        self.assertNotIn(self.tok, saved)                                 # only its hash is on disk
        self.restart(self.T + self.m.SESSION_MAX + 1)                     # too old
        self.assertIsNone(self.m.session_get(self.tok, self.T + self.m.SESSION_MAX + 1))
        self.auth("bbbb")                                                 # new passphrase
        self.restart(self.T + 60)
        self.assertEqual(self.m.SESSIONS, {})

    def test_damaged_or_forged_file_signs_nobody_in(self):
        good = {"created": self.T, "seen": self.T, "epoch": "aaaa"}
        for bad in ("{oops", "[]", '"x"', json.dumps({self.key: 5}), json.dumps({"short": good}),
                    json.dumps({self.key: {**good, "seen": self.T + 9e9}}), json.dumps({self.key: {**good, "seen": "nan"}}),
                    json.dumps({self.key: {**good, "created": self.T + 50}})):
            open(self.m.SESSIONS_F, "w").write(bad)
            self.restart(self.T + 1)
            self.assertEqual(self.m.SESSIONS, {}, bad)

    def test_reading_the_status_is_not_activity(self):
        end = self.T + self.m.SESSION_IDLE
        self.assertTrue(self.m.session_get(self.tok, end - 10, touch=False))
        self.assertEqual(self.m.session_left(self.key, end - 10), {"left": 10, "extend": True})
        self.assertIsNone(self.m.session_get(self.tok, end + 1, touch=False))
        self.assertEqual(json.load(open(self.m.SESSIONS_F)), {})          # also gone from the disk

    def test_activity_is_written_at_most_every_5_minutes(self):
        with mock.patch.object(self.m, "write_atomic") as w:
            for s in range(0, 900, 30):
                self.m.session_get(self.tok, self.T + s)
        self.assertLessEqual(w.call_count, 3)

    def test_new_passphrase_removes_the_file(self):
        with mock.patch.object(self.m.getpass, "getpass", return_value="a new long passphrase"), \
                mock.patch.object(self.m.sys.stdin, "isatty", return_value=True):
            self.m.cli_set_passphrase()
        self.assertFalse(os.path.exists(self.m.SESSIONS_F))

    def test_sessions_are_not_in_a_backup(self):
        name = self.m.make_backup("t")
        self.assertNotIn(self.key, open(os.path.join(self.m.BACKUP_DIR, name)).read())

    @needs_posix_modes
    def test_file_mode_0600(self):
        self.assertEqual(os.stat(self.m.SESSIONS_F).st_mode & 0o777, 0o600)


class LeakWatch(Base):
    LEAK = {"id": 3, "kind": "leak", "start": 1000, "end": 1060, "packets": 12}

    def report(self, seen=0, **kw):
        self.m.WATCH_F = tempfile.mkdtemp() + "/status.json"
        r = {"t": time.time(), "state": "ok", "code": "", "since": time.time() - 9000, "last": 1, "gap": None, "dns_quiet": False, "events": []}
        r.update(kw)
        open(self.m.WATCH_F, "w").write(json.dumps(r))
        o = self.m.watch_status(seen=seen)
        return o, [c["state"] for c in o["checks"]]

    def test_not_installed(self):
        self.m.WATCH_F = "/nonexistent/x/status.json"
        self.assertIsNone(self.m.watch_status())

    def test_never_ok_without_a_good_report(self):
        for kw in ({"t": time.time() - 181}, {"t": time.time() + 600}, {"t": "x"}, {"state": "unknown", "code": "rule_missing"}, {"state": "fine"},
                   {"since": None}, {"events": 5}, {"events": [{}]}, {"code": None, "state": None}, {"state": "quiet"}):
            self.assertNotIn("ok", self.report(**kw)[1], kw)
        self.m.WATCH_F = tempfile.mkdtemp() + "/status.json"
        self.assertEqual([c["state"] for c in self.m.watch_status(seen=0)["checks"]], ["unknown"])

    def test_leak_stays_until_seen(self):
        o, st = self.report(events=[self.LEAK])
        self.assertEqual((st, o["unseen"]), (["fail", "ok"], 3))
        self.assertIn("12 packets", o["checks"][0]["text"])
        self.assertEqual(self.report(seen=3, events=[self.LEAK])[1], ["ok"])
        self.assertEqual(self.report(seen=3, events=[self.LEAK, {**self.LEAK, "id": 4}])[1], ["fail", "ok"])

    def test_seen_covers_only_what_was_shown(self):
        o, st = self.report(events=[{**self.LEAK, "id": i} for i in range(1, 9)])
        self.assertEqual((st, o["unseen"]), (["fail"] * 5 + ["info", "ok"], 5))

    def test_traffic_right_now_is_never_ok(self):
        self.assertEqual(self.report(seen=3, state="direct", events=[self.LEAK])[1], ["warn"])

    def test_leak_is_shown_also_without_current_numbers(self):
        self.assertEqual(self.report(events=[self.LEAK], t=time.time() - 9999)[1], ["fail", "unknown"])
        self.assertEqual(self.report(events=[self.LEAK], state="unknown", code="router_unreachable")[1], ["fail", "unknown"])

    def test_text_says_only_what_was_measured(self):
        t = self.report()[0]["checks"][0]["text"]
        self.assertIn("through the router since", t)
        self.assertIn("Not watched", self.report(gap=[time.time() - 900, time.time() - 840])[0]["checks"][0]["text"])

    def test_text_from_outside_is_never_shown(self):
        o = self.report(state="unknown", code="<b>evil</b>", events=[{**self.LEAK, "kind": "<i>x</i>"}])[0]
        self.assertNotIn("<", json.dumps(o))


class Certificate(Base):
    def warning(self, names):
        text = "notAfter=x\nX509v3 Subject Alternative Name: \n    " + names
        with mock.patch.object(self.m, "cert_info", return_value=(time.time() + 9e6, text, "AA")), \
                mock.patch.object(self.m, "wanted_sans", return_value=["IP:10.20.30.1", "DNS:gg.home"]):
            self.m.check_cert()
        return self.m.TLS_WARN

    def test_only_whole_entries_count(self):
        self.assertEqual(self.warning("IP Address:10.20.30.1, DNS:gg.home"), "")
        w = self.warning("IP Address:10.20.30.10, DNS:gg.home.arpa")
        self.assertIn("10.20.30.1", w)
        self.assertIn("gg.home", w)


class Device(Base):
    def report(self, **kw):
        d = tempfile.mkdtemp()
        self.m.DEVICE_F = d + "/status.json"
        r = {"t": time.time(), "version": "0.4.0", "rules_ok": True, "why": "", "tor": True, "bootstrap": 100, "address": "10.20.30.5"}
        r.update(kw)
        open(self.m.DEVICE_F, "w").write(json.dumps(r))
        s = self.m.device_status()
        return s, {c["id"]: c["state"] for c in s["checks"]}

    def test_not_installed(self):
        self.m.DEVICE_F = "/nonexistent/x/status.json"
        self.assertIsNone(self.m.device_status())

    def test_gateway_that_does_not_start_is_shown(self):
        self.m.DEVICE_F = tempfile.mkdtemp() + "/status.json"
        self.assertEqual([c["state"] for c in self.m.device_status()["checks"]], ["unknown", "unknown", "info"])

    def test_good_report_never_claims_the_computer_is_covered(self):
        s, c = self.report()
        self.assertEqual(c, {"rules": "ok", "tor": "ok", "path": "info"})
        self.assertEqual(s["address"], "10.20.30.5")

    def test_device_status_never_green_when_old(self):
        for kw in ({"t": time.time() - 61}, {"t": time.time() + 600}, {"t": "x"}, {"bootstrap": None}, {"address": "x; y"}):
            self.assertNotIn("ok", self.report(**kw)[1].values(), kw)

    def test_each_fault_is_red_or_amber_on_its_own_line(self):
        self.assertEqual(self.report(rules_ok=False, why="forwarding is on")[1]["rules"], "fail")
        self.assertEqual(self.report(rules_ok="true")[1]["rules"], "fail")
        self.assertEqual(self.report(tor=False, bootstrap=0)[1], {"rules": "ok", "tor": "fail", "path": "info"})
        self.assertEqual(self.report(bootstrap=40)[1]["tor"], "warn")

    def test_script_gets_the_gateway_address(self):
        self.report()
        self.assertIn("$DefaultGateway = '10.20.30.5'", self.m.device_script())
        self.m.DEVICE_F = "/nonexistent/x/status.json"
        self.assertIn("$DefaultGateway = '__GG_DEVICE_GATEWAY__'", self.m.device_script())


class Probe(Base):
    """Owner requirement: bounded, never overlapping, never leaving circuits behind."""

    class TorStub:
        def __init__(self, states):
            self.states, self.sent = list(states), []

        def cmd(self, line):
            self.sent.append(line)
            if line == "EXTENDCIRCUIT 0":
                return ["EXTENDED 42"]
            if line == "GETINFO circuit-status":
                st = self.states.pop(0) if len(self.states) > 1 else self.states[0]
                return ["circuit-status=", f"42 {st} PURPOSE=GENERAL"]
            return ["OK"]

    def run_probe(self, states):
        self.m.LINK = stub = self.TorStub(states)
        clock = [1000.0]
        with mock.patch.object(self.m.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)), \
                mock.patch.object(self.m.time, "time", lambda: clock[0]):
            try:
                return stub, self.m.circuit_probe(), None
            except self.m.GGError as e:
                return stub, None, e

    def test_built_closes_its_circuit(self):
        stub, secs, err = self.run_probe(["LAUNCHED", "EXTENDED", "BUILT"])
        self.assertIsNone(err)
        self.assertEqual(stub.sent.count("EXTENDCIRCUIT 0"), 1)
        self.assertEqual(stub.sent[-1], "CLOSECIRCUIT 42")

    def test_never_built_is_bounded_and_still_closes(self):
        stub, secs, err = self.run_probe(["LAUNCHED"])
        self.assertIsNotNone(err)
        self.assertLessEqual(stub.sent.count("GETINFO circuit-status"), self.m.PROBE_TIMEOUT + 1)
        self.assertEqual(stub.sent[-1], "CLOSECIRCUIT 42")

    def test_failed_circuit_stops_early(self):
        stub, secs, err = self.run_probe(["LAUNCHED", "FAILED"])
        self.assertIsNotNone(err)
        self.assertEqual(stub.sent.count("GETINFO circuit-status"), 2)

    def test_tick_does_not_probe_twice_within_interval(self):
        self.m.SNAP = {"t": time.time(), "reachable": True, "progress": 100, "newest_circuit": None}
        with mock.patch.object(self.m, "circuit_probe", return_value=1.0) as cp:
            self.m.probe_tick()
            self.m.probe_tick()
        self.assertEqual(cp.call_count, 1)

    def test_recent_circuit_built_by_tor_counts_without_probe(self):
        self.m.SNAP = {"t": time.time(), "reachable": True, "progress": 100, "newest_circuit": time.time() - 30}
        with mock.patch.object(self.m, "circuit_probe") as cp:
            self.m.probe_tick()
        cp.assert_not_called()
        self.assertEqual(self.m.PROBE["how"], "built by Tor")

    def test_old_circuit_built_by_tor_does_not_count(self):
        self.m.SNAP = {"t": time.time(), "reachable": True, "progress": 100,
                       "newest_circuit": time.time() - self.m.PROBE_EVERY - 60}
        with mock.patch.object(self.m, "circuit_probe", side_effect=self.m.GGError("no circuit")) as cp:
            self.m.probe_tick()
        self.assertEqual(cp.call_count, 2)                  # one second try, then it counts as ONE failed test
        self.assertEqual(self.m.PROBE["fails"], 1)
        self.assertIn("second try", self.m.PROBE["error"])

    def tick(self, results):
        self.m.SNAP = {"t": time.time(), "reachable": True, "progress": 100, "newest_circuit": None}
        with mock.patch.object(self.m, "circuit_probe", side_effect=results) as cp:
            self.m.probe_tick()
        return cp.call_count

    def test_second_try_works_and_is_named(self):
        self.assertEqual(self.tick([self.m.GGError("failed"), 1.0]), 2)
        self.assertEqual((self.m.PROBE["fails"], self.m.PROBE["how"]), (0, "test circuit, second try"))

    def test_551_gets_no_second_try(self):
        self.assertEqual(self.tick([self.m.TorReply("Tor: 551 Couldn't start circuit")]), 1)
        self.assertEqual(self.m.PROBE["fails"], 1)


class Launcher(Base):
    def test_launcher_flags_equal_dashboard_flags(self):
        import re as _re
        ps1 = open(os.path.join(os.path.dirname(self.m.__file__), "static", "GhostGate-Chrome.ps1"), encoding="utf-8").read()
        body = ps1[ps1.index("function Get-Flags"):]
        body = body[:body.index(")\n}")]
        items = _re.findall(r"^\s*(\"[^\n]*\"|'[^\n]*'),?\s*$", body, _re.M)
        got = [i[1:-1].replace("`\"", '"').replace("${Gw}", "{gw}").replace("$Gw", "{gw}").replace("$P", "{port}")
               for i in items]
        self.assertEqual(got, self.m.CHROME_FLAGS)

    def test_download_has_server_and_icon_filled_in(self):
        txt = self.m.launcher_script()
        self.assertIn("$DefaultGateway = '10.20.30.10'", txt)
        self.assertNotIn("__GG_ICON__", txt)
        self.assertIn("\r\n", txt)


class Bridge(Base):
    ROUTE = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
             "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\n"
             "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n")

    def test_own_bridge_from_proc_route(self):
        with mock.patch("builtins.open", mock.mock_open(read_data=self.ROUTE)):
            gw, net = self.m.own_bridge()
        self.assertEqual(str(gw), "172.18.0.1")  # guard:allow (synthetic test address)
        self.assertEqual(str(net), "172.18.0.0/16")  # guard:allow (synthetic test address)

    def test_no_route_file_means_no_detection(self):
        with mock.patch("builtins.open", side_effect=OSError("no proc")):
            self.assertIsNone(self.m.own_bridge())

    def test_client_from_docker_network_is_refused_even_if_allowed(self):
        import ipaddress as _ip
        self.m.BRIDGE = (_ip.ip_address("172.18.0.1"), _ip.ip_network("172.18.0.0/16"))  # guard:allow (synthetic test address)
        srv = mock.Mock(_bridge_note=0, _refused_note=0)
        with mock.patch.object(self.m, "mgmt_networks", return_value=[_ip.ip_network("172.16.0.0/12")]):
            self.assertFalse(self.m.Server.verify_request(srv, None, ("172.18.0.1", 5555)))  # guard:allow (synthetic test address)
            self.assertTrue(self.m.Server.verify_request(srv, None, ("172.20.0.9", 5555)))  # guard:allow (synthetic test address)
            self.assertTrue(self.m.Server.verify_request(srv, None, ("127.0.0.1", 5555)))
        self.assertTrue(any("Docker's own network" in e["msg"] for e in self.m.read_events()))


class BackupNames(Base):
    def test_same_second_backups_get_distinct_names(self):
        with mock.patch.object(self.m.time, "strftime", lambda f, *a: "ghostgate-20260101-000000" + (".json" if f.endswith(".json") else "")):
            names = [self.m.make_backup("t") for _ in range(3)]
        self.assertEqual(len(set(names)), 3)
        self.assertTrue(all(self.m.BACKUP_RE.match(n) for n in names))
        self.assertEqual(len(self.m.list_backups()), 3)


class Status(Base):
    def snap(self, **kw):
        s = {"t": time.time(), "reachable": True, "progress": 100, "network": "up", "summary": "Done",
             "socks_ok": True, "listener": True, "policy": self.m.expected_policy(self.s), "exit_nodes": "",
             "strict": "0", "circuits": 3, "version": "0.4.9", "uptime": 1, "read": 0, "written": 0}
        s.update(kw)
        return s

    def test_ready(self):
        self.m.SNAP = self.snap()
        self.m.PROBE.update(last_ok=time.time() - 10, fails=0, how="test circuit", seconds=1.0)
        st = self.m.build_status(self.s)
        self.assertEqual(st["gateway"]["state"], "ready")
        self.assertFalse([c for c in st["checks"] if c["id"] == "failclosed" and c["state"] != "info"])

    def test_old_snapshot_is_never_green(self):
        self.m.SNAP = self.snap(t=time.time() - 120)
        self.m.PROBE.update(last_ok=time.time() - 10, fails=0)
        st = self.m.build_status(self.s)
        self.assertEqual(st["gateway"]["state"], "unknown")
        self.assertFalse([c for c in st["checks"] if c["state"] == "ok" and c["id"] in ("tor", "circuit", "socks")])

    def test_probe_failures_amber_then_red(self):
        self.m.SNAP = self.snap()
        self.m.PROBE.update(last_ok=time.time() - 100, fails=1, error="x")
        self.assertEqual(self.m.build_status(self.s)["gateway"]["state"], "degraded")
        self.m.PROBE.update(fails=2)
        self.assertEqual(self.m.build_status(self.s)["gateway"]["state"], "down")

    def test_policy_drift_is_red(self):
        self.m.SNAP = self.snap(policy=["accept 0.0.0.0/0"])
        self.m.PROBE.update(last_ok=time.time(), fails=0)
        self.assertEqual(self.m.build_status(self.s)["gateway"]["state"], "down")

    def e2e(self):
        return next(c for c in self.m.build_status(self.s)["checks"] if c["id"] == "e2e")

    def test_failed_exit_test_is_recorded_and_shown(self):
        self.m.SNAP = self.snap()
        self.m.update_state(last_test={"t": self.m.now_iso(), "is_tor": True, "ip": "192.0.2.1",
                                       "country": "us", "country_name": "United States", "seconds": 1.0})
        self.assertEqual(self.e2e()["state"], "ok")
        time.sleep(1.1)
        with mock.patch.object(self.m, "tor_https_get", side_effect=self.m.GGError("Tor could not reach x: TTL expired")):
            with self.assertRaises(self.m.GGError):
                self.m.exit_test()
        lf = self.m.load_state()["last_test_fail"]
        self.assertIn("TTL expired", lf["error"])
        c = self.e2e()
        self.assertEqual(c["state"], "fail")
        self.assertIn("FAILED", c["text"])
        self.assertIn("TTL expired", c["text"])
        self.assertIn("Exit test FAILED", open(self.m.EVENTS_F).read())
        self.assertFalse(self.m.EXIT_LOCK.locked())

    def test_success_after_failure_is_green_again(self):
        self.m.SNAP = self.snap()
        self.m.update_state(last_test_fail={"t": "2026-01-01T00:00:00+00:00", "error": "old"})
        self.m.update_state(last_test={"t": self.m.now_iso(), "is_tor": True, "ip": "192.0.2.1",
                                       "country": "us", "country_name": "United States", "seconds": 1.0})
        self.assertEqual(self.e2e()["state"], "ok")

    def test_unexpected_error_is_recorded(self):
        with mock.patch.object(self.m, "tor_https_get", side_effect=ValueError("boom")):
            with self.assertRaises(self.m.GGError):
                self.m.exit_test()
        self.assertIn("boom", self.m.load_state()["last_test_fail"]["error"])

    def test_not_ready_reason_names_the_check(self):
        self.m.SNAP = self.snap()
        self.m.PROBE.update(last_ok=time.time() - 100, fails=1, error="the test circuit failed")
        r = self.m.not_ready_reason(self.m.build_status(self.s))
        self.assertIn("Tor connectivity verified", r)
        self.assertIn("the test circuit failed", r)
        self.assertNotIn("SOCKS5", r)

    def test_parse_circuits(self):
        c = self.m.parse_circuits(["circuit-status=", "7 BUILT $A~a,$B~b PURPOSE=GENERAL TIME_CREATED=2026-11-25T06:00:00.123456",
                                   "8 LAUNCHED PURPOSE=GENERAL"])
        self.assertEqual(c[0][0:2], ("7", "BUILT"))
        self.assertIsNotNone(c[0][2])
        self.assertEqual(c[1][1], "LAUNCHED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
