#!/usr/bin/env python3
"""GhostGate dashboard - Python standard library only.

Talks to Tor only through:
  /run/ggctl/control.sock  Tor control (cookie auth), one persistent connection
  Tor SOCKS on the internal ghostgate-ctl network (proxy self-check + the on-request exit test)
It never logs requests and never asks Tor about streams (destinations).

  python3 -I /app/app.py                    run the dashboard (HTTPS only)
  python3 -I /app/app.py set-passphrase     set / reset the admin passphrase (signs everyone out)
  python3 -I /app/app.py new-certificate    make a new self-signed dashboard certificate (deliberate, never automatic)
"""
import base64
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# --- paths and settings from the environment (set by the compose file) ---
APP_DIR = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(APP_DIR, "VERSION")) as _f:
    VERSION = _f.read().strip()
CTL_SOCK = "/run/ggctl/control.sock"
CTL_COOKIE = "/run/ggctl/control.cookie"
CONFIG_DIR = "/config"
BACKUP_DIR = "/backups"
SETTINGS_F = CONFIG_DIR + "/settings.json"
TORCONF_F = CONFIG_DIR + "/tor-settings.conf"
EVENTS_F = CONFIG_DIR + "/events.jsonl"
STATE_F = CONFIG_DIR + "/state.json"
AUTH_F = CONFIG_DIR + "/auth.json"            # passphrase hash - never in settings, backups or exports
SESSIONS_F = CONFIG_DIR + "/sessions.json"    # who is signed in (hashes only) - never in backups or rollback copies
TLS_DIR = CONFIG_DIR + "/tls"                 # generated certificate - never in backups
BACKUP_RE = re.compile(r"^ghostgate-\d{8}-\d{6}(-\d{1,2})?\.json\Z", re.ASCII)
SCHEMA = 1                                    # settings.json format version this build reads and writes


def env(k, d=""):
    return os.environ.get(k, d).strip()


BIND_IP = env("GG_BIND_IP")
SOCKS_PORT = int(env("GG_SOCKS_PORT", "9050"))
WEB_PORT = int(env("GG_WEB_PORT", "8097"))
BACKUP_DIR_DISPLAY = env("GG_BACKUP_DIR_DISPLAY", BACKUP_DIR)
EXTRA_HOSTS = [h.strip().lower() for h in env("GG_WEB_HOSTNAMES").split(",") if h.strip()]
TOR_CTL_IP = env("GG_CTL_TOR_IP")
WEB_CTL_IP = env("GG_CTL_WEB_IP")
TLS_CERT = env("GG_TLS_CERT")                 # optional admin-supplied certificate + key (PEM)
TLS_KEY = env("GG_TLS_KEY")
STARTED = time.time()
LOCK = threading.RLock()                      # files + settings; always taken BEFORE the Tor link lock

# timings (seconds)
MONITOR_EVERY = 15
STATUS_STALE = 60          # status snapshot older than this = unknown, never green
PROBE_EVERY = 120          # at most one active circuit probe per this many seconds
PROBE_TIMEOUT = 30
CIRCUIT_FRESH = 240        # a circuit built within this time counts as verified connectivity (one test round with its
                           # second try fits in it)
E2E_STALE = 24 * 3600      # end-to-end test older than this is shown as old
SESSION_IDLE = 8 * 3600      # signed out after this long without doing anything (the page reading the status is not "doing")
SESSION_MAX = 12 * 3600
HTTP_TIMEOUT = 15
HTTP_SLOTS = 16
READ_LIMIT = 20            # seconds to receive a whole request (TLS handshake, headers or body)
MAX_BODY = 256 * 1024

COUNTRIES = {
    "us": "United States", "ca": "Canada", "gb": "United Kingdom", "ie": "Ireland",
    "de": "Germany", "nl": "Netherlands", "fr": "France", "ch": "Switzerland",
    "at": "Austria", "be": "Belgium", "lu": "Luxembourg", "se": "Sweden",
    "no": "Norway", "fi": "Finland", "dk": "Denmark", "is": "Iceland",
    "pl": "Poland", "cz": "Czechia", "ro": "Romania", "bg": "Bulgaria",
    "hu": "Hungary", "es": "Spain", "pt": "Portugal", "it": "Italy",
    "gr": "Greece", "ee": "Estonia", "lv": "Latvia", "lt": "Lithuania",
    "md": "Moldova", "ua": "Ukraine", "rs": "Serbia", "hr": "Croatia",
    "si": "Slovenia", "sk": "Slovakia", "jp": "Japan", "sg": "Singapore",
    "hk": "Hong Kong", "kr": "South Korea", "tw": "Taiwan", "in": "India",
    "au": "Australia", "nz": "New Zealand", "br": "Brazil", "ar": "Argentina",
    "cl": "Chile", "mx": "Mexico", "za": "South Africa", "il": "Israel",
    "tr": "Turkey", "ae": "United Arab Emirates",
}


# A problem that is safe to show to the person as it is.
class GGError(Exception):
    pass


class TorReply(GGError):
    """Tor answered with an error code (the control connection itself is fine)."""


# ---------------------------------------------------------------- storage
def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def write_atomic(path, text, mode=0o644):
    """Write to a temp file, fsync, then rename: readers see the old or the new file, never half."""
    tmp = path + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        os.fchmod(fd, mode)                       # also when a stale .tmp already existed
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def read_raw(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


_ev_count = 0


def event(msg, level="info"):
    """Append to the event log. Never raises (a full disk must not kill a loop)."""
    global _ev_count
    print(f"[{level}] {msg}", flush=True)
    try:
        line = json.dumps({"t": now_iso(), "level": level, "msg": msg})
        with LOCK:
            with open(EVENTS_F, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            _ev_count += 1
            if _ev_count % 50 == 0:
                with open(EVENTS_F, encoding="utf-8") as f:
                    lines = f.readlines()
                if len(lines) > 1000:
                    write_atomic(EVENTS_F, "".join(lines[-1000:]))
    except Exception as e:
        print(f"[error] could not write event log: {e}", flush=True)


def read_events(n=200):
    try:
        with open(EVENTS_F, encoding="utf-8") as f:
            lines = f.readlines()[-n:]
    except FileNotFoundError:
        return []
    out = []
    for l in reversed(lines):
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


def load_state():
    try:
        st = read_json(STATE_F, {})
        return st if isinstance(st, dict) else {}
    except (ValueError, OSError):
        return {}


def save_state(st):
    with LOCK:
        write_atomic(STATE_F, json.dumps(st, indent=2))


def update_state(**kv):
    with LOCK:
        st = load_state()
        st.update(kv)
        save_state(st)


# --------------------------------------------------------------- settings
DEFAULT_BACKUP = {"schedule": "daily", "time": "03:30", "weekday": 6, "keep": 14}
MIN_KEEP = 3


DROPPED = []                  # proxy entries from an older file that Tor never allowed (reported once)
# The ranges the proxy may be opened to. The start-up script of the Tor container has the same rule.
TOR_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]  # guard:allow (RFC 1918 ranges)


# Safety: the proxy and the dashboard can't be opened to everyone or to public addresses.
# Proven: unit_test.py test_refuses_open_and_public, test_proxy_range_follows_tor_rule,
# test_dashboard_range_is_home_only
def parse_cidrs(items, what, tor_rule=False):
    if isinstance(items, str):
        items = items.replace("\n", ",").split(",")
    if not isinstance(items, list):
        raise GGError(f"{what}: expected a list of networks")
    out = []
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        try:
            net = ipaddress.ip_network(it, strict=False)
        except ValueError:
            raise GGError(f"{what}: '{it}' is not a valid address or network")
        if net.version != 4:
            raise GGError(f"{what}: only IPv4 networks are supported for now")
        if net.prefixlen == 0:
            raise GGError(f"{what}: 0.0.0.0/0 would open it to everyone")
        if not net.is_private or (tor_rule and not any(net.subnet_of(t) for t in TOR_PRIVATE)):
            raise GGError(f"{what}: {net} is not a private (home) network"
                          + (" - use addresses in 10.x, 172.16-31.x or 192.168.x" if tor_rule else ""))
        if str(net) not in out:
            out.append(str(net))
    if not out:
        raise GGError(f"{what}: at least one network is required")
    return out


MAX_EXCLUDE = 50


def parse_exclude(v):
    """0.3.5: exit address blocks Tor must never use as the exit (ExcludeExitNodes). Public IPv4 only, /8 to /32.
    Normalised (192.0.2.7/24 -> 192.0.2.0/24, a bare address -> /32), duplicates removed, order kept."""
    if isinstance(v, str):
        v = v.replace("\n", ",").split(",")
    if not isinstance(v, list):
        raise GGError("Excluded exits: expected a list")
    out = []
    for raw in v:
        txt = str(raw).strip()
        if not txt:
            continue
        try:
            n = ipaddress.ip_network(txt, strict=False)
        except ValueError:
            raise GGError(f"Excluded exits: '{txt[:40]}' is not an IPv4 address or network (e.g. 203.0.113.0/24)")
        if n.version != 4:
            raise GGError(f"Excluded exits: '{txt[:40]}' - only IPv4 is supported (Tor matches exits by IPv4)")
        if n.prefixlen < 8:
            raise GGError(f"Excluded exits: '{n}' is too wide (smallest allowed is /8)")
        if not n.is_global:
            raise GGError(f"Excluded exits: '{n}' is not a public address - Tor exits always are")
        if str(n) not in out:
            out.append(str(n))
    if len(out) > MAX_EXCLUDE:
        raise GGError(f"Excluded exits: at most {MAX_EXCLUDE} entries")
    return out


def validate_settings(s, strict=True):
    """strict=False when READING a saved file or backup: values an older version allowed are adjusted instead
    of refused (a 0.2.0 file with keep=1 must not end up in recovery mode)."""
    if not isinstance(s, dict):
        raise GGError("settings must be an object")
    out = {"version": SCHEMA}
    allowed = s.get("allowed_cidrs", [])
    if not strict and isinstance(allowed, list):
        kept = []
        for c in allowed:
            try:
                parse_cidrs([c], "Proxy clients", tor_rule=True)
                kept.append(c)
            except GGError:
                if str(c) not in DROPPED:
                    DROPPED.append(str(c))
        allowed = kept or allowed           # nothing usable left: let parse_cidrs explain why
    out["allowed_cidrs"] = parse_cidrs(allowed, "Proxy clients", tor_rule=True)
    # The same home ranges as the proxy for a new edit. A saved file with another private range (169.254.x, allowed up to
    # 0.3.5) still opens: refusing it would lock the owner out of the dashboard.
    out["mgmt_cidrs"] = parse_cidrs(s.get("mgmt_cidrs", []), "Dashboard access", tor_rule=strict)
    ex = s.get("exit_countries", [])
    if isinstance(ex, str):
        ex = ex.split(",")
    if not isinstance(ex, list):
        raise GGError("Exit countries: expected a list")
    countries = []
    for c in ex:
        c = str(c).strip().lower()
        if not c:
            continue
        if c not in COUNTRIES:
            raise GGError(f"Exit country '{c}' is not in the supported list")
        if c not in countries:
            countries.append(c)
    out["exit_countries"] = countries
    out["exclude_exits"] = parse_exclude(s.get("exclude_exits", []))
    bk = s.get("backup") or {}
    if not isinstance(bk, dict):
        raise GGError("Backup settings: expected an object")
    b = dict(DEFAULT_BACKUP)
    b.update(bk)
    if b["schedule"] not in ("off", "daily", "weekly"):
        raise GGError("Backup schedule must be off, daily or weekly")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(b["time"])):
        raise GGError("Backup time must be HH:MM (24h)")
    try:
        b["weekday"] = int(b["weekday"])
        b["keep"] = int(b["keep"])
    except (TypeError, ValueError):
        raise GGError("Backup weekday/keep must be numbers")
    if not 0 <= b["weekday"] <= 6:
        raise GGError("Backup weekday must be 0 (Mon) to 6 (Sun)")
    if not strict and 1 <= b["keep"] < MIN_KEEP:
        b["keep"] = MIN_KEEP
    if not MIN_KEEP <= b["keep"] <= 365:
        raise GGError(f"Backups to keep must be {MIN_KEEP}-365")
    out["backup"] = {k: b[k] for k in ("schedule", "time", "weekday", "keep")}
    return out


# Safety: settings or a backup from a newer version are refused, not half understood.
# Proven: unit_test.py test_newer_version_enters_recovery, test_newer_backup_refused
def check_schema(obj, what="Settings"):
    v = obj.get("version", 1) if isinstance(obj, dict) else None
    if not isinstance(v, int) or v < 1:
        raise GGError(f"{what} have no valid format version")
    if v > SCHEMA:
        raise GGError(f"{what} were written by a newer GhostGate (format {v}; this version reads {SCHEMA}). "
                      "Update GhostGate or restore an older backup.")


def parse_settings_file():
    """Read + check settings.json. Raises GGError with a plain reason when it is unusable."""
    try:
        raw = read_raw(SETTINGS_F)
    except OSError as e:
        raise GGError(f"settings.json cannot be read ({e.strerror or e})")
    if raw is None:
        raise GGError("settings.json is missing")
    try:
        obj = json.loads(raw)
    except ValueError:
        raise GGError("settings.json is damaged (not valid JSON)")
    check_schema(obj)
    return validate_settings(obj, strict=False)


# Recovery mode: settings.json is unusable. Tor keeps running on its last configuration, nothing is
# rewritten, and the dashboard only offers explicit recovery choices (login still required).
RECOVERY = None


# Safety: an unusable settings file is moved aside, never deleted, and Tor keeps its last settings.
# Proven: unit_test.py test_corrupt_file_enters_recovery_and_keeps_it
def enter_recovery(reason):
    global RECOVERY
    with LOCK:
        if RECOVERY:
            return
        kept = None
        if os.path.exists(SETTINGS_F):
            kept = "settings.json.damaged-" + time.strftime("%Y%m%d-%H%M%S")
            try:
                os.replace(SETTINGS_F, os.path.join(CONFIG_DIR, kept))
            except OSError:
                kept = "settings.json (could not be moved)"
        RECOVERY = {"reason": reason, "kept_as": kept, "since": now_iso()}
    event(f"RECOVERY MODE: {reason}. Tor keeps its last working configuration; choose a recovery option "
          f"in the dashboard." + (f" The damaged file was kept as {kept}." if kept else ""), "error")


def current_settings():
    """Saved settings, or None in recovery mode (entered here if the file became unusable)."""
    if RECOVERY:
        return None
    try:
        return parse_settings_file()
    except GGError as e:
        enter_recovery(str(e))
        return None


def env_mgmt_networks():
    try:
        return [ipaddress.ip_network(c) for c in parse_cidrs(env("GG_MGMT_CIDRS"), "GG_MGMT_CIDRS")]
    except GGError:
        return []                 # invalid or empty: nobody (main() logs why)


def mgmt_networks():
    s = current_settings()
    if s:
        return [ipaddress.ip_network(c) for c in s["mgmt_cidrs"]]
    return env_mgmt_networks()       # recovery mode: only the .env management range


# Settings made from the .env values: first start, or chosen by hand in recovery mode.
def env_settings():
    allowed = env("GG_ALLOWED_CIDRS")
    return validate_settings({"allowed_cidrs": allowed, "mgmt_cidrs": env("GG_MGMT_CIDRS"),
                              "exit_countries": env("GG_EXIT_COUNTRIES"), "backup": DEFAULT_BACKUP})


def render_torconf(s):
    """The Tor entrypoint copies only GhostGate lines from this file and appends its own fixed rules.
    The fixed rules are written here too so that an older GhostGate (rollback) reading this file stays closed."""
    lines = ["# Written by the GhostGate dashboard - change settings in the web UI, not here."]
    lines += [f"SocksPolicy accept {c}" for c in s["allowed_cidrs"]]
    lines += ["SocksPolicy " + p for p in fixed_policy()]
    if s["exit_countries"]:
        lines.append("ExitNodes " + ",".join("{%s}" % c for c in s["exit_countries"]))
        lines.append("StrictNodes 1")
    if s.get("exclude_exits"):
        lines.append("ExcludeExitNodes " + ",".join(s["exclude_exits"]))
    return "\n".join(lines) + "\n"


# Safety: these lines come last, so whatever is not allowed above them is refused.
# Proven (the order): unit_test.py test_torconf_closed_even_for_older_versions
def fixed_policy():
    """Must match fixed_policy() in entrypoint.sh (checked by tests/stack)."""
    p = ["accept 127.0.0.1"]
    if WEB_CTL_IP:
        p.append(f"accept {WEB_CTL_IP}/32")
    return p + ["reject *4", "reject6 *6"]


def expected_policy(s):
    return [f"accept {c}" for c in s["allowed_cidrs"]] + fixed_policy()


# --- what Tor should run, and what it really runs ---
def want_conf(s):
    """The live Tor settings that saved settings `s` mean, in the shape live_conf() returns."""
    exits = ",".join("{%s}" % c for c in s["exit_countries"])
    return {"policy": expected_policy(s), "exit_nodes": exits.lower(), "strict": "1" if exits else "0",
            "exclude": ",".join(s.get("exclude_exits", []))}


GETCONF_LINE = "GETCONF SocksPolicy ExitNodes StrictNodes ExcludeExitNodes"


def conf_from_getconf(conf):
    return {"policy": [v for k, v in conf if k == "SocksPolicy" and v],
            "exit_nodes": (next((v for k, v in conf if k == "ExitNodes"), None) or "").lower(),
            "strict": next((v for k, v in conf if k == "StrictNodes"), None) or "0",
            "exclude": (next((v for k, v in conf if k == "ExcludeExitNodes"), None) or "").lower()}


def live_conf():
    """What Tor actually runs now (raises when Tor cannot be asked)."""
    return conf_from_getconf(kv(LINK.cmd(GETCONF_LINE)))


# The one command that changes Tor's live settings.
def setconf_from(c):
    parts = [f'SocksPolicy="{p}"' for p in c["policy"]] or ["SocksPolicy"]   # bare key = back to Tor default
    parts.append(f'ExitNodes="{c["exit_nodes"]}"' if c["exit_nodes"] else "ExitNodes")
    parts.append(f'StrictNodes={c["strict"]}')
    parts.append(f'ExcludeExitNodes="{c["exclude"]}"' if c.get("exclude") else "ExcludeExitNodes")
    return "SETCONF " + " ".join(parts)


def setconf_line(s):
    return setconf_from(want_conf(s))


# Set when GhostGate could not confirm what Tor runs after a failed change (cleared by the monitor once Tor's live
# settings are read back equal to the saved ones). Shown on Status; the gateway is never "ready" meanwhile.
UNCERTAIN = None


def mark_uncertain(detail):
    global UNCERTAIN
    UNCERTAIN = {"since": now_iso(), "detail": detail}
    event(f"Tor's live settings are UNCONFIRMED: {detail}. GhostGate re-checks every {MONITOR_EVERY} s and puts "
          "Tor back on the saved settings as soon as it can.", "error")


def push_and_verify(target):
    """SETCONF `target` (a live_conf-shaped dict) and read it back. True only when Tor confirms it."""
    try:
        LINK.cmd(setconf_from(target))
        return live_conf() == target
    except Exception:
        return False


def write_settings_files(s):
    # tor-settings.conf first, settings.json (the source of truth) last: if the disk fills up in between, the
    # truth is still the old settings and the monitor keeps Tor's live config on them
    write_atomic(TORCONF_F, render_torconf(s))
    write_atomic(SETTINGS_F, json.dumps(s, indent=2))


# Puts a file back as it was. None means there was no file.
def restore_raw(path, text):
    if text is None:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    else:
        write_atomic(path, text)


# Safety: "nothing was changed" is only said after checking the files and asking Tor.
# Proven: unit_test.py test_lost_reply_after_tor_applied_is_undone_and_confirmed,
# test_failed_undo_reports_unconfirmed_state
def apply_settings(new, reason):
    """Validate, write, push live to Tor and read it back. Returns (settings, warning or None).

    A change is one transaction: both files + Tor's live config (SocksPolicy, ExitNodes, StrictNodes), confirmed by
    reading Tor back. If any step fails, the files go back AND Tor is put back on what it ran before - also confirmed
    by reading it back. Only a confirmed undo is reported as "nothing was changed"; otherwise the state is reported
    as unconfirmed (the monitor keeps trying). New circuits (NEWNYM) are a separate step after the change is final:
    failing to get them does not undo a change Tor already runs."""
    global UNCERTAIN
    new = validate_settings(new)
    warning = None
    with LOCK:
        old = None if RECOVERY else current_settings()
        old_raw = {p: read_raw(p) for p in (SETTINGS_F, TORCONF_F)}
        try:
            before = live_conf()                    # what Tor really runs = the undo target
        except Exception as e:
            raise GGError(f"Tor cannot be reached ({e}). Nothing was changed.")
        sent = False
        try:
            write_settings_files(new)
            sent = True                             # from here Tor may have the new config, even if the reply is lost
            LINK.cmd(setconf_line(new))
            got = live_conf()
            if got != want_conf(new):
                raise GGError("Tor reports different live settings than requested")
        except Exception as e:
            for p in (SETTINGS_F, TORCONF_F):
                try:
                    restore_raw(p, old_raw[p])
                except Exception as e2:
                    event(f"Could not put back {os.path.basename(p)} ({e2}) - check free disk space", "error")
            differs = []                            # judged by reading back, not by which write raised
            for p in (SETTINGS_F, TORCONF_F):
                try:
                    if read_raw(p) != old_raw[p]:
                        differs.append(p)
                except Exception:
                    differs.append(p)
            tor_ok = push_and_verify(before) if sent else True      # never sent = Tor untouched
            what = ("The settings could not be saved" if not sent else
                    "Tor did not accept the change" if isinstance(e, (GGError, OSError)) else "The change failed")
            tor_txt = ("Tor was not touched" if not sent else
                       "Tor was checked and still runs the previous settings" if tor_ok else
                       "GhostGate could not confirm what Tor runs now")
            if not differs and tor_ok:
                raise GGError(f"{what} ({e}). Nothing was changed: {tor_txt}.")
            if SETTINGS_F in differs:
                mark_uncertain("a settings change failed and settings.json could not be put back")
                raise GGError(f"{what} ({e}). settings.json could not be put back (check free disk space) and may "
                              f"still hold the NEW settings; {tor_txt}. GhostGate applies the saved file to Tor, so "
                              "the new settings may become active. Free disk space, then save the settings you want.")
            if TORCONF_F in differs:
                mark_uncertain("a settings change failed and tor-settings.conf could not be put back")
                raise GGError(f"{what} ({e}). The saved settings are unchanged and {tor_txt}, but tor-settings.conf "
                              "could not be put back (check free disk space). GhostGate rewrites it as soon as it can.")
            mark_uncertain(f"a settings change failed ({e}) and Tor could not be confirmed back on the previous "
                           "settings")
            raise GGError(f"{what} ({e}). The saved settings were put back, but {tor_txt} (see Status). It re-checks "
                          f"every {MONITOR_EVERY} seconds and puts Tor back on the saved settings as soon as Tor "
                          "answers.")
        if UNCERTAIN:                               # this change was confirmed end to end
            UNCERTAIN = None
            event("Tor's live settings confirmed: they match the saved settings again")
        if old is None or old.get("exit_countries") != new["exit_countries"] or \
                old.get("exclude_exits", []) != new["exclude_exits"]:
            try:
                LINK.cmd("SIGNAL NEWNYM")
            except Exception as e:
                warning = (f"Saved and active in Tor, but new circuits could not be requested ({e}). Connections "
                           "that are already open keep their current exit until they close - use Tools → New "
                           "circuits to try again.")
    changes = []
    if old:
        for k, label in (("allowed_cidrs", "proxy clients"), ("mgmt_cidrs", "dashboard access"),
                         ("exit_countries", "exit countries"), ("exclude_exits", "excluded exits"),
                         ("backup", "backup schedule")):
            if old.get(k, [] if k == "exclude_exits" else None) != new[k]:
                v = new[k]
                if k == "exit_countries":
                    v = ",".join(v) or "any country"
                elif k == "exclude_exits":
                    v = ", ".join(v) or "none"
                elif isinstance(v, list):
                    v = ", ".join(v)
                elif isinstance(v, dict):
                    v = f"{v['schedule']} {v['time']}, keep {v['keep']}"
                changes.append(f"{label} -> {v}")
    event(f"Settings changed ({reason}): " + ("; ".join(changes) or "no change"))
    if warning:
        event(warning, "warn")
    return new, warning


# Safety: when settings.json is gone but GhostGate was set up before, it does not start over from .env.
# Proven: unit_test.py test_missing_settings_with_torconf_is_recovery_not_reseed
def init_settings():
    """Startup: first start seeds from .env; an existing install with unusable settings enters recovery."""
    if not os.path.exists(SETTINGS_F):
        if os.path.exists(TORCONF_F):
            global RECOVERY
            kept = sorted(f for f in os.listdir(CONFIG_DIR) if f.startswith("settings.json.damaged-"))
            if kept:                      # set aside earlier (e.g. while running) - point at it again
                RECOVERY = {"reason": f"the settings were set aside as unusable earlier ({kept[-1]})",
                            "kept_as": kept[-1], "since": now_iso()}
                event(f"RECOVERY MODE: settings were set aside earlier as {kept[-1]}. Tor keeps its last working "
                      "configuration; choose a recovery option in the dashboard.", "error")
            else:
                enter_recovery("settings.json is missing although GhostGate was set up before")
            return
        if not env("GG_MGMT_CIDRS"):
            raise SystemExit("GhostGate dashboard: set GG_MGMT_CIDRS in .env to the address of the computer you "
                             "will manage GhostGate from (its address followed by /32), then start again.")
        try:
            s = env_settings()
        except GGError as e:
            raise SystemExit(f"GhostGate dashboard: .env values are not valid: {e}")
        write_settings_files(s)
        event("First start: settings created from .env values")
        return
    try:
        s = parse_settings_file()
    except GGError as e:
        enter_recovery(str(e))
        return
    if DROPPED:
        event("Removed proxy client entries that Tor never allowed (only 10.x, 172.16-31.x and 192.168.x work): "
              + ", ".join(dict.fromkeys(DROPPED)), "warn")
        DROPPED.clear()
    write_settings_files(s)   # re-render tor-settings.conf with this version's format


# ---------------------------------------------------------------- Tor control
# One connection to Tor's control socket. The cookie is a file only the two containers can read.
class TorCtl:
    def __init__(self, timeout=10):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        try:
            self.s.connect(CTL_SOCK)
            with open(CTL_COOKIE, "rb") as f:
                cookie = f.read().hex()
        except OSError as e:
            self.s.close()
            raise GGError("Tor is not running" if isinstance(e, (FileNotFoundError, ConnectionRefusedError))
                          else f"Tor control not reachable: {e.strerror or e}")
        self.f = self.s.makefile("rb")
        self.cmd("AUTHENTICATE " + cookie)

    def cmd(self, line):
        self.s.sendall((line + "\r\n").encode())
        out = []
        while True:
            raw = self.f.readline(65536)
            if not raw:
                raise GGError("Tor closed the control connection")
            l = raw.decode("utf-8", "replace").rstrip("\r\n")
            if len(l) < 4:
                continue
            code, sep, rest = l[:3], l[3], l[4:]
            if sep == "+":
                out.append(rest)
                while True:
                    d = self.f.readline(65536)
                    if not d:
                        raise GGError("Tor closed the control connection")
                    d = d.decode("utf-8", "replace").rstrip("\r\n")
                    if d == ".":
                        break
                    out.append(d[1:] if d.startswith("..") else d)
                continue
            if sep == " ":
                if not code.startswith("2"):
                    raise TorReply(f"Tor: {l}")
                out.append(rest)
                return out
            out.append(rest)

    def close(self):
        try:
            self.s.sendall(b"QUIT\r\n")
        except OSError:
            pass
        self.s.close()


class TorLink:
    """One persistent control connection shared by all threads (GG-10: no reconnect per poll).
    No asynchronous events are subscribed, so replies never interleave."""

    def __init__(self):
        self.lock = threading.Lock()
        self.c = None

    def cmd(self, line):
        with self.lock:
            for attempt in (1, 2):
                try:
                    if self.c is None:
                        self.c = TorCtl()
                    return self.c.cmd(line)
                except TorReply:
                    raise
                except (GGError, OSError) as e:
                    self._drop()
                    if attempt == 2 or line.startswith("SIGNAL HALT"):
                        raise GGError(str(e) if isinstance(e, GGError) else f"Tor control error: {e}")

    def _drop(self):
        if self.c is not None:
            try:
                self.c.s.close()
            except OSError:
                pass
            self.c = None


LINK = TorLink()


def kv(lines):
    out = []
    for l in lines:
        if "=" in l:
            k, v = l.split("=", 1)
            out.append((k, v))
        elif l and l != "OK":
            out.append((l, None))
    return out


def socks_check():
    """SOCKS handshake to Tor over the internal network (the dashboard's own allowed address).
    Proves Tor's SOCKS listener answers; it cannot see Docker's LAN-side port mapping."""
    if not TOR_CTL_IP:
        return False, "GG_CTL_TOR_IP not set"
    try:
        s = socket.create_connection((TOR_CTL_IP, SOCKS_PORT), timeout=5)
    except OSError as e:
        return False, f"SOCKS port not reachable ({e.strerror or e})"
    try:
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
    except OSError:
        r = b""
    finally:
        s.close()
    return (True, "answers") if r == b"\x05\x00" else (False, "did not answer the SOCKS handshake")


def parse_circuits(lines):
    """[(id, status, created_epoch or None)] from GETINFO circuit-status."""
    out = []
    for l in lines:
        if l.startswith("circuit-status="):
            l = l[len("circuit-status="):]
        p = l.split()
        if len(p) < 2 or not p[0].isdigit():
            continue
        created = None
        m = re.search(r"TIME_CREATED=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", l)
        if m:
            created = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S") \
                .replace(tzinfo=datetime.timezone.utc).timestamp()
        out.append((p[0], p[1], created))
    return out


def collect_snapshot():
    """Raw facts from Tor (run by the monitor thread only)."""
    snap = {"t": time.time(), "reachable": False}
    try:
        info = dict(kv(LINK.cmd("GETINFO version status/bootstrap-phase status/circuit-established "
                                "network-liveness uptime traffic/read traffic/written net/listeners/socks")))
        circ = parse_circuits(LINK.cmd("GETINFO circuit-status"))
        conf = kv(LINK.cmd(GETCONF_LINE))
    except Exception as e:
        snap["error"] = str(e)
        return snap
    m = re.search(r"PROGRESS=(\d+)", info.get("status/bootstrap-phase", ""))
    summ = re.search(r'SUMMARY="([^"]*)"', info.get("status/bootstrap-phase", ""))
    built = [c for c in circ if c[1] == "BUILT"]
    newest = max((c[2] for c in built if c[2]), default=None)
    ok, txt = socks_check()
    snap.update({
        "reachable": True,
        "version": info.get("version", "").split(" ")[0],
        "progress": int(m.group(1)) if m else 0,
        "summary": summ.group(1) if summ else "",
        "circuit_established": info.get("status/circuit-established") == "1",
        "network": info.get("network-liveness", "?"),
        "uptime": int(info.get("uptime", "0") or 0),
        "circuits": len(built),
        "newest_circuit": newest,
        "read": int(info.get("traffic/read", "0") or 0),
        "written": int(info.get("traffic/written", "0") or 0),
        "listener": f":{SOCKS_PORT}\"" in (info.get("net/listeners/socks", "") + '"'),
        "socks_ok": ok, "socks_text": txt,
        **conf_from_getconf(conf),
    })
    return snap


# The newest facts about Tor and the last circuit test. The loops write them, the status page reads them.
SNAP = {"t": 0, "reachable": False, "error": "starting"}
PROBE = {"last_ok": None, "how": "", "seconds": None, "last_try": 0, "fails": 0, "error": ""}
PROBE_LOCK = threading.Lock()


def circuit_probe():
    """Ask Tor to build one new circuit (no website is contacted), wait for BUILT/FAILED, close it."""
    t0 = time.time()
    r = LINK.cmd("EXTENDCIRCUIT 0")
    m = re.match(r"EXTENDED (\d+)", r[-1] if r else "")
    if not m:
        raise GGError("Tor did not start a test circuit")
    cid = m.group(1)
    try:
        while time.time() - t0 < PROBE_TIMEOUT:
            time.sleep(1)                          # the link lock is NOT held while waiting
            state = next((c[1] for c in parse_circuits(LINK.cmd("GETINFO circuit-status")) if c[0] == cid), None)
            if state == "BUILT":
                return round(time.time() - t0, 1)
            if state in (None, "FAILED", "CLOSED"):
                raise GGError("the test circuit failed")
        raise GGError(f"no circuit within {PROBE_TIMEOUT} s")
    finally:
        try:
            LINK.cmd(f"CLOSECIRCUIT {cid}")
        except Exception:
            pass


# Checks that Tor can still build a circuit. It only tests when Tor has not built one by itself lately.
def probe_tick():
    snap = SNAP
    if not (snap.get("reachable") and snap.get("progress") == 100):
        return
    now = time.time()
    newest = snap.get("newest_circuit")
    if newest and now - newest <= PROBE_EVERY:      # Tor built a circuit on its own recently: verified
        with PROBE_LOCK:
            if not PROBE["last_ok"] or newest > PROBE["last_ok"]:
                PROBE.update(last_ok=newest, how="built by Tor", seconds=None, fails=0, error="")
        return
    if now - PROBE["last_try"] < PROBE_EVERY:
        return
    PROBE["last_try"] = now
    try:
        how = "test circuit"
        try:
            secs = circuit_probe()
        except TorReply:
            raise                                  # Tor refused to start one at all: a second try says nothing new
        except GGError as first:
            # One relay on the way that does not answer is normal for Tor. Try one other path before calling it a problem.
            time.sleep(3)
            try:
                secs, how = circuit_probe(), "test circuit, second try"
            except GGError as second:
                raise GGError(f"{first}; second try: {second}")
        with PROBE_LOCK:
            was = PROBE["fails"]
            PROBE.update(last_ok=time.time(), how=how, seconds=secs, fails=0, error="")
        if was >= 2:
            event(f"Tor can build circuits again (test circuit in {secs} s)")
    except Exception as e:
        with PROBE_LOCK:
            PROBE["fails"] += 1
            PROBE["error"] = str(e)
            n = PROBE["fails"]
        if n == 2:
            event(f"Tor could not build a test circuit twice in a row ({e}) - traffic through GhostGate "
                  "is probably failing", "error")


def ago(sec):
    sec = int(max(0, sec))
    if sec < 90:
        return f"{sec} s ago"
    if sec < 5400:
        return f"{sec // 60} min ago"
    if sec < 172800:
        return f"{sec // 3600} h ago"
    return f"{sec // 86400} days ago"


# Safety: old or missing facts are shown as unknown, never as OK. Proven: unit_test.py
# test_old_snapshot_is_never_green
def build_status(s, now=None):
    """Turn the latest snapshot into checks. Evaluated at read time, so an old snapshot is never green."""
    now = now or time.time()
    snap = SNAP
    age = now - snap.get("t", 0)
    checks = []

    def add(cid, state, title, text):
        checks.append({"id": cid, "state": state, "title": title, "text": text})

    if age > STATUS_STALE:
        add("tor", "unknown", "Tor running", f"Status not updated for {int(age)} s - cannot verify")
    elif not snap.get("reachable"):
        add("tor", "fail", "Tor running",
            f"{snap.get('error', 'unknown error')} - traffic through GhostGate is stopped (no fallback)")
    else:
        p, live = snap["progress"], snap["network"] == "up"
        st = "ok" if p == 100 and live else ("warn" if p < 100 else "fail")
        add("tor", st, "Tor running", f"Bootstrapped {p}%, network {snap['network']}"
            + ("" if p == 100 else f" ({snap.get('summary', '')})"))

    with PROBE_LOCK:
        pr = dict(PROBE)
    if age > STATUS_STALE or not snap.get("reachable"):
        add("circuit", "unknown", "Tor connectivity verified", "Cannot check while Tor status is unavailable")
    elif pr["last_ok"] is None:
        add("circuit", "unknown", "Tor connectivity verified",
            "Not verified yet" + (f" - last try failed: {pr['error']}" if pr["fails"] else ""))
    else:
        a = now - pr["last_ok"]
        how = pr["how"] + (f", {pr['seconds']} s" if pr["seconds"] else "")
        txt = f"Last successful circuit {ago(a)} ({how})"
        if pr["fails"] >= 2 or a > 3 * CIRCUIT_FRESH:
            add("circuit", "fail", "Tor connectivity verified", f"FAILING: {pr['error'] or 'no new circuit'}. {txt}")
        elif pr["fails"] == 1 or a > CIRCUIT_FRESH:
            add("circuit", "warn", "Tor connectivity verified",
                (f"Last test failed ({pr['error']}), retrying. " if pr["fails"] else "Checking again. ") + txt)
        else:
            add("circuit", "ok", "Tor connectivity verified", txt)

    port = f"{BIND_IP}:{SOCKS_PORT}" if BIND_IP else f"port {SOCKS_PORT}"
    if age > STATUS_STALE or not snap.get("reachable"):
        add("socks", "unknown", "SOCKS5 proxy", "Cannot check while Tor status is unavailable")
    elif snap.get("socks_ok") and snap.get("listener"):
        add("socks", "ok", "SOCKS5 proxy", f"Tor's SOCKS port answers (published on {port})")
    else:
        add("socks", "fail", "SOCKS5 proxy", f"Tor's SOCKS port {snap.get('socks_text', 'is not listening')}")

    if not s:
        add("policy", "unknown", "Proxy access limit", "Saved settings unreadable (recovery mode)")
    elif age > STATUS_STALE or not snap.get("reachable"):
        add("policy", "unknown", "Proxy access limit", "Cannot check while Tor status is unavailable")
    elif snap.get("policy") == expected_policy(s):
        add("policy", "ok", "Proxy access limit", "Only " + ", ".join(s["allowed_cidrs"]) + " may use the proxy")
    else:
        add("policy", "fail", "Proxy access limit", "Tor's live policy differs from the saved settings")

    if s and age <= STATUS_STALE and snap.get("reachable"):
        want = ",".join("{%s}" % c for c in s["exit_countries"])
        excl = ",".join(s.get("exclude_exits", []))
        if snap.get("exit_nodes", "").lower() == want and (snap.get("strict") == "1") == bool(want) and \
                snap.get("exclude", "") == excl:
            add("exits", "ok", "Exit countries",
                (", ".join(COUNTRIES[c] for c in s["exit_countries"]) or "Any country")
                + (f" - excluding {', '.join(s['exclude_exits'])}" if excl else ""))
        else:
            add("exits", "fail", "Exit countries", "Tor's live exit setting differs from the saved settings")
    else:
        add("exits", "unknown", "Exit countries", "Cannot check right now")

    stt = load_state()
    lt, lf = stt.get("last_test"), stt.get("last_test_fail")
    def _ts(rec):
        try:
            return datetime.datetime.fromisoformat(rec["t"]).timestamp()
        except (KeyError, ValueError, TypeError):
            return None
    lf_ts, lt_ts = (_ts(lf) if lf else None), (_ts(lt) if lt else None)
    fail_newer = lf_ts is not None and (lt_ts is None or lf_ts > lt_ts)
    if fail_newer:
        fa = ago(now - lf_ts)
        add("e2e", "fail", "Last end-to-end test",
            f"{fa}: FAILED - {lf.get('error', 'unknown error')} (GhostGate's own test path)"
            + (f". Last success: {lt.get('t', '?')}" if lt else ""))
    elif not lt:
        add("e2e", "unknown", "Last end-to-end test", "Not run yet - Tools → Test exit")
    else:
        try:
            ta = now - datetime.datetime.fromisoformat(lt["t"]).timestamp()
        except (KeyError, ValueError, TypeError):
            ta = E2E_STALE + 1
        st = "fail" if not lt.get("is_tor") else ("ok" if ta <= E2E_STALE else "warn")
        add("e2e", st, "Last end-to-end test",
            f"{ago(ta)}: {'reached the internet through Tor' if lt.get('is_tor') else 'NOT through Tor'}"
            f" via {lt.get('country_name', '?')} (GhostGate's own test path)"
            + (" - old, run it again" if st == "warn" else ""))

    if UNCERTAIN:
        add("sync", "warn", "Settings confirmed in Tor",
            f"NOT confirmed since {UNCERTAIN['since']}: {UNCERTAIN['detail']}. GhostGate re-checks every "
            f"{MONITOR_EVERY} s; if this stays, use Restart Tor (Tools).")
    core = [c["state"] for c in checks if c["id"] in ("tor", "circuit", "socks", "policy", "exits", "sync")]
    if age > STATUS_STALE:
        gw = ("unknown", "Status unknown")
    elif "fail" in core:
        gw = ("down", "Gateway unavailable")
    elif any(x != "ok" for x in core):
        gw = ("degraded", "Gateway degraded")
    else:
        gw = ("ready", "Gateway ready")
    checks.append({"id": "failclosed", "state": "info", "title": "Proxy fails closed by design",
                   "text": "If Tor is down, connections through GhostGate fail - they never go out directly."})
    checks.append({"id": "enforcement", "state": "info", "title": "The proxy covers only what uses it",
                   "text": "Only browsers started with the GhostGate settings use the proxy. Other apps and other browser "
                           "windows connect directly, unless that computer was set up for the whole-device gateway."})
    tor = {k: snap.get(k) for k in ("version", "progress", "summary", "network", "uptime", "circuits",
                                    "read", "written")} if snap.get("reachable") else {}
    return {"gateway": {"state": gw[0], "text": gw[1]}, "checks": checks, "tor": tor,
            "updated_age": int(age), "probe": {"last_ok_age": int(now - pr["last_ok"]) if pr["last_ok"] else None,
                                               "fails": pr["fails"]}}


# ---------------------------------------------------- whole-device gateway (optional second container)
DEVICE_F = env("GG_DEVICE_STATUS", "/run/gggw/status.json")
DEVICE_STALE = 60


# Safety: an old, damaged or missing report is never shown as OK. Proven: unit_test.py test_device_status_never_green_when_old
def device_status(now=None):
    """What the gateway container reports about itself, as checks - or None when it is not installed.
    Three separate facts on purpose: none of them proves that a computer really uses the gateway."""
    now = now or time.time()
    try:
        with open(DEVICE_F, encoding="utf-8") as f:
            r = json.loads(f.read(4096))
        age, boot, addr = now - float(r["t"]), int(r["bootstrap"]), str(r["address"])
        rules, tor, why = r["rules_ok"] is True, r["tor"] is True, str(r.get("why", ""))[:100]
        addr = str(ipaddress.IPv4Address(addr)) if addr else ""
    except FileNotFoundError:
        if not os.path.isdir(os.path.dirname(DEVICE_F)):
            return None
        # Installed, but no report at all: it is stopped or refuses to start. Say so, never hide it.
        age, boot, addr, rules, tor, why = DEVICE_STALE + 1, 0, "", False, False, "no report"
    except (OSError, ValueError, KeyError, TypeError):
        age, boot, addr, rules, tor, why = DEVICE_STALE + 1, 0, "", False, False, "unreadable report"
    if not -5 <= age <= DEVICE_STALE:
        t = "No current report from the gateway - computers that use it have no internet until it runs again"
        c = [("rules", "unknown", "Gateway firewall", t), ("tor", "unknown", "Gateway's Tor", t)]
    else:
        c = [("rules", "ok", "Gateway firewall", "Loaded and checked again just now: only Tor can reach the internet") if rules
             else ("rules", "fail", "Gateway firewall", f"NOT as it was loaded ({why}). Restart the gateway container"),
             ("tor", "ok", "Gateway's Tor", "Connected") if tor and boot == 100
             else ("tor", "warn", "Gateway's Tor", f"Still connecting ({boot}%) - computers have no internet until it is done") if tor
             else ("tor", "fail", "Gateway's Tor", "Does not answer - computers that use the gateway have no internet")]
    c.append(("path", "info", "Your computer", "Not checked here. On the computer itself run GhostGate-Device.ps1 -Status"))
    return {"address": addr, "checks": [dict(zip(("id", "state", "title", "text"), x)) for x in c]}


# ---------------------------------------------------- leak watch (optional third container, watch/watch.py)
WATCH_F = env("GG_WATCH_STATUS", "/run/ggwatch/status.json")
WATCH_STALE = 180
WATCH_WHY = {
    "router_unreachable": "The router does not answer.",
    "router_certificate": "The router's certificate is not the expected one.",
    "router_answer": "The router's answer could not be read.",
    "key_refused": "The router refuses the key.",
    "rule_missing": "The counting rule is not on the router.",
    "rule_twice": "The counting rule is on the router twice.",
    "rule_changed": "The counting rule on the router was changed.",
    "rule_order": "Another router rule may take the traffic before the counting rule.",
    "disk": "The leak watch can't save its record. Is the server's disk full?",
}


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))


# Safety: an old, damaged or missing report, and any state this version does not know, is "can't tell", never OK. An event stays
# until somebody pressed "Seen" for it, also while there is no current report. Proven: unit_test.py class LeakWatch
def watch_status(now=None, seen=None):
    """Did the watched computer send anything past Tor? As checks - or None when the watch is not installed."""
    now = now or time.time()
    if not os.path.isdir(os.path.dirname(WATCH_F)):
        return None
    try:
        with open(WATCH_F, encoding="utf-8") as f:
            r = json.loads(f.read(65536))
        t, state, code = float(r["t"]), str(r["state"]), str(r["code"])
        since = float(r["since"]) if r["since"] else None
        gap = [float(x) for x in r["gap"]] if r["gap"] and None not in r["gap"] else None
        events = [{"id": int(e["id"]), "kind": str(e["kind"]), "start": float(e["start"]), "end": float(e["end"]),
                   "packets": int(e.get("packets", 0))} for e in r["events"]]
        dns = r["dns_quiet"] is True
    except (OSError, ValueError, KeyError, TypeError):
        t, state, code, since, gap, events, dns = 0, "unknown", "", None, None, [], False
    if seen is None:
        try:
            seen = int(load_state().get("watch_seen", 0))
        except (ValueError, TypeError):
            seen = 0
    checks = []
    unseen = sorted((e for e in events if e["id"] > seen), key=lambda e: e["id"])
    for e in unseen[:5]:                                # "Seen" only covers what was shown; the rest comes after it
        span = f"Between {_when(e['start'])} and {_when(e['end'])}"
        if e["kind"] == "off":
            checks.append(("warn", "Normal connection used", f"{span} this computer used the internet without the gateway. Either "
                           "GhostGate was off there, or a program went around it."))
        else:
            checks.append(("fail", "Traffic past Tor", f"{span}, {e['packets']} packets went to the internet past Tor. If you switched "
                           "GhostGate off on that computer at that time, this is expected."))
    lost = f" Not watched: {_when(gap[0])} to {_when(gap[1])} (the router reloaded its rules, or the counting rule was wrong)." if gap and now - gap[1] < 7 * 86400 else ""
    if len(unseen) > 5:
        checks.append(("info", "More", f"{len(unseen) - 5} later events show after you mark these as seen."))
    if not -5 <= now - t <= WATCH_STALE:
        checks.append(("unknown", "Leak watch", "Can't tell: no current numbers. Is the ghostgate-watch container running?"))
    elif state == "ok" and since:
        checks.append(("ok", "Leak watch", f"Nothing went past Tor through the router since {_when(since)}." + lost))
    elif state == "direct":
        checks.append(("warn", "Leak watch", "In the last minute the router saw internet traffic from this computer that did not go "
                       "through Tor." + lost))
    elif state == "quiet" and since:
        checks.append(("info", "Leak watch", "No web traffic through the gateway in the last 15 minutes, so this can't prove "
                       f"anything right now. The router saw nothing past Tor since {_when(since)}." + lost))
    else:
        checks.append(("unknown", "Leak watch", "Can't tell. " + WATCH_WHY.get(code, "The report could not be read.")))
    if dns:
        checks.append(("warn", "Name lookups", "The gateway is in use, but nobody asked it for a name in the last hour. Check the "
                       "computer's DNS server: GhostGate-Device.ps1 -Status"))
    new = max([e["id"] for e in unseen[:5]], default=0)
    return {"checks": [dict(zip(("state", "title", "text"), c)) for c in checks], "unseen": new}


# ------------------------------------------------------- exit test over Tor
def _recvn(s, n):
    b = b""
    while len(b) < n:
        chunk = s.recv(n - len(b))
        if not chunk:
            raise GGError("Tor closed the connection")
        b += chunk
    return b


SOCKS_ERR = {1: "general failure", 2: "not allowed", 3: "network unreachable", 4: "host unreachable",
             5: "connection refused", 6: "TTL expired / timeout", 7: "command not supported",
             8: "address type not supported"}


# A small web request through Tor's proxy, with the certificate checked. The answer comes from outside:
# it is cut off at `limit` and the caller checks the content. The name is looked up by Tor, not here.
def tor_https_get(host, path, timeout=45, limit=64 * 1024):
    if not TOR_CTL_IP:
        raise GGError("GG_CTL_TOR_IP not set - exit test unavailable")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((TOR_CTL_IP, SOCKS_PORT))
        s.sendall(b"\x05\x01\x00")
        if _recvn(s, 2) != b"\x05\x00":
            raise GGError("Tor SOCKS refused the dashboard")
        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + (443).to_bytes(2, "big"))
        r = _recvn(s, 4)
        if r[1] != 0:
            raise GGError(f"Tor could not reach {host}: {SOCKS_ERR.get(r[1], r[1])}")
        _recvn(s, {1: 6, 4: 18}.get(r[3], 0) or (_recvn(s, 1)[0] + 2))
        ss = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        ss.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: GhostGate\r\n"
                    "Accept: application/json\r\nConnection: close\r\n\r\n").encode())
        data = b""
        while len(data) <= limit:
            chunk = ss.recv(65536)
            if not chunk:
                break
            data += chunk
        ss.close()
    except OSError as e:
        raise GGError(f"Exit test failed: {e.strerror or e}")
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        out, rest = b"", body
        while rest:
            size_s, _, rest = rest.partition(b"\r\n")
            size = int(size_s.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        body = out
    status = int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else 0
    return status, body


# --- exit analysis and exit test ---
EXIT_LOCK = threading.Lock()
ANALYSIS = {"key": None, "t": 0, "res": None}
ANALYSIS_LOCK = threading.Lock()
ANALYSIS_TTL = 600


def parse_exits(lines):
    """Usable exit relays from Tor's consensus (GETINFO ns/all): [(ipv4, consensus weight)]."""
    out, ip, flags = [], None, ""
    for line in lines:
        p = line.split()
        if not p:
            continue
        if p[0] == "r" and len(p) >= 8:
            ip, flags = p[6], ""
        elif p[0] == "s":
            flags = " " + " ".join(p[1:]) + " "
        elif p[0] == "w" and ip:
            if " Exit " in flags and " BadExit " not in flags and " Running " in flags and " Valid " in flags:
                m = re.search(r"Bandwidth=(\d+)", line)
                out.append((ip, int(m.group(1)) if m else 0))
            ip = None
    return out


def exit_analysis(s, force=False):
    """0.3.5: how the exits GhostGate may use are spread over operators' address blocks (/24), from Tor's own
    consensus - no website is contacted. Shares are by consensus weight: roughly how often Tor picks them."""
    key = (tuple(s["exit_countries"]), tuple(s.get("exclude_exits", [])))
    with ANALYSIS_LOCK:
        if not force and ANALYSIS["key"] == key and time.time() - ANALYSIS["t"] < ANALYSIS_TTL:
            return ANALYSIS["res"]
        exits = parse_exits(LINK.cmd("GETINFO ns/all"))
        if not exits:
            raise GGError("Tor has no consensus yet - try again in a minute")
        cc = {}
        ips = sorted({ip for ip, _ in exits})
        for i in range(0, len(ips), 200):                    # batched: one control command per 200 relays
            q = " ".join(f"ip-to-country/{ip}" for ip in ips[i:i + 200])
            for k, v in kv(LINK.cmd("GETINFO " + q)):
                cc[k.split("/", 1)[-1]] = (v or "").strip()
        sel = [(ip, w) for ip, w in exits if not s["exit_countries"] or cc.get(ip) in s["exit_countries"]]
        nets = [ipaddress.ip_network(n) for n in s.get("exclude_exits", [])]

        def excluded(ip):
            a = ipaddress.ip_address(ip)
            return any(a in n for n in nets)
        total = sum(w for _, w in sel) or 1
        blocks = {}
        for ip, w in sel:
            b = str(ipaddress.ip_network(ip + "/24", strict=False))
            e = blocks.setdefault(b, {"block": b, "relays": 0, "weight": 0, "excluded": True})
            e["relays"] += 1
            e["excluded"] = e["excluded"] and excluded(ip)   # only when every exit in the block is excluded
            e["weight"] += w
        top = sorted(blocks.values(), key=lambda e: -e["weight"])[:10]
        for e in top:
            e["share"] = round(100 * e.pop("weight") / total, 1)
        left = [(ip, w) for ip, w in sel if not excluded(ip)]
        left_total = sum(w for _, w in left) or 1
        left_blocks = {}
        for ip, w in left:
            b = ip.rsplit(".", 1)[0]
            left_blocks[b] = left_blocks.get(b, 0) + w
        biggest_left = max(left_blocks.values(), default=0)
        res = {"t": now_iso(), "relays": len(sel), "relays_left": len(left),
               "excluded_share": round(100 * (total - sum(w for _, w in left)) / total, 1) if sel else 0,
               "biggest_left_share": round(100 * biggest_left / left_total, 1) if left else 0,
               "top": top, "countries": s["exit_countries"]}
        ANALYSIS.update(key=key, t=time.time(), res=res)
        return res


# Only when the person asks for it: the one time GhostGate itself contacts a website. Both results are kept.
def exit_test():
    if not EXIT_LOCK.acquire(blocking=False):
        raise GGError("A test is already running")
    try:
        t0 = time.time()
        try:
            status, body = tor_https_get("check.torproject.org", "/api/ip")
            if status != 200:
                raise GGError(f"check.torproject.org answered HTTP {status}")
            try:
                j = json.loads(body.decode())
                ip = str(ipaddress.ip_address(str(j.get("IP", ""))))   # GG-12: never pass anything else to Tor
            except (ValueError, AttributeError):
                raise GGError("check.torproject.org sent an unexpected answer")
        except Exception as e:
            # a failed test is recorded too, so Status and Events say what went wrong and when
            err = str(e) if isinstance(e, GGError) else f"Exit test failed: {e}"
            update_state(last_test_fail={"t": now_iso(), "error": err, "seconds": round(time.time() - t0, 1)})
            event(f"Exit test FAILED after {round(time.time() - t0, 1)}s: {err}", "error")
            raise GGError(err)
        cc = ""
        try:
            cc = dict(kv(LINK.cmd(f"GETINFO ip-to-country/{ip}"))).get(f"ip-to-country/{ip}", "")
        except Exception:
            pass
        res = {"t": now_iso(), "is_tor": bool(j.get("IsTor")), "ip": ip, "country": cc,
               "country_name": COUNTRIES.get(cc, cc.upper() or "unknown"), "seconds": round(time.time() - t0, 1)}
        update_state(last_test=res)
        event(f"Exit test: IsTor={res['is_tor']}, exit {ip} ({res['country_name']}), {res['seconds']}s",
              "info" if res["is_tor"] else "error")
        return res
    finally:
        EXIT_LOCK.release()


# ------------------------------------------------------------------ backups
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def backup_payload(s, reason):
    return {"ghostgate_backup": 1, "app_version": VERSION, "created": now_iso(), "reason": reason,
            "contains": "dashboard settings only (no passphrase, no certificate, no Tor state, no browsing data)",
            "settings": s, "sha256": hashlib.sha256(canonical(s).encode()).hexdigest()}


# Writes a backup, reads it back to check it, then removes the oldest ones.
# Safety: the passphrase is never in a backup. Proven: unit_test.py test_backup_has_no_auth
def make_backup(reason, s=None):
    s = s or current_settings()
    if not s:
        raise GGError("No usable settings to back up (recovery mode)")
    name = time.strftime("ghostgate-%Y%m%d-%H%M%S.json")
    path = os.path.join(BACKUP_DIR, name)
    with LOCK:
        n = 1
        while os.path.exists(path) and n < 100:      # same second: add -1, -2, ...
            name = time.strftime("ghostgate-%Y%m%d-%H%M%S") + f"-{n}.json"
            path = os.path.join(BACKUP_DIR, name)
            n += 1
        write_atomic(path, json.dumps(backup_payload(s, reason), indent=2), 0o640)
        validate_backup(read_json(path, None))  # read back + verify
        pruned = prune_backups(s["backup"]["keep"])
    event(f"Backup OK ({reason}): {name}" + (f", removed {pruned} old" if pruned else ""))
    return name


# A backup can be an uploaded file, so it is untrusted: checksum, version and every value are checked.
# The checksum finds damage. It does not prove who made the file.
def validate_backup(obj):
    if not isinstance(obj, dict) or obj.get("ghostgate_backup") != 1 or not isinstance(obj.get("settings"), dict):
        raise GGError("Not a GhostGate backup file")
    if hashlib.sha256(canonical(obj["settings"]).encode()).hexdigest() != obj.get("sha256"):
        raise GGError("Backup checksum does not match - the file is damaged")
    check_schema(obj["settings"], "These settings")
    return validate_settings(obj["settings"], strict=False)


def list_backups():
    out = []
    for n in sorted(os.listdir(BACKUP_DIR), reverse=True):
        if BACKUP_RE.match(n):
            p = os.path.join(BACKUP_DIR, n)
            why = ""
            try:
                validate_backup(read_json(p, None))
            except (GGError, ValueError, OSError) as e:
                why = str(e) if isinstance(e, GGError) else "damaged"
            out.append({"name": n, "size": os.path.getsize(p), "valid": not why, "problem": why,
                        "time": datetime.datetime.fromtimestamp(os.path.getmtime(p)).astimezone()
                        .isoformat(timespec="seconds")})
    return out


# Safety: only files named like a GhostGate backup are removed, and at least MIN_KEEP are kept.
# Proven (the minimum): unit_test.py test_prune_keeps_minimum
def prune_backups(keep):
    keep = max(MIN_KEEP, keep)
    names = sorted((n for n in os.listdir(BACKUP_DIR) if BACKUP_RE.match(n)), reverse=True)
    for n in names[keep:]:
        os.remove(os.path.join(BACKUP_DIR, n))
    return max(0, len(names) - keep)


# --------------------------------------------------------- background loops
LOOP_SEEN = {}


def scheduler_tick(now=None):
    """GG-05: a day counts as done only after a backup succeeded; failures retry every 10 min."""
    s = current_settings()
    if not s or s["backup"]["schedule"] == "off":
        return
    b = s["backup"]
    now = now or datetime.datetime.now()
    hh, mm = map(int, b["time"].split(":"))
    due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if (b["schedule"] == "weekly" and now.weekday() != b["weekday"]) or now < due:
        return
    st = load_state()
    key = due.strftime("%Y-%m-%d")
    if st.get("last_scheduled") == key:
        return
    if st.get("last_scheduled_try_key") == key and time.time() - st.get("last_scheduled_try", 0) < 600:
        return
    update_state(last_scheduled_try=time.time(), last_scheduled_try_key=key)
    try:
        make_backup("scheduled", s)
    except Exception as e:
        event(f"Scheduled backup FAILED: {e} - retrying in 10 minutes", "error")
        return
    update_state(last_scheduled=key)


def scheduler_loop():
    last_cert = time.time()
    while True:
        time.sleep(30)
        LOOP_SEEN["scheduler"] = time.time()
        try:
            scheduler_tick()
        except Exception as e:
            event(f"Backup scheduler error: {e}", "error")
        if time.time() - last_cert > 6 * 3600:          # certificate expiry is re-checked every 6 h
            last_cert = time.time()
            try:
                check_cert()
            except Exception as e:
                event(f"Certificate check error: {e}", "error")


def watchdog_loop():
    """A stalled background loop makes the dashboard exit so Docker restarts it (healthz alone restarts nothing).
    10 minutes, so a slow or wedged Tor (which queues the loops) does not cause restart loops."""
    while True:
        time.sleep(60)
        stalled = [k for k, t in LOOP_SEEN.items() if time.time() - t > 600]
        if stalled:
            event(f"Background task(s) {', '.join(stalled)} stalled for 10 minutes - restarting the dashboard", "error")
            os._exit(1)


_last_ready = None


def ensure_torconf(s):
    """tor-settings.conf (what Tor loads on its next start) must match the saved settings. True when it does."""
    text = render_torconf(s)
    try:
        if read_raw(TORCONF_F) == text:
            return True
        write_atomic(TORCONF_F, text)
        event("Rewrote tor-settings.conf to match the saved settings", "warn")
        return True
    except Exception:
        return False


# Proven: unit_test.py test_drift_is_reapplied_and_confirmed, test_unconfirmed_clears_only_after_read_back
def reconcile():
    """Secondary safety net (the apply transaction is the first): saved settings are the truth; if Tor's live
    config differs, push them and read back. Clears UNCERTAIN only after a confirmed read-back."""
    global UNCERTAIN
    with LOCK:
        s = current_settings()              # re-read under the lock: an apply may have just been undone
        if not s:
            return
        want = want_conf(s)
        files_ok = ensure_torconf(s)
        if live_conf() == want:
            if UNCERTAIN and files_ok:
                UNCERTAIN = None
                event("Tor's live settings confirmed: they match the saved settings again")
            return
        if push_and_verify(want):
            if files_ok:
                UNCERTAIN = None
            event("Re-applied saved settings to Tor (live config differed) and confirmed them", "warn")
        elif not UNCERTAIN:
            mark_uncertain("Tor's live config differs from the saved settings and re-applying them could not be "
                           "confirmed")


def not_ready_reason(bs):
    """Name the core checks that keep the gateway from 'ready', so the event log says why (0.3.4)."""
    bad = [f"{c['title']} ({c['state']}: {c['text']})" for c in bs.get("checks", [])
           if c["id"] in ("tor", "circuit", "socks", "policy", "exits", "sync") and c["state"] != "ok"]
    return "; ".join(bad) if bad else bs.get("gateway", {}).get("text", "see Status")


# Every MONITOR_EVERY seconds: read Tor, put it back on the saved settings if needed, log ready / not ready.
def monitor_loop():
    global SNAP, _last_ready
    while True:
        LOOP_SEEN["monitor"] = time.time()
        try:
            snap = collect_snapshot()
            SNAP = snap
            s = current_settings()
            # saved settings are the truth; push them if Tor's live config drifted (never in recovery mode)
            if s and snap.get("reachable"):
                seen = {k: snap.get(k) for k in ("policy", "exit_nodes", "strict", "exclude")}
                if seen != want_conf(s) or UNCERTAIN:
                    reconcile()
            bs = build_status(s)
            ready = bs["gateway"]["state"] == "ready"
            warming = time.time() - STARTED < 120          # first probe needs a moment after start
            if ready != _last_ready and not (warming and not ready):
                if _last_ready is not None or not ready:
                    event("Gateway ready" if ready else "Gateway NOT ready: " + not_ready_reason(bs),
                          "info" if ready else "error")
                _last_ready = ready
        except Exception as e:
            event(f"Monitor error: {e}", "error")
        time.sleep(MONITOR_EVERY)


def probe_loop():
    time.sleep(5)
    while True:
        LOOP_SEEN["probe"] = time.time()
        try:
            probe_tick()
        except Exception as e:
            event(f"Circuit probe error: {e}", "error")
        time.sleep(10)


# ------------------------------------------------------------------- auth
# One admin passphrase (scrypt) in /config/auth.json, set or reset only from the server:
#   docker exec -it ghostgate-web passphrase
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
SCRYPT_SLOT = threading.BoundedSemaphore(1)
COOKIE = "__Host-gg_session"
SESSIONS = {}                 # sha256(token) -> {"created", "seen", "epoch"}
SESS_LOCK = threading.Lock()
FAILS = {}                    # ip -> [timestamps of attempts not (yet) proven correct]
FAIL_ALL = []
RL_LOCK = threading.Lock()    # never held during scrypt
BLOCK_NOTED = {}


# Safety: only a slow salted hash is stored. Proven: unit_test.py test_hash_roundtrip_and_tamper
def hash_pass(pw, salt=None):
    salt = salt or os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=SCRYPT["p"],
                       dklen=32, maxmem=64 * 1024 * 1024)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${SCRYPT['n'].bit_length() - 1}${SCRYPT['r']}${SCRYPT['p']}${b(salt)}${b(h)}"


def check_pass(pw, stored):
    try:
        alg, ln, r, p, salt, h = stored.split("$")
        if alg != "scrypt":
            return False
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=2 ** int(ln), r=int(r), p=int(p),
                             dklen=32, maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(got, base64.b64decode(h))
    except Exception:
        return False


# Safety: no passphrase or a damaged file means locked, never open. Proven: unit_test.py
# test_corrupt_auth_is_locked
def load_auth():
    """{'hash','epoch'} or None when no (usable) passphrase is set - then the dashboard stays locked."""
    try:
        a = read_json(AUTH_F, None)
    except (ValueError, OSError):
        return None
    if isinstance(a, dict) and isinstance(a.get("hash"), str) and a["hash"].startswith("scrypt$") \
            and isinstance(a.get("epoch"), (int, str)) and a["epoch"] != "":
        return a
    return None


# Safety: every new passphrase gets a new epoch, which ends all sessions.
# Proven: unit_test.py test_reset_after_deleting_auth_does_not_revive_sessions
def cli_set_passphrase():
    if not sys.stdin.isatty():
        raise SystemExit("Run it interactively: docker exec -it ghostgate-web passphrase")
    pw = getpass.getpass("New GhostGate admin passphrase (12+ characters): ")
    if not 12 <= len(pw) <= 256:
        raise SystemExit("Not changed: use 12 to 256 characters (a few random words work well).")
    if getpass.getpass("Repeat it: ") != pw:
        raise SystemExit("Not changed: the two entries differ.")
    write_atomic(AUTH_F, json.dumps({"hash": hash_pass(pw), "epoch": secrets.token_hex(8),
                                     "changed": now_iso()}), 0o600)
    try:
        os.remove(SESSIONS_F)
    except OSError:
        pass
    event("Admin passphrase set from the server - all dashboard sessions were signed out", "warn")
    print("Done. Open the dashboard and sign in.")


def rate_limited(ip, now):
    """Seconds to wait, or 0. 5 failures/5 min per address, 20/5 min overall. Call with RL_LOCK held."""
    lst = [t for t in FAILS.get(ip, []) if now - t < 300]
    if lst:
        FAILS[ip] = lst
    else:
        FAILS.pop(ip, None)
    FAIL_ALL[:] = [t for t in FAIL_ALL if now - t < 300]
    if len(lst) >= 5:
        return int(300 - (now - lst[-5])) + 1
    if len(FAIL_ALL) >= 20:
        return int(60 - min(60, now - FAIL_ALL[-1])) + 1
    return 0


# Safety: slows down guessing, also with many requests at once.
# Proven: unit_test.py test_parallel_attempts_cannot_pass_the_limit
def login_attempt(ip, now):
    """Check the limit and record the attempt as a failure BEFORE hashing, atomically, so parallel requests
    cannot slip past the limit. Returns seconds to wait (0 = go ahead)."""
    with RL_LOCK:
        wait = rate_limited(ip, now)
        if not wait:
            FAILS.setdefault(ip, []).append(now)
            FAIL_ALL.append(now)
        return wait


def login_succeeded(ip, now):
    with RL_LOCK:
        FAILS.pop(ip, None)
        try:
            FAIL_ALL.remove(now)
        except ValueError:
            pass


# The session this cookie belongs to, or None.
# Safety: sessions end when idle, after SESSION_MAX, and on a new passphrase. Proven: unit_test.py
# test_session_idle_absolute_epoch
def session_get(token, now=None, touch=True):
    """touch=False: only look (the page reads the status by itself), so it does not count as activity."""
    now = now or time.time()
    a = load_auth()
    if not token or not a:
        return None
    key = hashlib.sha256(token.encode()).hexdigest()
    with SESS_LOCK:
        se = SESSIONS.get(key)
        if not se:
            return None
        if se["epoch"] != a["epoch"] or now - se["seen"] > SESSION_IDLE or now - se["created"] > SESSION_MAX:
            SESSIONS.pop(key, None)
            sessions_save()
            return None
        if touch:
            se["seen"] = now
            if now - se.get("saved", 0) > 300:      # at most one write every 5 minutes
                sessions_save(now)
        return key


# Call with SESS_LOCK held. A failed write only means: sign in again after the next restart.
def sessions_save(now=None):
    now = now or time.time()
    for v in SESSIONS.values():
        v["saved"] = now
    try:
        write_atomic(SESSIONS_F, json.dumps({k: {f: v[f] for f in ("created", "seen", "epoch")}
                                             for k, v in SESSIONS.items()}), 0o600)
    except OSError:
        pass


# At start: people who were signed in stay signed in. Safety: ended, old-passphrase, future-dated or damaged entries are
# dropped. Proven: unit_test.py test_sessions_survive_restart_but_never_revive
def sessions_load(now=None):
    now = now or time.time()
    a = load_auth()
    try:
        raw = read_json(SESSIONS_F, {})
    except (ValueError, OSError):
        raw = {}
    with SESS_LOCK:
        SESSIONS.clear()
        for k, v in (raw.items() if isinstance(raw, dict) and a else ()):
            try:
                c, s = float(v["created"]), float(v["seen"])
                if re.fullmatch(r"[0-9a-f]{64}", k) and v["epoch"] == a["epoch"] and c <= s <= now + 60 \
                        and now - s <= SESSION_IDLE and now - c <= SESSION_MAX and len(SESSIONS) < 10:
                    SESSIONS[k] = {"created": c, "seen": s, "epoch": v["epoch"], "saved": now}
            except (KeyError, TypeError, ValueError):
                continue


# Seconds until this session ends if nothing is done, and whether staying signed in can still make it longer.
def session_left(key, now=None):
    now = now or time.time()
    with SESS_LOCK:
        se = SESSIONS.get(key)
        if not se:
            return {"left": 0, "extend": False}
        idle, most = se["seen"] + SESSION_IDLE - now, se["created"] + SESSION_MAX - now
        return {"left": int(max(0, min(idle, most))), "extend": most > idle}


# At most 10 sessions. Only the hash of the token is kept.
def session_new(epoch, now=None):
    now = now or time.time()
    token = secrets.token_urlsafe(32)  # guard:allow (random session token, not a stored secret)
    with SESS_LOCK:
        for k in [k for k, v in SESSIONS.items() if now - v["seen"] > SESSION_IDLE or now - v["created"] > SESSION_MAX]:
            SESSIONS.pop(k)
        while len(SESSIONS) >= 10:
            SESSIONS.pop(min(SESSIONS, key=lambda k: SESSIONS[k]["created"]))
        SESSIONS[hashlib.sha256(token.encode()).hexdigest()] = {"created": now, "seen": now,
                                                                 "epoch": epoch}
        sessions_save(now)
    return token


# -------------------------------------------------------------------- TLS
def cert_info(path):
    """(not_after_epoch, sans_text, sha256 fingerprint) using the openssl CLI."""
    out = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-enddate", "-fingerprint", "-sha256",
                          "-ext", "subjectAltName"], capture_output=True, text=True, timeout=10)
    if out.returncode:
        raise GGError(out.stderr.strip() or "not a certificate")
    end = re.search(r"notAfter=(.+)", out.stdout).group(1).strip()
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", out.stdout).group(1)
    exp = datetime.datetime.strptime(end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    return exp.timestamp(), out.stdout, fp


# The addresses and names the certificate must cover.
def wanted_sans():
    sans = [f"IP:{BIND_IP}"] if BIND_IP else []
    for h in EXTRA_HOSTS:
        h = re.sub(r":\d+$", "", h)
        try:
            ipaddress.ip_address(h)
            sans.append(f"IP:{h}")
        except ValueError:
            if re.fullmatch(r"[a-z0-9.-]+", h):
                sans.append(f"DNS:{h}")
    return list(dict.fromkeys(sans))


TLS_FP = ""
TLS_WARN = ""


# Makes the key and certificate in .tmp files first, then puts both in place.
def make_cert(cert, key):
    sans = ",".join(wanted_sans()) or "IP:127.0.0.1"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "825", "-subj", "/CN=GhostGate dashboard",
                        "-addext", f"subjectAltName={sans}", "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth",
                        "-keyout", key + ".tmp", "-out", cert + ".tmp"], capture_output=True, text=True, timeout=60,
                       umask=0o077, env={"PATH": "/usr/local/bin:/usr/bin:/bin"})      # nobody else can read the key, not even briefly
    if r.returncode:
        raise SystemExit(f"GhostGate dashboard: could not create a certificate: {r.stderr.strip()}")
    os.chmod(key + ".tmp", 0o600)
    os.replace(key + ".tmp", key)
    os.replace(cert + ".tmp", cert)
    return sans


def ensure_tls():
    """Admin-supplied cert, or GhostGate's own self-signed one, made ONCE on first start (a single leaf, never
    a CA). A complete one is never replaced automatically - a surprise new certificate would teach clicking through
    warnings. Expiry or an address change is reported; the owner deliberately makes a new one with
    docker exec ghostgate-web new-certificate."""
    global TLS_FP, TLS_WARN
    if TLS_CERT or TLS_KEY:
        if not (os.access(TLS_CERT, os.R_OK) and os.access(TLS_KEY, os.R_OK)):
            raise SystemExit("GhostGate dashboard: GG_TLS_CERT / GG_TLS_KEY are set but not readable - refusing to "
                             "start (there is no plain-HTTP fallback).")
        cert, key = TLS_CERT, TLS_KEY
    else:
        os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
        os.chmod(TLS_DIR, 0o700)
        cert, key = TLS_DIR + "/cert.pem", TLS_DIR + "/key.pem"
        if not (os.path.exists(cert) and os.path.exists(key)):
            sans = make_cert(cert, key)
            _, _, TLS_FP = cert_info(cert)
            event(f"Dashboard certificate created for {sans}. Trust it once on your PC (see README) after checking "
                  f"this SHA-256 fingerprint: {TLS_FP}", "warn")
        os.chmod(key, 0o600)
    try:
        _, _, TLS_FP = cert_info(cert)
    except Exception as e:
        raise SystemExit(f"GhostGate dashboard: the certificate cannot be read ({e}) - refusing to start.")
    TLS_PATH[0] = cert
    check_cert()
    return cert, key


TLS_PATH = [""]


# Warns once when the certificate is about to expire or does not cover an address. Changes nothing.
def check_cert():
    global TLS_WARN
    exp, text, _ = cert_info(TLS_PATH[0])
    days = int((exp - time.time()) // 86400)
    warn = ""
    # whole entries, so 192.0.2.10 in the certificate does not count for 192.0.2.1
    have = {x.strip() for line in text.splitlines() for x in line.split(",")}
    missing = [x for x in wanted_sans() if x.replace("IP:", "IP Address:") not in have]
    if days < 30:
        warn = f"The dashboard certificate expires in {days} days."
    elif missing:
        warn = "The dashboard certificate does not cover " + ", ".join(missing) + "."
    if warn and not (TLS_CERT or TLS_KEY):
        warn += " Make a new one with: docker exec ghostgate-web new-certificate (then trust it again)."
    if warn and warn != TLS_WARN:
        event(warn, "warn")
    TLS_WARN = warn


def cli_new_certificate():
    if TLS_CERT or TLS_KEY:
        raise SystemExit("GG_TLS_CERT/GG_TLS_KEY are set - replace those files instead.")
    os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
    os.chmod(TLS_DIR, 0o700)
    sans = make_cert(TLS_DIR + "/cert.pem", TLS_DIR + "/key.pem")
    _, _, fp = cert_info(TLS_DIR + "/cert.pem")
    event(f"New dashboard certificate made from the server for {sans} - fingerprint {fp}", "warn")
    print(f"New certificate for {sans}")
    print(f"SHA-256 fingerprint: {fp}")
    print("Restart the dashboard (docker restart ghostgate-web), then trust the new certificate on your PC.")


# --------------------------------------------------------------------- HTTP
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
    "/static/logo.svg": ("logo.svg", "image/svg+xml"),
    "/static/fonts/montserrat-latin.woff2": ("fonts/montserrat-latin.woff2", "font/woff2"),
    "/static/fonts/playfair-display-latin.woff2": ("fonts/playfair-display-latin.woff2", "font/woff2"),
    "/static/fonts/playfair-display-italic-latin.woff2": ("fonts/playfair-display-italic-latin.woff2", "font/woff2"),
}
STATIC_TAG = hashlib.sha256(VERSION.encode()).hexdigest()[:16]


# The tested Chrome settings (every flag matters - see README). The launcher script carries the same list;
# tests/unit_test.py checks that both stay identical.
CHROME_FLAGS = ['--proxy-server="socks5://{gw}:{port}"', '--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE {gw}"',
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
                "--disable-features=MediaRouter", "--disable-background-mode", "--no-first-run",
                "--no-default-browser-check"]


# --- the Chrome shortcut and launcher shown under Tools ---
def chrome_shortcut():
    return (r'"C:\Program Files\Google\Chrome\Application\chrome.exe" '
            r'--user-data-dir="%LOCALAPPDATA%\GhostGate\Chrome" '
            + " ".join(f.format(gw=BIND_IP, port=SOCKS_PORT) for f in CHROME_FLAGS))


def launcher_script():
    """The Windows launcher with this server's address and the GhostGate icon filled in."""
    with open(os.path.join(APP_DIR, "static", "GhostGate-Chrome.ps1"), encoding="utf-8") as f:
        text = f.read()
    with open(os.path.join(APP_DIR, "static", "ghostgate.ico"), "rb") as f:
        icon = base64.b64encode(f.read()).decode()
    return (text.replace("__GG_GATEWAY__", BIND_IP).replace("__GG_PORT__", str(SOCKS_PORT))
            .replace("__GG_ICON__", icon)).replace("\r\n", "\n").replace("\n", "\r\n")


def device_script():
    """The Windows script for the whole-device gateway, with its address filled in when a gateway runs here."""
    with open(os.path.join(APP_DIR, "static", "GhostGate-Device.ps1"), encoding="utf-8") as f:
        text = f.read()
    gw = (device_status() or {}).get("address", "")
    return text.replace("__GG_DEVICE_GATEWAY__", gw or "__GG_DEVICE_GATEWAY__") \
        .replace("\r\n", "\n").replace("\n", "\r\n")


# One browser connection. Everything a request carries is untrusted.
class Handler(BaseHTTPRequestHandler):
    server_version = "GhostGate"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = HTTP_TIMEOUT

    def log_message(self, *a):  # no access logs - by design
        pass

    # -- helpers
    def send(self, code, body, ctype="application/json", extra=None, cache="no-store"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        if code >= 400 and self.command == "POST":
            # close after an error (an unread body must not become the next request) - but first read a
            # normal-sized unread body, or the close turns into a TCP reset that can swallow this answer
            self.close_connection = True
            cl = (self.headers.get("Content-Length") or "").strip()
            if not self._body_done and cl.isdigit() and int(cl) <= 64 * 1024:
                self._body_done = True
                self.server.reading[self.client_address] = (time.time(), self.connection)
                try:
                    self.rfile.read(int(cl))
                except OSError:
                    pass
                finally:
                    self.server.reading.pop(self.client_address, None)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                         "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; "
                         "base-uri 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def client_ip(self):
        return ipaddress.ip_address(self.client_address[0])

    # Safety: the address must be inside Dashboard access, and the Host name one of ours, so a website that
    # points its own name at this server gets nothing. Proven (Host): http_test.py check A-4
    def allowed(self):
        ip = self.client_ip()
        if not any(ip in n for n in mgmt_networks()):
            return False
        host = (self.headers.get("Host") or "").lower()
        hosts = {f"{BIND_IP}:{WEB_PORT}".lower(), BIND_IP.lower()} | set(EXTRA_HOSTS) \
            | {f"{h}:{WEB_PORT}" for h in EXTRA_HOSTS if ":" not in h}
        return host in hosts

    def token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    # Safety: scripts can't read the cookie and other sites can't send it. Proven (the flags): http_test.py check L-2
    def cookie(self, token, clear=False):
        if clear:
            return {"Set-Cookie": f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"}
        return {"Set-Cookie": f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={SESSION_MAX}"}

    def handle_one_request(self):
        self._body_done = False
        self.server.reading[self.client_address] = (time.time(), self.connection)
        try:
            super().handle_one_request()
        finally:
            self.server.reading.pop(self.client_address, None)

    def parse_request(self):
        ok = super().parse_request()                     # request line + headers are in
        self.server.reading.pop(self.client_address, None)
        if not ok:
            return ok
        # Safety: a body whose length isn't clear, or that nobody reads, would be taken for the next request on this
        # connection. Proven: http_test.py checks B-1 to B-4
        lengths = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") is not None or len(lengths) > 1:
            self._body_done = True
            self.close_connection = True
            self.send(400, {"error": "bad request"})
            return False
        if self.command != "POST" and lengths and lengths[0].strip() != "0":
            self.close_connection = True
        return True

    # Safety: the size is limited before anything is read. Proven: http_test.py check R-11
    def body_json(self):
        cl = self.headers.get("Content-Length")
        self._body_done = True
        if cl is None:
            return {}
        if not re.fullmatch(r"\d{1,9}", cl.strip()):
            raise GGError("Bad Content-Length")
        n = int(cl)
        if n > MAX_BODY:
            raise GGError("Request too large")
        self.server.reading[self.client_address] = (time.time(), self.connection)
        try:
            raw = self.rfile.read(n) if n else b"{}"
        finally:
            self.server.reading.pop(self.client_address, None)
        if len(raw) != n:
            raise GGError("Request body incomplete")
        try:
            data = json.loads(raw.decode() or "{}")
        except (ValueError, UnicodeDecodeError):
            raise GGError("Bad JSON")
        if not isinstance(data, dict):
            raise GGError("Expected a JSON object")
        return data

    def auth_state(self, touch=True):
        if not load_auth():
            return "setup_required"
        return "ok" if session_get(self.token(), touch=touch) else "login"

    # -- GET
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        try:
            if u.path == "/healthz" and self.client_address[0] == "127.0.0.1":
                stale = [k for k, t in LOOP_SEEN.items() if time.time() - t > 120]
                return self.send(503 if stale else 200, "stale" if stale else "ok", "text/plain")
            if not self.allowed():
                return self.send(403, "GhostGate: not allowed from this address or host name", "text/plain")
            if u.path in STATIC:
                f, ct = STATIC[u.path]
                etag = f'"{STATIC_TAG}"'
                cache = "max-age=86400" if "fonts" in f else "no-cache"
                if self.headers.get("If-None-Match") == etag:
                    return self.send(304, b"", ct, {"ETag": etag}, cache)
                with open(os.path.join(APP_DIR, "static", f), "rb") as fh:
                    return self.send(200, fh.read(), ct, {"ETag": etag}, cache)
            if u.path == "/api/auth":
                return self.send(200, {"state": self.auth_state(touch=False), "version": VERSION})
            if not u.path.startswith("/api/"):
                return self.send(404, {"error": "not found"})
            # The page reads the status by itself every few seconds: that is not activity (decided here, by address)
            if self.auth_state(touch=u.path != "/api/status") != "ok":
                return self.send(401, {"error": "sign in required", "state": self.auth_state(touch=False)})
            return self.get_api(u)
        except GGError as e:
            return self.send(400, {"error": str(e)})
        except OSError:
            self.close_connection = True
        except Exception as e:
            event(f"Dashboard error on GET {u.path}: {e}", "error")
            return self.send(500, {"error": "internal error - see Events"})

    # GET routes, signed in only (do_GET checked it). In recovery mode only status, events and recovery answer.
    def get_api(self, u):
        if u.path == "/api/status":
            s = current_settings()
            st = build_status(s)
            st.update({"version": VERSION, "service_uptime": int(time.time() - STARTED), "recovery": RECOVERY,
                       "proxy": {"ip": BIND_IP, "port": SOCKS_PORT}, "last_test": load_state().get("last_test"),
                       "settings": s, "cert_fingerprint": TLS_FP, "cert_warning": TLS_WARN, "device": device_status(), "watch": watch_status(),
                       "session": session_left(hashlib.sha256(self.token().encode()).hexdigest())})
            return self.send(200, st)
        if u.path == "/api/events":
            n = parse_qs(u.query).get("n", ["100"])[0]
            return self.send(200, read_events(1000 if n == "all" else 100))
        if u.path == "/api/recovery":
            if not RECOVERY:
                return self.send(409, {"error": "not in recovery mode"})
            try:
                es, err = env_settings(), ""
            except GGError as e:
                es, err = None, str(e)
            return self.send(200, {"recovery": RECOVERY, "backups": list_backups(), "env_settings": es,
                                   "env_error": err, "your_ip": str(self.client_ip())})
        if u.path == "/api/recovery/damaged":
            kept = (RECOVERY or {}).get("kept_as") or ""
            p = os.path.join(CONFIG_DIR, kept)
            if not kept.startswith("settings.json.damaged-") or not os.path.isfile(p):
                return self.send(404, {"error": "no damaged file kept"})
            with open(p, "rb") as fh:
                return self.send(200, fh.read(), "application/octet-stream",
                                 {"Content-Disposition": f'attachment; filename="{kept}.txt"'})
        if RECOVERY:
            return self.send(409, {"error": "Recovery mode - choose a recovery option first", "recovery": RECOVERY})
        if u.path == "/api/settings":
            s = current_settings()
            warn = []
            if s and any(ipaddress.ip_network(m).prefixlen < 32 and ipaddress.ip_network(m).overlaps(
                    ipaddress.ip_network(a)) for m in s["mgmt_cidrs"] for a in s["allowed_cidrs"]):
                warn.append("Dashboard access overlaps the proxy range: every proxy client can also reach the "
                            "sign-in page. Consider limiting it to your own computer's address (/32).")
            return self.send(200, {"settings": s, "countries": COUNTRIES, "your_ip": str(self.client_ip()),
                                   "warnings": warn})
        if u.path == "/api/exit-analysis":
            s = current_settings()
            if not s:
                raise GGError("Saved settings unreadable")
            return self.send(200, exit_analysis(s, force=parse_qs(u.query).get("fresh") == ["1"]))
        if u.path == "/api/chrome":
            try:
                sha = hashlib.sha256(launcher_script().encode("utf-8")).hexdigest().upper()
            except OSError:
                sha = None            # launcher files missing from the image: the manual shortcut still works
            return self.send(200, {"shortcut": chrome_shortcut(), "proxy": f"socks5://{BIND_IP}:{SOCKS_PORT}",
                                   "gateway": BIND_IP, "port": SOCKS_PORT, "launcher_sha256": sha})
        if u.path == "/api/device-script":
            return self.send(200, device_script().encode("utf-8"), "application/octet-stream",
                             {"Content-Disposition": 'attachment; filename="GhostGate-Device.ps1"'})
        if u.path == "/api/launcher":
            return self.send(200, launcher_script().encode("utf-8"), "application/octet-stream",
                             {"Content-Disposition": 'attachment; filename="GhostGate-Chrome.ps1"'})
        if u.path == "/api/backups":
            st = load_state()
            return self.send(200, {"dir": BACKUP_DIR_DISPLAY, "backups": list_backups(),
                                   "schedule": current_settings()["backup"],
                                   "last_scheduled": st.get("last_scheduled")})
        if u.path == "/api/backups/file":
            name = parse_qs(u.query).get("name", [""])[0]
            # Safety: only a real backup name becomes a path. Proven: http_test.py check R-13
            if not BACKUP_RE.match(name) or not os.path.exists(os.path.join(BACKUP_DIR, name)):
                return self.send(404, {"error": "No such backup"})
            with open(os.path.join(BACKUP_DIR, name), "rb") as fh:
                return self.send(200, fh.read(), "application/json",
                                 {"Content-Disposition": f'attachment; filename="{name}"'})
        if u.path == "/api/export":
            event("Settings exported (download)")
            return self.send(200, json.dumps(backup_payload(current_settings(), "export"), indent=2),
                             "application/json",
                             {"Content-Disposition": 'attachment; filename="ghostgate-settings.json"'})
        return self.send(404, {"error": "not found"})

    # -- POST (JSON only, custom header = no cross-site form posts)
    def do_POST(self):
        u = urlparse(self.path)
        try:
            if not self.allowed():
                return self.send(403, {"error": "not allowed from this address or host name"})
            if self.headers.get("X-GhostGate") != "1" or \
                    not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self.send(400, {"error": "bad request"})
            origin = self.headers.get("Origin")
            if origin and origin.lower() != f"https://{(self.headers.get('Host') or '').lower()}":
                return self.send(403, {"error": "cross-site request refused"})
            if u.path == "/api/login":
                return self.login(self.body_json())
            if u.path == "/api/logout":
                self.body_json()
                tok = self.token()
                if tok:
                    with SESS_LOCK:
                        SESSIONS.pop(hashlib.sha256(tok.encode()).hexdigest(), None)
                        sessions_save()
                return self.send(200, {"ok": True}, extra=self.cookie("", clear=True))
            if self.auth_state() != "ok":
                return self.send(401, {"error": "sign in required", "state": self.auth_state()})
            return self.post_api(u, self.body_json())      # only read for somebody who is signed in
        except GGError as e:
            return self.send(400, {"error": str(e)})
        except OSError:                       # client stalled or went away (timeout, reset): just close
            self.close_connection = True
        except Exception as e:
            event(f"Dashboard error on POST {u.path}: {e}", "error")
            return self.send(500, {"error": "internal error - see Events"})

    # Safety: the attempt is counted before the slow hash runs, and only one hash runs at a time, so sign-in
    # requests can't use up the processor (untested).
    def login(self, data):
        a = load_auth()
        if not a:
            return self.send(401, {"error": "No passphrase set yet", "state": "setup_required"})
        ip, now = str(self.client_ip()), time.time()
        pw = data.get("passphrase")
        if not isinstance(pw, str) or not pw or len(pw) > 256:
            return self.send(400, {"error": "Enter your passphrase"})
        wait = login_attempt(ip, now)
        if wait:
            if now - BLOCK_NOTED.get(ip, 0) > 300:
                BLOCK_NOTED[ip] = now
                event(f"Sign-in blocked for {wait} s after too many wrong passphrases", "warn")
            return self.send(429, {"error": f"Too many attempts. Try again in {wait} s.", "retry": wait},
                             extra={"Retry-After": str(wait)})
        if not SCRYPT_SLOT.acquire(timeout=5):
            return self.send(503, {"error": "Busy - try again"})
        try:
            ok = check_pass(pw, a["hash"])
        finally:
            SCRYPT_SLOT.release()
        if not ok:
            n = len(FAILS.get(ip, []))
            event(f"Sign-in failed ({n} in the last 5 min from this address)", "warn")
            return self.send(401, {"error": "That passphrase didn't work.", "state": "login"})
        login_succeeded(ip, now)
        event("Signed in to the dashboard")
        return self.send(200, {"ok": True}, extra=self.cookie(session_new(a["epoch"])))

    # POST routes, signed in only (do_POST checked it).
    def post_api(self, u, data):
        if u.path == "/api/stay":                       # "Stay signed in": the sign-in check above already counted it
            return self.send(200, {"session": session_left(hashlib.sha256(self.token().encode()).hexdigest())})
        if u.path == "/api/recovery/restore":
            return self.recover(data)
        if RECOVERY:
            return self.send(409, {"error": "Recovery mode - choose a recovery option first", "recovery": RECOVERY})
        if u.path == "/api/settings":
            with LOCK:                                  # GG-24: read, merge, validate and apply as one step
                merged = dict(current_settings())
                for k in ("allowed_cidrs", "mgmt_cidrs", "exit_countries", "exclude_exits", "backup"):
                    if k in data:
                        merged[k] = data[k]
                new = validate_settings(merged)
                self.lockout_guard(new)
                saved, warning = apply_settings(new, "dashboard")
                return self.send(200, {"settings": saved, "warning": warning})
        if u.path == "/api/watch-seen":                 # up to this event; a newer one still shows
            try:
                n = int(data.get("id"))
            except (ValueError, TypeError):
                raise GGError("Which event?")
            if n < 1 or n > (watch_status() or {}).get("unseen", 0):
                raise GGError("Which event?")
            update_state(watch_seen=n)
            return self.send(200, {"watch": watch_status()})
        if u.path == "/api/test-exit":
            return self.send(200, exit_test())
        if u.path == "/api/newnym":
            LINK.cmd("SIGNAL NEWNYM")
            event("New circuits requested for new connections")
            return self.send(200, {"ok": True})
        if u.path == "/api/restart-tor":
            if data.get("confirm") is not True:
                raise GGError("Restart needs confirmation")
            event("Tor restart requested from the dashboard", "warn")
            try:
                LINK.cmd("SIGNAL HALT")
            except Exception:
                pass  # Tor exits before answering; Docker restarts the container
            return self.send(200, {"ok": True})
        if u.path == "/api/backups":
            return self.send(200, {"name": make_backup("manual")})
        if u.path == "/api/backups/restore":
            name = str(data.get("name", ""))
            if not BACKUP_RE.match(name):
                raise GGError("No such backup")
            return self.restore(read_json(os.path.join(BACKUP_DIR, name), None), f"restore {name}")
        if u.path == "/api/import":
            return self.restore(data.get("backup"), "import")
        return self.send(404, {"error": "not found"})

    # Safety: a change can't shut out the person who makes it. Proven: http_test.py check R-8
    def lockout_guard(self, new):
        if not any(self.client_ip() in ipaddress.ip_network(c) for c in new["mgmt_cidrs"]):
            raise GGError(f"Dashboard access must include your own address ({self.client_ip()}), "
                          "or you would lock yourself out")

    # Restore or import. The current settings are saved as a backup first.
    def restore(self, obj, reason):
        with LOCK:
            new = validate_backup(obj)
            self.lockout_guard(new)
            make_backup(f"before {reason}")
            saved, warning = apply_settings(new, reason)
            return self.send(200, {"settings": saved, "warning": warning})

    def recover(self, data):
        """Leave recovery mode with an explicit choice; verified before the mode ends."""
        global RECOVERY
        if not RECOVERY:
            return self.send(409, {"error": "not in recovery mode"})
        src = data.get("source")
        with LOCK:
            if src == "backup":
                name = str(data.get("name", ""))
                if not BACKUP_RE.match(name):
                    raise GGError("No such backup")
                new = validate_backup(read_json(os.path.join(BACKUP_DIR, name), None))
                label = f"backup {name}"
            elif src == "env":
                new, label = env_settings(), ".env values"
            else:
                raise GGError("Choose a backup or the .env values")
            self.lockout_guard(new)
            new, warning = apply_settings(new, f"recovery from {label}")
            check = parse_settings_file()                       # verify: file reads back identical...
            if check != new or live_conf() != want_conf(new):   # ...and Tor runs exactly those settings
                raise GGError("Restored settings could not be verified - still in recovery mode")
            was, RECOVERY = RECOVERY, None
        event(f"Recovery finished: settings restored from {label} and verified"
              + (f" (damaged file kept as {was['kept_as']})" if was.get("kept_as") else ""), "warn")
        return self.send(200, {"settings": new, "warning": warning})


class Server(ThreadingHTTPServer):
    """HTTPS only. The TLS handshake runs in the worker thread with a timeout (a stalled client cannot block
    the accept loop); at most HTTP_SLOTS connections at once; addresses outside Dashboard access are
    dropped before any TLS work."""
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, addr, ctx):
        self.ctx = ctx
        self.slots = threading.BoundedSemaphore(HTTP_SLOTS)
        self._refused_note = 0
        self._bridge_note = 0
        self.reading = {}                 # client -> (since, socket) while a request is being received
        super().__init__(addr, Handler)
        threading.Thread(target=self._watchdog, daemon=True).start()

    def _watchdog(self):
        """Drop clients that take longer than READ_LIMIT to send a request (one byte at a time would keep a
        plain socket timeout from ever firing)."""
        while True:
            time.sleep(5)
            now = time.time()
            for addr, (since, sock) in list(self.reading.items()):
                if now - since > READ_LIMIT:
                    self.reading.pop(addr, None)
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

    # Safety: refuses an address before any TLS work. Behind Docker's own address the real caller is unknown, so
    # that is refused too. Proven: unit_test.py test_client_from_docker_network_is_refused_even_if_allowed
    def verify_request(self, request, client_address):
        ip = ipaddress.ip_address(client_address[0])
        if client_address[0] == "127.0.0.1":
            return True
        if BRIDGE and ip in BRIDGE[1]:            # a real LAN client never comes from inside Docker's own subnet
            if time.time() - self._bridge_note > 600:
                self._bridge_note = time.time()
                event(UNSUPPORTED_MSG.format(ip=ip), "error")
            return False
        if any(ip in n for n in mgmt_networks()):
            return True
        if time.time() - self._refused_note > 600:
            self._refused_note = time.time()
            event("Refused a dashboard connection from an address outside Dashboard access", "warn")
        return False

    # Safety: a full house means refuse, not wait, so idle connections can't pile up.
    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        conn = request
        try:
            request.settimeout(HTTP_TIMEOUT)
            self.reading[client_address] = (time.time(), request)
            conn = self.ctx.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
            conn.do_handshake()
            self.finish_request(conn, client_address)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            if conn is not request:
                try:
                    request.close()
                except OSError:
                    pass
            self.slots.release()


def own_bridge():
    """(gateway, subnet) of this container's default-route network from /proc/net/route, or None."""
    def ip4(h):
        return ipaddress.IPv4Address(bytes.fromhex(h)[::-1])
    try:
        with open("/proc/net/route") as f:
            rows = [l.split() for l in f.read().splitlines()[1:]]
        d = next((r for r in rows if r[1] == "00000000" and int(r[3], 16) & 2), None)
        n = d and next((r for r in rows if r[0] == d[0] and r[1] != "00000000"), None)
        if not n:
            return None
        return ip4(d[2]), ipaddress.ip_network(f"{ip4(n[1])}/{ip4(n[7])}", strict=False)
    except (OSError, ValueError, IndexError):
        return None


BRIDGE = None
UNSUPPORTED_MSG = ("Dashboard connections arrive from Docker's own network ({ip}), so GhostGate cannot see who is "
                   "really connecting. This happens with rootless Docker, Podman, Docker Desktop or a NAT in front of "
                   "the containers - these are not supported (README, Requirements). Connections from this address "
                   "are refused.")


# Start: check the environment, load the settings, prepare the certificate, start the loops, then serve.
def main():
    if sys.argv[1:] == ["set-passphrase"]:
        return cli_set_passphrase()
    if sys.argv[1:] == ["new-certificate"]:
        return cli_new_certificate()
    try:
        if ipaddress.IPv4Address(BIND_IP).is_unspecified:      # 0.0.0.0 = every network card of the server
            raise ValueError
    except ValueError:
        raise SystemExit(f"GhostGate dashboard: GG_BIND_IP must be this server's IPv4 LAN address, not '{BIND_IP}'.")
    for d in (CONFIG_DIR, BACKUP_DIR):
        if not os.access(d, os.W_OK):
            raise SystemExit(f"GhostGate dashboard: {d} is not writable")
    init_settings()
    sessions_load()
    global BRIDGE
    BRIDGE = own_bridge()
    cert, key = ensure_tls()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    event(f"Dashboard {VERSION} started - https://{BIND_IP}:{WEB_PORT} - certificate SHA-256 {TLS_FP}")
    if not load_auth():
        event("No admin passphrase yet - run on the server: docker exec -it ghostgate-web passphrase", "warn")
    if RECOVERY and not env_mgmt_networks():
        event("Recovery mode needs a valid GG_MGMT_CIDRS in .env (the private address you manage GhostGate from) - "
              "until it is set nobody can open the dashboard", "error")
    for loop in (scheduler_loop, monitor_loop, probe_loop, watchdog_loop):
        threading.Thread(target=loop, daemon=True).start()
    Server(("0.0.0.0", 8080), ctx).serve_forever()


if __name__ == "__main__":
    main()
