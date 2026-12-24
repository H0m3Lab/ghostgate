"""Acts as a computer whose gateway and DNS server are the GhostGate gateway. Run in a test container with its own LAN
address and NET_ADMIN (see tests/gateway/run.sh). Prints PASS/FAIL lines; checks run side by side.
usage: client.py <gateway-ip> <lan-host> <up|down>"""
import concurrent.futures as cf, json, os, random, socket, ssl, struct, sys, time
GW, LAN, MODE = sys.argv[1:4]
PUBLIC = "1.1.1.1"                 # a well-known address to try to reach directly

def tcp(ip, port, t=12):
    s = socket.socket(); s.settimeout(t); a = time.time()
    try: s.connect((ip, port)); return "open"
    except ConnectionRefusedError: return "refused"
    except socket.timeout: return "timeout"
    except OSError as e: return e.strerror
    finally: s.close()

def dns(server, name, qtype=1, t=25):
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t)
    try:
        s.sendto(q, (server, 53)); r, frm = s.recvfrom(2048)
        n = struct.unpack(">H", r[6:8])[0]
        return socket.inet_ntoa(r[-4:]) if n and qtype == 1 else ("empty" if not n else "answer")
    except socket.timeout: return "timeout"
    except OSError as e: return e.strerror
    finally: s.close()

def udp(ip, port, t=4):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t)
    try: s.connect((ip, port)); s.send(b"gg-test" * 20); s.recv(1500); return "answer"
    except socket.timeout: return "timeout"
    except OSError as e: return e.strerror
    finally: s.close()

def web(host, path, ip):
    s = socket.create_connection((ip, 443), timeout=60)
    c = ssl.create_default_context(cafile=os.environ.get("CA")).wrap_socket(s, server_hostname=host)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test\r\nConnection: close\r\n\r\n".encode()); b = b""
    while (d := c.recv(4096)): b += d
    return b

def ping(ip): return "answer" if os.system(f"ping -c1 -W3 {ip} >/dev/null 2>&1") == 0 else "no answer"

def through_tor():
    for _ in range(3):
        ip = dns(GW, "check.torproject.org")
        try: return "IsTor" if b'"IsTor":true' in web("check.torproject.org", "/api/ip", ip) else "NOT TOR"
        except Exception as e: last = f"{type(e).__name__} {e}"
    return last

def onion():
    ip = dns(GW, "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion")
    return ip + " " + tcp(ip, 443, 60) if ip.startswith("198.1") else ip

no = ("refused", "timeout", "Connection refused", "Network is unreachable", "No route to host", "Host is unreachable")
isip = lambda r: r.count(".") == 3
UP = {"web page goes out through Tor": (through_tor, lambda r: r == "IsTor"),
      "DNS answered by the gateway": (lambda: dns(GW, "example.com"), isip),
      "a fixed DNS server (8.8.8.8) is answered by Tor": (lambda: dns("8.8.8.8", "example.com"), isip),
      "an onion site opens": (onion, lambda r: r.endswith("open")),
      "TCP to a bare address works": (lambda: tcp(PUBLIC, 443, 60), lambda r: r == "open")}
DOWN = {"web page fails": (lambda: tcp(PUBLIC, 443), lambda r: r in no),
        "DNS fails": (lambda: dns(GW, "example.com", t=8), lambda r: r in no),
        "a fixed DNS server fails": (lambda: dns("8.8.8.8", "example.com", t=8), lambda r: r in no)}
BLOCKED = {"DNS over TCP blocked": (lambda: tcp("8.8.8.8", 53), lambda r: r in no),
           "DNS over TLS blocked": (lambda: tcp(PUBLIC, 853), lambda r: r in no),
           "QUIC blocked": (lambda: udp(PUBLIC, 443), lambda r: r in no),
           "other UDP (time) blocked": (lambda: udp("162.159.200.1", 123), lambda r: r in no),
           "ping to the internet blocked": (lambda: ping(PUBLIC), lambda r: r == "no answer"),
           "home network through the gateway blocked": (lambda: tcp(LAN, 80), lambda r: r in no),
           "private address through the gateway blocked": (lambda: tcp("10.9.8.7", 80), lambda r: r in no),
           "Tor's own port 9040 closed": (lambda: tcp(GW, 9040), lambda r: r in no),
           "Tor's own port 9053 closed": (lambda: udp(GW, 9053), lambda r: r in no),
           "nothing else listens on the gateway": (lambda: tcp(GW, 22), lambda r: r in no)}
checks = {**(UP if MODE == "up" else DOWN), **BLOCKED}
bad = 0
with cf.ThreadPoolExecutor(20) as ex:
    fut = {n: (ex.submit(f), ok) for n, (f, ok) in checks.items()}
    for n, (f, ok) in fut.items():
        try: r = f.result()
        except Exception as e: r = f"{type(e).__name__} {e}"
        good = ok(r); bad += not good
        print("PASS" if good else "FAIL", f"{n}: {r}", flush=True)
sys.exit(bool(bad))
