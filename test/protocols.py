#!/usr/bin/env python3
"""Full test of the protocols: DoH and DoQ forwarders, switches, DNSCrypt,
reverse proxy, PROXY protocol, outbound proxy and /dns-query page.

Needs the clean test instance running (bash test/instance.sh start) and Internet.
"""
import base64, http.cookiejar, json, os, re, secrets, select, socket, sqlite3, ssl, struct, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request

D = "/tmp/nodusdns-test"
HERE = os.path.dirname(os.path.abspath(__file__))
WEB, PLAIN, DNS, REC, DOT, DOH = "https://127.0.0.1:8456", "http://127.0.0.1:8093", 5356, 5303, 8855, 8445
CRYPT, DOT2 = 5447, 8856
bad = 0


def check(name, got, want):
    global bad
    ok = got == want if not callable(want) else want(got)
    bad += not ok
    print(("ok   " if ok else "ERR  ") + name + ("" if ok else f": {got!r}" + ("" if callable(want) else f", want {want!r}")), flush=True)


noverify = ssl._create_unverified_context()
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=noverify), urllib.request.HTTPCookieProcessor(jar))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


raw = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=noverify), NoRedirect)


def fetch(url, **head):
    """code, body, Location; without following redirects."""
    try:
        r = raw.open(urllib.request.Request(url, headers={k.replace("_", "-"): v for k, v in head.items()}), timeout=10)
    except urllib.error.HTTPError as e:
        r = e
    return r.getcode(), r.read(), r.headers.get("Location", "")


def post(path, quiet=False, **f):
    data = urllib.parse.urlencode([(k, x) for k, v in f.items() for x in (v if isinstance(v, list) else [v])]).encode()
    r = op.open(urllib.request.Request(WEB + path, data, {"X-Fetch": "1", "Origin": WEB}), timeout=60)
    try:
        j = json.loads(r.read())
    except ValueError:
        return None
    if not j["ok"] and not quiet:
        check(path, j["msg"], "saved")
    return j


def get(path):
    return op.open(WEB + path, timeout=30).read().decode()


def query(name, rd=0x100):
    q = struct.pack("!HHHHHH", 0, rd, 1, 0, 0, 0)
    for l in name.split("."):
        q += bytes([len(l)]) + l.encode()
    return q + b"\0" + struct.pack("!HH", 1, 1)


def outcome(b):
    if not b:
        return "NOTHING"
    return {0: "OK", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(b[3] & 15, str(b[3] & 15))


def udp(port, name, src="127.0.0.1", head=b"", timeout=5):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((src, 0))
        s.settimeout(timeout)
        s.sendto(head + query(name), ("127.0.0.1", port))
        try:
            return outcome(s.recv(4096))
        except OSError:
            return "NOTHING"


def recv_msg(s):
    n = s.recv(2, socket.MSG_WAITALL) if not isinstance(s, ssl.SSLSocket) else s.recv(2)
    return s.recv(struct.unpack("!H", n)[0]) if len(n) == 2 else b""


def dot(port, name, src="127.0.0.1", head=b""):
    try:
        s = socket.create_connection(("127.0.0.1", port), 5, (src, 0))
        s.sendall(head)
        t = noverify.wrap_socket(s, server_hostname="dns.test")
        q = query(name)
        t.sendall(struct.pack("!H", len(q)) + q)
        return outcome(recv_msg(t))
    except OSError:
        return "NOTHING"


def proxy2(client, dgram=False):
    """PROXY protocol header, version 2, IPv4."""
    return b"\r\n\r\n\0\r\nQUIT\n" + bytes([0x21, 0x12 if dgram else 0x11]) + struct.pack("!H", 12) + socket.inet_aton(client) + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 40000, 53)


def doh_url(base, name):
    return base + "/dns-query?dns=" + base64.urlsafe_b64encode(query(name)).decode().rstrip("=")


def doh(base, name, **head):
    code, body, _ = fetch(doh_url(base, name), accept="application/dns-message", **head)
    return outcome(body) if code == 200 else code


def listening(port, proto):
    return bool(subprocess.run(["ss", "-Hln" + proto[0], f"sport = :{port}"], capture_output=True, text=True).stdout.strip())


def uid(name, page):
    """id of the forwarder with this name, from the table."""
    for row in page.split("<tr>")[1:]:
        if f"<b>{name}</b>" in row:
            return re.search(r'name="id" value="(\d+)"', row).group(1), row
    raise SystemExit(f"forwarder {name} missing")


def wait(f, want, secs=20):
    end = time.time() + secs
    while True:
        got = f()
        if got == want or time.time() > end:
            return got
        time.sleep(1)


def apply_ports():
    r = subprocess.run(["bash", HERE + "/instance.sh", "apply"], capture_output=True, text=True)
    check("apply ports and protocols", r.returncode, 0)
    if r.returncode:
        print(r.stdout, r.stderr)
    post("/settings/listen/confirm")


# ---- first user ----
log = open(D + "/log/app.log").read()
code = re.findall(r"use the code (\S+)", log)[-1]
pw = secrets.token_urlsafe(18)
op.open(urllib.request.Request(WEB + "/setup", urllib.parse.urlencode({"code": code, "username": "tester", "password": pw, "password2": pw, "confirm": pw}).encode(), {"Origin": WEB})).read()
check("logged into the panel", "/settings/protocols" in get("/settings"), True)

print("--- forwarder")
RES = "/resolution"
check("DoT certificates verified", 'badge green">verified' in uid("Quad9", get(RES))[1], True)
check("name in the Recursor configuration", "subject_name: dns.quad9.net" in open(D + "/recursor/inc/upstream.yml").read(), True)
n = [0]


def fresh():
    """a name never asked before: validated NXDOMAIN = the forwarder answers."""
    n[0] += 1
    return udp(REC, f"test-{secrets.token_hex(4)}-{n[0]}.iana.org")


check("DoT", wait(fresh, "NXDOMAIN"), "NXDOMAIN")
for proto in ("doh", "doq"):
    post(RES + "/upstream/proto", id=uid("Quad9", get(RES))[0], proto=proto)
    time.sleep(5)
    if proto == "doh":  # dnsdist does it: our service must stay off
        check("doh: servers given to dnsdist", open(D + "/doh_out.txt").read().splitlines()[0], "9.9.9.9:443 dns.quad9.net /dns-query")
        check("doh: our service is off", (os.path.exists(D + "/recursor/forwarder.json"), listening(5410, "udp")), (False, False))
    else:
        conf = json.load(open(D + "/recursor/forwarder.json"))
        check("doq: local ports only", [s["listen"] for s in conf] == ["127.0.0.1:5410"] and conf[0]["proto"] == proto, True)
        check("doq: no DoH servers left in dnsdist", open(D + "/doh_out.txt").read(), "")
    check(f"{proto}: the Recursor uses only the local port", re.findall(r"[\d.]+:\d+", open(D + "/recursor/forward.yml").read()), ["127.0.0.1:5409" if proto == "doh" else "127.0.0.1:5410"])
    check(f"{proto}: resolves", wait(fresh, "NXDOMAIN"), "NXDOMAIN")
    check(f"{proto}: wrong DNSSEC refused", udp(REC, "dnssec-failed.org", timeout=10), "SERVFAIL")
    out = subprocess.run(["dig", "@127.0.0.1", "-p", str(REC), "+dnssec", "+time=8", "iana.org"], capture_output=True, text=True).stdout
    check(f"{proto}: DNSSEC validated by the Recursor", re.search(r"flags: [^;]*\bad\b", out) is not None, True)
j = post(RES + "/upstream/add", True, proto="dot", server="dns.example.com", addrs="9.9.9.9", name="Fake")
check("wrong TLS name refused", (j["ok"], "certificate" in j["msg"]), (False, True))
j = post(RES + "/upstream/add", True, proto="dot", server="https://dns.quad9.net/dns-query", addrs="", name="Quad9 two")
check("address only: nodusDNS looks up the IPs", j["ok"], True)
post(RES + "/upstream/delete", id=uid("Quad9 two", get(RES))[0])
post(RES + "/upstream/proto", id=uid("Quad9", get(RES))[0], proto="dot")
time.sleep(5)
check("DoT again: local service off", (os.path.exists(D + "/recursor/forwarder.json"), listening(5410, "udp")), (False, False))
check("DoT again: resolves", wait(fresh, "NXDOMAIN"), "NXDOMAIN")

print("--- switches")
PROT = "/settings/protocols"
ports = dict(addrs="127.0.0.1", dns=DNS, dot=DOT2, doq=DOT, doh3=DOH, dnscrypt=CRYPT, http=8093, https=8456)
check("at the start DNSCrypt is off", listening(CRYPT, "udp"), False)
post("/settings/listen", on_dot="1", on_doh="1", on_doh3="1", on_doq="1", on_dnscrypt="1", **ports)
apply_ports()
check("DNSCrypt on", (listening(CRYPT, "udp"), listening(CRYPT, "tcp")), (True, True))
check("DoT on its port, DoQ on its own", (listening(DOT2, "tcp"), listening(DOT, "tcp"), listening(DOT, "udp")), (True, False, True))
stamps = re.findall(r"<code>(sdns://AQMA[^<]+)</code>", get("/settings/devices"))
check("DNSCrypt stamp in Devices", len(stamps), 1)
# the stamp carries the network IP, the test listens only on 127.0.0.1
b = base64.urlsafe_b64decode(stamps[0][7:] + "==")
addr = f"127.0.0.1:{CRYPT}".encode()
stamp = "sdns://" + base64.urlsafe_b64encode(b[:9] + bytes([len(addr)]) + addr + b[10 + b[9]:]).decode().rstrip("=")
r = subprocess.run(["go", "run", ".", "-ca", D + "/tls/fullchain.pem", "-name", "dns.test", "-dot", f"127.0.0.1:{DOT2}", "-doh", f"https://127.0.0.1:{DOH}/dns-query",
                    "-doq", f"127.0.0.1:{DOT}", "-doh3", f"https://127.0.0.1:{DOH}/dns-query", "-dnscrypt", stamp, "-panel", WEB + "/dns-query"],
                   cwd=HERE + "/encrypted", capture_output=True, text=True)
print(r.stdout + r.stderr, end="")
check("the six modes answer", (r.returncode, r.stdout.count("OK ")), (0, 6))
post("/settings/listen", on_doh3="1", on_doq="1", **ports)
apply_ports()
check("DoT, DoH and DNSCrypt off", [listening(p, "tcp") for p in (DOT2, DOH, CRYPT, 8057)], [False] * 4)
check("DoH3 and DoQ on", [listening(p, "udp") for p in (DOH, DOT)], [True, True])
check("DoH off from the panel too", doh(WEB, "iana.org"), 404)
check("classic DNS stays", udp(DNS, "iana.org"), "OK")
post("/settings/listen", on_dot="1", on_doh="1", on_doh3="1", on_doq="1", on_dnscrypt="1", **ports)
apply_ports()
check("back on", doh(WEB, "iana.org"), "OK")

print("--- /dns-query page")
code, body, _ = fetch(WEB + "/dns-query", accept="text/html", accept_language="en")
check("in the browser it explains, in English", (code, b"https://127.0.0.1:8456/dns-query" in body, b'lang="en"' in body), (200, True, True))
check("without a question, an error to an app", fetch(WEB + "/dns-query", accept="application/dns-message")[0], 400)

print("--- reverse proxy")
check("HTTP redirects to HTTPS", fetch(PLAIN + "/login")[0], 301)
check("headers from a stranger ignored", fetch(PLAIN + "/login", x_forwarded_proto="https")[0], 301)
check("fake IP ignored", doh(WEB, "iana.org", x_forwarded_for="203.0.113.50"), "OK")
post(PROT + "/proxy", http="127.0.0.1", tcp="")
time.sleep(7)
check("panel through the proxy", fetch(PLAIN + "/login", x_forwarded_proto="https", x_forwarded_for="192.168.1.9")[0], 200)
check("DoH through the proxy, home device", doh(PLAIN, "iana.org", x_forwarded_proto="https", x_forwarded_for="192.168.1.9"), "OK")
check("DoH through the proxy, stranger", doh(PLAIN, "iana.org", x_forwarded_proto="https", x_forwarded_for="203.0.113.50"), lambda x: x != "OK")
check("DoH through the proxy, stranger pretending to be home", doh(PLAIN, "iana.org", x_forwarded_proto="https", x_forwarded_for="192.168.1.9, 203.0.113.50"), lambda x: x != "OK")
check("HTTP up to the proxy: redirect to the public name", fetch(PLAIN + "/login", host="dns.home.example", x_forwarded_proto="http", x_forwarded_for="192.168.1.9")[2], "https://dns.home.example/login")

print("--- PROXY protocol")
check("this machine refused", post(PROT + "/proxy", True, http="127.0.0.1", tcp="127.0.0.1")["ok"], False)
# here the proxy can only be on this machine: I put it in the database
db = sqlite3.connect(D + "/nodusdns.db", timeout=10)
db.execute("INSERT INTO settings(key,value) VALUES('proxy_tcp','127.0.0.9/32') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
db.commit()
db.close()
post("/settings/encrypted-open", mode="0")  # rewrites acl.txt
time.sleep(7)
P = "127.0.0.9"
check("DNS through the proxy, home device", udp(DNS, "iana.org", P, proxy2("192.168.1.9", True)), "OK")
check("DNS through the proxy, stranger", udp(DNS, "iana.org", P, proxy2("203.0.113.50", True), 3), "NOTHING")
check("DNS through the proxy without header", udp(DNS, "iana.org", P, b"", 3), "NOTHING")
check("header from someone who is not a proxy", udp(DNS, "iana.org", "127.0.0.1", proxy2("192.168.1.9", True), 3), lambda x: x != "OK")
check("the others as always", udp(DNS, "iana.org"), "OK")
check("DoT through the proxy, home device", dot(DOT2, "iana.org", P, proxy2("192.168.1.9")), "OK")
check("DoT through the proxy, stranger", dot(DOT2, "iana.org", P, proxy2("203.0.113.50")), lambda x: x != "OK")
check("DoT without proxy", dot(DOT2, "iana.org"), "OK")


def panel(head):
    """DoH on the panel HTTPS port, with the PROXY line before TLS."""
    s = socket.create_connection(("127.0.0.1", 8456), 5, (P, 0))
    s.sendall(head)
    t = noverify.wrap_socket(s, server_hostname="dns.test")
    t.sendall(f"GET {doh_url('', 'iana.org')} HTTP/1.1\r\nHost: dns.test\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n".encode())
    b = b""
    while x := t.recv(4096):
        b += x
    h, _, body = b.partition(b"\r\n\r\n")
    return outcome(body) if b" 200 " in h.split(b"\r\n")[0] else h.split(b"\r\n")[0].decode()


check("panel and DoH through the proxy, home", panel(b"PROXY TCP4 192.168.1.9 127.0.0.1 4000 443\r\n"), "OK")
check("panel and DoH through the proxy, stranger", panel(proxy2("203.0.113.50")), lambda x: x != "OK")
post(PROT + "/proxy", http="", tcp="")
time.sleep(7)
check("empty list: DNS goes back to normal for everyone", udp(DNS, "iana.org", P), "OK")

print("--- outbound proxy")
seen = []


def serve(l):
    while True:
        c, _ = l.accept()
        threading.Thread(target=tunnel, args=(c,), daemon=True).start()


def tunnel(c):
    head = b""
    while b"\r\n\r\n" not in head:
        x = c.recv(4096)
        if not x:
            return
        head += x
    m = re.match(rb"CONNECT ([^: ]+):(\d+)", head)
    auth = re.search(rb"Proxy-Authorization: Basic (\S+)", head)
    if not m or not auth or base64.b64decode(auth.group(1)) != b"user:secretpw":
        c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
        return c.close()
    seen.append(m.group(1).decode())
    s = socket.create_connection((m.group(1).decode(), int(m.group(2))), 10)
    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    while True:
        for a in select.select([c, s], [], [], 60)[0]:
            x = a.recv(65536)
            if not x:
                c.close(), s.close()
                return
            (s if a is c else c).sendall(x)


l = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=serve, args=(l,), daemon=True).start()
px = f"127.0.0.1:{l.getsockname()[1]}"
check("wrong password refused", post(PROT + "/outbound", True, proxy=f"http://user:no@{px}")["ok"], False)
post(PROT + "/outbound", proxy=f"http://user:secretpw@{px}")
check("password hidden", "secretpw" in get(PROT), False)
check("file for the app only", oct(os.stat(D + "/proxy.conf").st_mode & 0o777), "0o600")
seen.clear()
post("/blocklist/update")
check("the lists go through the proxy", wait(lambda: len(seen) > 0, True, 60), True)
post(PROT + "/outbound", proxy="")

print("--- health")
page = wait(lambda: "DoH and DoQ forwarders" in get("/"), True, 10)
check("forwarder check on the dashboard", page, True)
check("Lua errors in the dnsdist log", [x for x in open(D + "/log/dnsdist.log") if "Lua" in x and "rror" in x or "not valid" in x or "not available" in x and "off or not available" not in x][:3], [])
print("ALL OK" if not bad else f"{bad} ERRORS")
sys.exit(bad > 0)
