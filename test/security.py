#!/usr/bin/env python3
"""Full test of the Security tab: two-step verification, automatic
blocking of abusers, DDNS names, CrowdSec (with a fake server).

Needs the clean test instance running (bash test/instance.sh start). Internet
addresses are simulated with X-Forwarded-For on the internal DoH (real
address, as in TCP) and with the PROXY protocol on the DNS port (UDP).
"""
import base64, hashlib, hmac, http.cookiejar, http.server, json, os, re, secrets, socket, sqlite3, ssl, struct, subprocess, sys, threading, time
import urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

D = "/tmp/nodusdns-test"
WEB, DNS, DOHB = "https://127.0.0.1:8456", 5356, 8057
P = "127.0.0.9"  # the fake proxy here
SEC = "/settings/security"
bad = 0


def check(name, got, want):
    global bad
    ok = got == want if not callable(want) else want(got)
    bad += not ok
    print(("ok   " if ok else "ERR  ") + name + ("" if ok else f": {got!r}" + ("" if callable(want) else f", want {want!r}")), flush=True)


noverify = ssl._create_unverified_context()


def browser():
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=noverify), urllib.request.HTTPCookieProcessor(jar))
    op.jar = jar
    return op


op = browser()


def post(path, quiet=False, op_=None, page=False, **f):
    data = urllib.parse.urlencode([(k, x) for k, v in f.items() for x in (v if isinstance(v, list) else [v])]).encode()
    head = {"Origin": WEB} if page else {"X-Fetch": "1", "Origin": WEB}
    b = (op_ or op).open(urllib.request.Request(WEB + path, data, head), timeout=60).read().decode()
    if page:
        return b
    try:
        j = json.loads(b)
    except ValueError:
        return None
    if not j["ok"] and not quiet:
        check(path, j["msg"], "saved")
    return j


def get(path, op_=None):
    return (op_ or op).open(WEB + path, timeout=30).read().decode()


def query(name):
    q = struct.pack("!HHHHHH", 0, 0x100, 1, 0, 0, 0)
    for l in name.split("."):
        q += bytes([len(l)]) + l.encode()
    return q + b"\0" + struct.pack("!HH", 1, 1)


def outcome(b):
    if not b or len(b) < 12:
        return "NOTHING"
    if b[2] & 2:
        return "TCP"  # truncated answer: retry over TCP
    return {0: "OK", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(b[3] & 15, str(b[3] & 15))


def udp(src, name="iana.org", n=1, timeout=3):
    """n UDP queries from the fake proxy on behalf of src: the last answer."""
    head = b"\r\n\r\n\0\r\nQUIT\n" + bytes([0x21, 0x12]) + struct.pack("!H", 12) + socket.inet_aton(src) + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 40000, 53)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((P, 0))
        s.settimeout(timeout)
        r = b""
        for i in range(n):
            s.sendto(head + query(name), ("127.0.0.1", DNS))
            try:
                r = s.recv(4096)
            except OSError:
                r = b""
        return outcome(r)


def doh(src, names=("iana.org",), path="/dns-query"):
    """DoH queries from the src address, on the same connection: the last answer."""
    out = f"{D}/run/doh-{threading.get_ident()}"
    args = []
    for n in names:
        u = base64.urlsafe_b64encode(query(n)).decode().rstrip("=")
        args += (["--next"] if args else []) + ["-sf", "-m", "8", "--http2-prior-knowledge", "-H", "X-Forwarded-For: " + src,
                                               "-H", "accept: application/dns-message", "-o", out, f"http://127.0.0.1:{DOHB}{path}?dns={u}"]
    if os.path.exists(out):
        os.remove(out)
    subprocess.run(["curl"] + args, capture_output=True)
    return outcome(open(out, "rb").read()) if os.path.exists(out) else "NOTHING"


def blocked():
    return {l.split()[0]: l.split()[2:] for l in open(D + "/run/blocks.txt") if l.strip()}


def wait(cond, secs=20):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.5)
    return False


# ---- setup ----
code = re.findall(r"use the code (\S+)", open(D + "/log/app.log").read())[-1]
pw = secrets.token_urlsafe(16)
post("/setup", page=True, username="tester", password=pw, password2=pw, code=code)
check("panel", "Security" in get(SEC), True)

print("--- two-step verification")


def totp(key, at=None):
    k = base64.b32decode(key)
    h = hmac.new(k, struct.pack("!Q", int((at or time.time()) // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{struct.unpack('!I', h[o:o + 4])[0] % 2**31 % 10**6:06d}"


page = post("/account/2fa/start", page=True, old=pw)
key = re.search(r"<code>([A-Z2-7]{32})</code>", page).group(1)
check("QR code", "data:image/png;base64," in page, True)
page = post("/account/2fa/confirm", page=True, code=totp(key, time.time() - 30))
codes = re.findall(r"^(?:<pre class=\"zonefile\">)?([a-z2-9]{5}-[a-z2-9]{5})$", page.split("</pre>")[0], re.M)
check("recovery codes", len(codes), 8)
check("session still open", "Security" in get(SEC), True)
b2 = browser()
check("password only: asks for the code", 'name="code"' in post("/login", page=True, op_=b2, username="tester", password=pw), True)
check("password only: no access", "loginpage" in get("/", b2), True)
b2 = browser()
post("/login", page=True, op_=b2, username="tester", password=pw)
check("password and code: access", "loginpage" in post("/login/code", page=True, op_=b2, code=totp(key)), False)
check("nobody else reads the database", oct(os.stat(D + "/nodusdns.db").st_mode & 0o777), "0o600")

print("--- automatic blocking")
A, B, C, E_ = "203.0.113.50", "203.0.113.51", "203.0.113.52", "203.0.113.53"
db = sqlite3.connect(D + "/nodusdns.db", timeout=10)
db.execute("INSERT INTO settings(key,value) VALUES('proxy_tcp','127.0.0.9/32') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
db.commit()
db.close()
post("/settings/encrypted-open", mode="1")
post("/settings/encrypted-limit", qps="5000")
check("off at the start", "\non=1" in open(D + "/abuse.txt").read(), False)
post(SEC + "/abuse/toggle", on="1")
check("without thresholds", post(SEC + "/abuse", True, qps="0", nx="0", servfail="0", minutes="1", id_qps="0", id_nx="0", id_servfail="0")["ok"], False)
post(SEC + "/abuse", qps="20", nx="5", servfail="0", minutes="1", id_qps="300", id_nx="50", id_servfail="50", never="")
time.sleep(8)
check("quiet stranger", doh(A), "OK")


def flood(src, n=600, name="iana.org"):
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(lambda _: doh(src, [name] * (n // 4)), range(4)))


flood(A)
check("too many queries: listed", wait(lambda: blocked().get(A + "/32") == ["1", "queries"]), True)
check("too many queries: rejected", doh(A), "REFUSED")
check("not the others", doh(B), "OK")
# no .invalid: sometimes Quad9 returns it unsigned and the resolver answers SERVFAIL
flood(B, 120, "made-up-name-7f3a9c.com")
check("non-existent names: listed", wait(lambda: blocked().get(B + "/32", ["", ""])[1] == "nxdomain"), True)
check("IPv6: the /64 network blocked", (flood("2001:db8:1:2::5"), wait(lambda: "2001:db8:1:2::/64" in blocked()))[1], True)
check("IPv6: another address of the same network", doh("2001:db8:1:2::77"), "REFUSED")
check("in the panel", all(x in get(SEC) for x in (A, B, "2001:db8:1:2::/64")), True)
# UDP: the sender can be spoofed. C uses DoH normally, someone pretends to be C
flood_udp = lambda src, n: udp(src, n=n, timeout=0.02)
flood_udp(C, 800)
check("spoofed UDP: listed", wait(lambda: C + "/32" in blocked()), True)
check("spoofed UDP: the real C is not rejected", doh(C), "OK")
check("home never blocked", (flood("192.168.1.9"), time.sleep(3), doh("192.168.1.9"))[2], "OK")
before = set(blocked())
post(SEC + "/abuse/unblock", net=A + "/32")
check("unblocked", wait(lambda: A + "/32" not in blocked(), 6) and doh(A), "OK")
check("the others stay blocked", before - set(blocked()), {A + "/32"})
check("the others stay rejected", doh("2001:db8:1:2::5"), "REFUSED")
post(SEC + "/abuse", qps="20", nx="5", servfail="0", minutes="1", id_qps="300", id_nx="50", id_servfail="50", own="1", never="")
time.sleep(8)
flood("192.168.1.9")
check("my networks too", wait(lambda: "192.168.1.9/32" in blocked()) and doh("192.168.1.9"), "REFUSED")
check("over UDP: retry over TCP", udp("192.168.1.9"), "TCP")
post(SEC + "/abuse", qps="20", nx="5", servfail="0", minutes="1", id_qps="300", id_nx="50", id_servfail="50", never="192.168.1.0/24")
time.sleep(8)
check("network never blocked", doh("192.168.1.9"), "OK")
flood(E_)
check("blocked again", wait(lambda: E_ + "/32" in blocked()), True)
check("expires by itself", wait(lambda: E_ + "/32" not in blocked(), 90) and doh(E_), "OK")
flood(A)
wait(lambda: A + "/32" in blocked())
post(SEC + "/abuse/toggle", on="0")
check("off: everyone free", wait(lambda: not blocked(), 10) and doh(A), "OK")

print("--- DDNS names")
H = "203.0.113.77"
post("/settings/encrypted-open", mode="0")
wait(lambda: udp(H, timeout=1) == "NOTHING", 8)
check("stranger on 53", udp(H), "NOTHING")
post("/resolution/local-zones/add", zone="test.lan")
post("/resolution/local-zones/test.lan/save", host="nas", type="A", value="10.0.0.9")
check("invalid name", post(SEC + "/ddns", True, name="home", label="1")["ok"], False)
check("name that does not exist: stays listed", post(SEC + "/ddns", True, name="does-not-exist.invalid", label="1")["ok"] or "does-not-exist.invalid" in get(SEC), True)
post(SEC + "/ddns", name="203-0-113-77.nip.io", label="1")
check("address in the panel", H + "/32" in get(SEC), True)
check("allowed on 53", wait(lambda: udp(H, timeout=2) == "OK", 12), True)
check("Home label: internal values", wait(lambda: udp(H, "nas.test.lan", timeout=2) == "OK", 40), True)
check("not the others", udp("203.0.113.78", timeout=2), "NOTHING")
post(SEC + "/ddns", name="203-0-113-77.nip.io", label="2")
check("Guests label: external values", wait(lambda: udp(H, "nas.test.lan", timeout=2) == "NXDOMAIN", 45), True)
post(SEC + "/ddns/interval", minutes="5")
post(SEC + "/ddns/delete", name="203-0-113-77.nip.io")
post(SEC + "/ddns/delete", name="does-not-exist.invalid")
check("removed: outside again", wait(lambda: udp(H, timeout=1) == "NOTHING", 12), True)

print("--- CrowdSec (fake server)")
X, Y = "203.0.113.90", "203.0.113.91"


class LAPI(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("X-Api-Key") != "test-key":
            self.send_response(403)
            self.end_headers()
            return
        ban = lambda i, v, s="Ip": {"id": i, "scope": s, "type": "ban", "value": v, "duration": "1h0m0s", "origin": "CAPI", "scenario": "x"}
        b = json.dumps({"deleted": None, "new": [ban(1, X), ban(2, "192.168.1.9"), ban(3, "2001:db8:9::/48", "Range")]
                        + [ban(100 + i, f"198.18.{i // 256}.{i % 256}") for i in range(20000)]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LAPI)
threading.Thread(target=srv.serve_forever, daemon=True).start()
CS = f"http://127.0.0.1:{srv.server_port}"
post("/settings/encrypted-open", mode="1")
time.sleep(7)
check("before: it answers", doh(X), "OK")
post(SEC + "/crowdsec/toggle", on="1")
check("wrong key", post(SEC + "/crowdsec", True, url=CS, key="no")["ok"], False)
check("connected", post(SEC + "/crowdsec", url=CS, key="test-key")["msg"], lambda m: "20003" in m)
check("the key does not come back in the page", "test-key" in get(SEC), False)
check("listed: no answer", wait(lambda: doh(X) == "NOTHING", 12), True)
# each dnsdist thread sees a new list a moment later: wait here too
check("IPv6 network listed", wait(lambda: doh("2001:db8:9:5::1") == "NOTHING", 5), True)
check("the others yes", doh(Y), "OK")
check("my networks always pass", doh("192.168.1.9"), "OK")
post(SEC + "/crowdsec/toggle", on="0")
check("off: it answers again", wait(lambda: doh(X) == "OK", 12), True)

check("no errors in the logs", [l for l in open(D + "/log/dnsdist.log") if "nodusDNS" in l and 'prio="Error"' in l][:3], [])
print("ALL OK" if not bad else f"{bad} ERRORS")
sys.exit(bool(bad))
