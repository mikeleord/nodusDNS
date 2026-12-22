#!/usr/bin/env python3
"""Full test of devices, labels, split DNS and profiles.

Needs the clean test instance running (bash test/instance.sh start). Creates a
user with a random password, uses the panel as a person would and
queries dnsdist. Being "away from home" is simulated with X-Forwarded-For on the internal
DoH, which dnsdist accepts only from 127.0.0.1.
"""
import http.cookiejar, json, re, secrets, socket, ssl, struct, subprocess, sys, time, urllib.parse, urllib.request

D = "/tmp/nodusdns-test"
WEB, DNS, DOT, DOH, DOHB = "https://127.0.0.1:8456", 5356, 8855, 8445, 8057
OUT = "203.0.113.50"  # any Internet address
bad = 0


def check(name, got, want):
    global bad
    ok = got == want if not callable(want) else want(got)
    bad += not ok
    print(("ok   " if ok else "ERR  ") + name + ("" if ok else f": {got!r}" + ("" if callable(want) else f", want {want!r}")))


ctx = ssl.create_default_context(cafile=D + "/tls/fullchain.pem")
ctx.check_hostname = False
noverify = ssl._create_unverified_context()
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=noverify), urllib.request.HTTPCookieProcessor(jar))


def post(path, quiet=False, **f):
    data = urllib.parse.urlencode([(k.replace("__", ":"), x) for k, v in f.items() for x in (v if isinstance(v, list) else [v])]).encode()
    r = op.open(urllib.request.Request(WEB + path, data, {"X-Fetch": "1", "Origin": WEB}))
    b = r.read()
    try:
        j = json.loads(b)
    except ValueError:
        return None
    if not j["ok"] and not quiet:
        check(path, j["msg"], "saved")
    return j


def get(path):
    return op.open(WEB + path).read().decode()


def query(name, qtype):
    q = struct.pack("!HHHHHH", 0, 0x100, 1, 0, 0, 0)
    for l in name.split("."):
        q += bytes([len(l)]) + l.encode()
    return q + b"\0" + struct.pack("!HH", qtype, 1)


def parse(b):
    """NXDOMAIN, EMPTY, or the A/AAAA answers in order (other types: the number)."""
    rc, n = b[3] & 15, struct.unpack("!H", b[6:8])[0]
    if rc:
        return {3: "NXDOMAIN", 5: "REFUSED", 2: "SERVFAIL"}.get(rc, str(rc))
    i = 12

    def skip(i):
        while b[i]:
            if b[i] >= 192:
                return i + 2
            i += b[i] + 1
        return i + 1

    i = skip(i) + 4
    out = []
    for _ in range(n):
        i = skip(i)
        t, _, _, l = struct.unpack("!HHIH", b[i:i + 10])
        i += 10
        out.append(socket.inet_ntop(socket.AF_INET if t == 1 else socket.AF_INET6, b[i:i + l]) if t in (1, 28) else f"type{t}")
        i += l
    return " ".join(sorted(out)) or "EMPTY"


def doh(path, name, src=None, qtype=1, host=None):
    """Internal DoH (h2c) with the client address of choice. REJECTED = no DNS answer."""
    cmd = ["curl", "-s", "-m", "4", "--http2-prior-knowledge", "-H", "content-type: application/dns-message", "--data-binary", "@-",
           "-w", "%{stderr}%{http_code}", f"http://127.0.0.1:{DOHB}{path}"]
    if src:
        cmd[1:1] = ["-H", "X-Forwarded-For: " + src]
    if host:
        cmd[1:1] = ["-H", "Host: " + host]
    r = subprocess.run(cmd, input=query(name, qtype), capture_output=True)
    return parse(r.stdout) if r.stderr.endswith(b"200") and len(r.stdout) > 12 else "REJECTED"


def doh_tls(path, name):
    """dnsdist DoH with real TLS."""
    r = subprocess.run(["curl", "-s", "-m", "4", "--cacert", D + "/tls/fullchain.pem", "-H", "content-type: application/dns-message",
                        "--data-binary", "@-", f"https://127.0.0.1:{DOH}{path}"], input=query(name, 1), capture_output=True)
    return parse(r.stdout) if len(r.stdout) > 12 else "REJECTED"


def dot(sni, name):
    with socket.create_connection(("127.0.0.1", DOT), 4) as s, ctx.wrap_socket(s, server_hostname=sni) as t:
        q = query(name, 1)
        t.sendall(struct.pack("!H", len(q)) + q)
        n = struct.unpack("!H", t.recv(2))[0]
        b = b""
        while len(b) < n:
            b += t.recv(n - len(b))
        return parse(b)


def udp(name, src="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    s.settimeout(4)
    s.sendto(query(name, 1), ("127.0.0.1", DNS))
    return parse(s.recv(4096))


# ---- setup ----
code = re.findall(r"use the code (\S+)", open(D + "/log/app.log").read())[-1]
pw = secrets.token_urlsafe(16)
open(D + "/password", "w").write(pw)  # to look at the pages after the test
op.open(urllib.request.Request(WEB + "/setup", urllib.parse.urlencode(
    {"username": "tester", "password": pw, "password2": pw, "code": code}).encode(), {"Origin": WEB}))
if "Dashboard" not in get("/"):
    op.open(urllib.request.Request(WEB + "/login", urllib.parse.urlencode({"username": "tester", "password": pw}).encode(), {"Origin": WEB}))
post("/settings/certificates/name", server_name="dns.test", public_addr="")
post("/resolution/local-zones/add", zone="home.test")
Z = "/resolution/local-zones/home.test/save"
post(Z, host="nas", type="A", value="10.0.0.2", ext="hide")
post(Z, host="web", type="A", value="10.0.0.3", ext="ip", extip="198.51.100.3")
post(Z, host="vpn", type="A", value="10.0.0.4", ext="same")
post(Z, host="www", type="CNAME", value="web", ext="same")
post(Z, host="@", type="MX", value="mail.example.net", prio="10", ext="same")
check("alternative IP for a refused TXT", post(Z, True, host="t", type="TXT", value="x", ext="ip", extip="1.2.3.4")["ok"], False)
post("/resolution/record/add", name="printer.test", type="A", value="10.0.0.9", ext="hide")

post("/settings/labels", id=0, name="DMZ", nets="127.0.0.44/32", inside="0")
check("network already in another label refused", post("/settings/labels", True, id=0, name="X", nets="127.0.0.44", inside="1")["ok"], False)
post("/devices/profiles/add", name="Kids")
post("/devices/profiles/add", name="Night")
post("/devices/profiles/add", name="Free")
post("/devices/profiles/add", name="Teens")
P = dict((n, i) for i, n in re.findall(r'href="/devices/profiles/(\d+)"><b>(\w+)<', get("/devices/profiles")))
post(f"/devices/profiles/{P['Kids']}", name="Kids", network="1", safe="1", block="example.org blocked.example", allow="", services="1", svc__tiktok="always", svc__reddit="scheduled")
post(f"/devices/profiles/{P['Night']}", name="Night", network="1", block="", allow="example.net", services="1", svc__tiktok="allowed")
post(f"/devices/profiles/{P['Night']}/slot", day=[str(i) for i in range(7)], **{"from": "00:00", "to": "00:00", "what": "all"})
post(f"/devices/profiles/{P['Free']}", name="Free", block="", allow="")
# the network blocks TikTok, Twitch and YouTube; Teens allows the first and the third
post("/services", svc=["tiktok", "twitch", "youtube"])
post(f"/devices/profiles/{P['Teens']}", name="Teens", network="1", safe="1", block="m.tiktok.com", allow="", services="1", svc__tiktok="allowed", svc__youtube="allowed", svc__twitch="")
post("/custom/add", kind="block", domains="example.com\nvm.tiktok.com")
for n, label, prof, nets in (("Router", 1, 0, ""), ("Guest", 2, 0, ""), ("Tablet", 1, P["Kids"], "127.0.0.33"), ("Nightly", 1, P["Night"], ""), ("Pc", 1, P["Free"], ""), ("Teen", 1, P["Teens"], "127.0.0.34")):
    post("/devices/add", name=n, label=label, profile=prof, nets=nets)
ID, NUM = {}, {}
for num, n in re.findall(r'href="/devices/d/(\d+)"><b>(\w+)<', get("/devices")):
    ID[n] = re.search(r"/dns-query/([a-z0-9-]+)", get("/devices/d/" + num)).group(1)
    NUM[n] = num
print("test ID:", ", ".join(ID.values()))
time.sleep(36)  # the CDBs reload every 30 s


def q(dev):
    return "/dns-query/" + ID[dev]


print("--- encrypted DNS closed")
check("from outside without ID", doh("/dns-query", "iana.org", OUT), "REJECTED")
check("from outside with ID", doh(q("Router"), "iana.org", OUT), "REJECTED")
check("from home", doh("/dns-query", "nas.home.test", "192.168.1.7"), "10.0.0.2")

print("--- only devices with an ID")
post("/settings/encrypted-open", mode="2")
time.sleep(7)
ip = lambda g: re.match(r"^\d+\.", g) is not None
check("without ID", doh("/dns-query", "iana.org", OUT), "REJECTED")
check("wrong ID", doh("/dns-query/router-aaaaaaaa", "iana.org", OUT), "REJECTED")
check("with ID", doh(q("Router"), "iana.org", OUT), ip)
check("with uppercase ID and trailing slash", doh(q("Router").replace("router", "ROUTER") + "/", "iana.org", OUT), ip)
check("with ID in the server name", doh("/dns-query", "iana.org", OUT, host=ID["Router"] + ".dns.test"), ip)
check("DoT with ID in the name", dot(ID["Tablet"] + ".dns.test", "example.org"), "0.0.0.0")
check("DoT without ID", dot("dns.test", "example.org"), ip)
check("DoH TLS with ID", doh_tls(q("Tablet"), "example.org"), "EMPTY")

r = subprocess.run(["go", "run", ".", "-ca", D + "/tls/fullchain.pem", "-name", ID["Tablet"] + ".dns.test", "-q", "blocked.example",  # without the block it would be NXDOMAIN
                    "-doq", f"127.0.0.1:{DOT}", "-doh3", f"https://127.0.0.1:{DOH}" + q("Tablet"), "-panel", WEB + q("Tablet")],
                   cwd="test/encrypted", capture_output=True, text=True)
check("DoQ, DoH3 and panel with ID", r.stdout + r.stderr, lambda g: g.count("NOERROR, 1 answers") == 1 and g.count("NOERROR, 0 answers") == 2)

print("--- split DNS")
for dev, want in (("Router", ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.3"]), ("Guest", ["NXDOMAIN", "198.51.100.3", "10.0.0.4", "198.51.100.3"])):
    for n, w in zip(("nas", "web", "vpn", "www"), want):
        check(f"{dev}: {n}", doh(q(dev), n + ".home.test", OUT), (lambda g, w=w: w in g) if dev == "Router" else w)
check("Guest from the home network too", doh(q("Guest"), "nas.home.test", "192.168.1.7"), "NXDOMAIN")
check("Guest: made-up name", doh(q("Guest"), "nosuch.home.test", OUT), "NXDOMAIN")
check("Guest: MX visible", doh(q("Guest"), "home.test", OUT, 15), "type15")
check("Guest: A hidden where the MX is", doh(q("Guest"), "home.test", OUT), "EMPTY")
check("Guest: single name", doh(q("Guest"), "printer.test", OUT), "NXDOMAIN")
check("Router: single name", doh(q("Router"), "printer.test", OUT), "10.0.0.9")
check("network with DMZ label", udp("nas.home.test", "127.0.0.44"), "NXDOMAIN")
check("network without label (the server)", udp("nas.home.test"), "10.0.0.2")

print("--- profiles")
check("Kids: blocked domain", doh(q("Tablet"), "example.org", OUT), "EMPTY")
check("others: same domain", doh(q("Router"), "example.org", OUT), ip)
check("Kids: service always", doh(q("Tablet"), "www.tiktok.com", OUT), "EMPTY")
check("Kids: scheduled service, outside the time slot", doh(q("Tablet"), "www.reddit.com", OUT), ip)
check("Kids: safe search", doh(q("Tablet"), "www.google.com", OUT), "216.239.38.120")
check("Kids: network blocks", doh(q("Tablet"), "example.com", OUT), "EMPTY")
check("Kids: recognised by IP on 53", udp("example.org", "127.0.0.33"), "0.0.0.0")
check("Free: without the network blocks", doh(q("Pc"), "example.com", OUT), ip)
check("Night: everything blocked", doh(q("Nightly"), "iana.org", OUT), "EMPTY")
post(f"/devices/profiles/{P['Night']}/pause", min=5)
time.sleep(6)
check("Night paused: free", doh(q("Nightly"), "iana.org", OUT), ip)
check("Night paused: no network blocks", doh(q("Nightly"), "example.com", OUT), ip)
check("Night paused: not the other profiles", doh(q("Tablet"), "example.org", OUT), "EMPTY")
post(f"/devices/profiles/{P['Night']}/pause", min=0)
time.sleep(6)
check("Night: blocked again", doh(q("Nightly"), "iana.org", OUT), "EMPTY")
check("Night: allowed", doh(q("Nightly"), "example.net", OUT), ip)
check("Night: local zone", doh(q("Nightly"), "nas.home.test", OUT), "10.0.0.2")

print("--- Inherited, Blocked, Allowed")
check("network: service blocked", doh(q("Router"), "www.tiktok.com", OUT), "EMPTY")
check("network: personal block", doh(q("Router"), "vm.tiktok.com", OUT), "EMPTY")
check("Teens: allowed wins over the network service", doh(q("Teen"), "www.tiktok.com", OUT), ip)
check("Teens: allowed wins over the personal block", doh(q("Teen"), "vm.tiktok.com", OUT), lambda g: g not in ("EMPTY", "0.0.0.0", "REJECTED"))
check("Teens: allowed on 53 too", udp("www.tiktok.com", "127.0.0.34"), lambda g: g != "0.0.0.0" and ip(g))
check("Teens: the profile block wins over allowed", doh(q("Teen"), "m.tiktok.com", OUT), "EMPTY")
check("Teens: inherited, blocked like the network", doh(q("Teen"), "www.twitch.tv", OUT), "EMPTY")
check("Teens: safe search applies to an allowed service too", doh(q("Teen"), "www.youtube.com", OUT), lambda g: g.startswith("216.239.38."))
check("Night: the time slot wins over allowed", doh(q("Nightly"), "www.tiktok.com", OUT), "EMPTY")
html = get(f"/devices/profiles/{P['Teens']}")
check("the page shows the inherited state", "Inherited: blocked" in html and "Inherited: allowed" in html, True)
post("/services", svc=["youtube"])
time.sleep(45)
check("removed from the network: inherited follows", doh(q("Teen"), "www.twitch.tv", OUT), ip)

print("--- temporary query log")
R = "/resolution/query-log"
doh(q("Teen"), "first.iana.org", OUT)
time.sleep(2)  # the dnsdist messages arrive a moment after the answer
post(R + "/start", min="5")
doh(q("Teen"), "example.com", OUT)
udp("iana.org")
time.sleep(2)
html = get(R)
check("only the queries since it was turned on", "first.iana.org" in html, False)
check("device, blocked domain and protocol", re.search(r"<b>Teen</b>.*?example\.com.*?DoH.*?badge red", html, re.S) is not None, True)
check("allowed query on 53", re.search(r"127\.0\.0\.1.*?iana\.org.*?>DNS<.*?badge green", html, re.S) is not None, True)
check("blocked only", re.search(r'check=iana\.org"', get(R + "?blocked=1")) is None, True)
check("notice at the top", "Temporary request log on" in get("/"), True)
check("no names in the files", subprocess.run(["grep", "-rlaF", "first.iana.org", D], capture_output=True, text=True).stdout, "")
post(R + "/stop", keep="0")
check("off and deleted", "example.com" in get(R), False)

print("--- policies.json for Firefox")
f = json.loads(get(f"/settings/devices/policies.json?device={NUM['Teen']}"))["policies"]["DNSOverHTTPS"]
check("address with the ID", f["ProviderURL"].endswith(q("Teen")), True)
check("home names among the exceptions", f["ExcludedDomains"], ["home.test", "printer.test"])
check("filters always valid", (f["Enabled"], f["Locked"], f["Fallback"]), (True, True, False))

print("--- open to everyone")
post("/settings/encrypted-open", mode="1")
time.sleep(7)
check("from outside without ID", doh("/dns-query", "iana.org", OUT), ip)
check("from outside: local zone hidden", doh("/dns-query", "nas.home.test", OUT), "NXDOMAIN")
check("from outside: alternative public IP", doh("/dns-query", "web.home.test", OUT), "198.51.100.3")
check("limit: refusals for those without ID", sum(doh("/dns-query", "iana.org", "203.0.113.77") == "REFUSED" for _ in range(3)), 0)

print("--- clients and revocation")
time.sleep(2)
h = get("/")
m = re.search(r"Clients in 24 hours</span><b>([\d.,]+)</b><span>(\d+) unrecognised", h)
check("count on the home page", m and m.groups(), lambda g: g and int(g[0]) >= 6 and int(g[1]) == 3)
check("ranking off", "Most active clients" in h, False)
post("/settings/client", max="1", top="1")
doh("/dns-query", "iana.org", "203.0.113.78")
time.sleep(1)
h = get("/")
check("notice above the threshold", "unrecognised clients in the last 24 hours" in h, True)
check("ranking on", "203.0.113.78" in h, True)
post(f"/devices/d/{NUM['Router']}/toggle", on="0")
post("/settings/encrypted-open", mode="2")
time.sleep(7)
check("device off", doh(q("Router"), "iana.org", OUT), "REJECTED")
old = q("Guest")
post(f"/devices/d/{NUM['Guest']}/new-id")
time.sleep(7)
check("old ID after the change", doh(old, "iana.org", OUT), "REJECTED")

print("--- detected and MAC")
near = re.findall(r"^(\d[\d.]+) .*lladdr (\S+) (?:REACHABLE|STALE|DELAY)", subprocess.run(["ip", "-4", "neigh"], capture_output=True, text=True).stdout, re.M)
post("/settings/client", max="0", list="1")
if near:
    ip4, mac = near[0]
    doh("/dns-query", "iana.org", ip4)
    time.sleep(2)
    check("detected with its MAC", f'data-mac="{mac}"' in get("/devices"), True)
    pid = re.search(r'<option value="(\d+)"[^>]*>Kids', get("/devices")).group(1)
    check("wrong MAC refused", post("/devices/add", True, name="Broken", mac="zz")["ok"], False)
    post("/devices/add", name="Son", mac=mac.upper(), nets="", label="1", profile=pid)
    check("same MAC twice refused", post("/devices/add", True, name="Duplicate", mac=mac)["ok"], False)
    time.sleep(17)
    check("profile recognised by MAC", doh("/dns-query", "example.org", ip4), "EMPTY")
    check("no longer among the detected", f'data-mac="{mac}"' in get("/devices"), False)
    check("address not on disk", ip4 in open(subprocess.run(["find", D, "-name", "devices.txt"], capture_output=True, text=True).stdout.split()[0]).read(), False)
else:
    print("skipped: no neighbour in the local network")
check("Lua errors in the dnsdist log", [l for l in open(D + "/log/dnsdist.log") if "device recognition" in l or "devices.txt" in l or "Lua" in l and "rror" in l][:3], [])
print("ALL OK" if not bad else f"{bad} ERRORS")
sys.exit(bad > 0)
