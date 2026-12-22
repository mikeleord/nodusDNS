#!/usr/bin/env python3
"""Full test of AdBlock and regex rules, pause and block page.

Needs the clean test instance running (bash test/instance.sh clean; start).
Creates a user with a random password, adds a list served from here,
queries dnsdist with dig and opens the block page on the HTTP port.
"""
import http.cookiejar, http.server, json, re, secrets, ssl, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request

D = "/tmp/nodusdns-test"
WEB, HTTP, DNS = "https://127.0.0.1:8456", "http://127.0.0.1:8093", 5356
bad = 0


def check(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print(("ok   " if ok else "ERR  ") + name + ("" if ok else f": {got!r}, want {want!r}"))


LIST = b"""! test list
||example.com^
@@||www.example.com^
||ie*.org^
/^www\\.wikip[a-e]dia\\.org$/
@@||mozilla.org^
||example.net^$client=1.2.3.4
"""


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(LIST)

    def log_message(self, *a):
        pass


srv = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()

op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def post(path, **f):
    r = op.open(urllib.request.Request(WEB + path, urllib.parse.urlencode(f).encode(), {"X-Fetch": "1", "Origin": WEB}))
    try:
        j = json.loads(r.read())
    except ValueError:
        return
    if not j["ok"]:
        check(path, j["msg"], "saved")


def dig(name, t="A"):
    o = subprocess.run(["dig", "@127.0.0.1", "-p", str(DNS), name, t, "+time=5", "+tries=1"], capture_output=True, text=True).stdout
    st = re.search(r"status: (\w+)", o)
    ans = re.findall(rf"\sIN\s+{t}\s+(\S+)", o.split("ANSWER SECTION:")[-1]) if "ANSWER SECTION" in o else []
    if not st or st[1] != "NOERROR":
        return st[1] if st else "NO ANSWER"
    if not ans:
        return "EMPTY"
    return ans[0] if ans[0] in ("0.0.0.0", "::", "127.0.0.9", "fd00::9") else "IP"


def ede(name, *opt):
    """Status, number of answers and Extended DNS Error; opt = dig options."""
    o = subprocess.run(["dig", "@127.0.0.1", *(opt or ("-p", str(DNS))), name, "+time=5", "+tries=1"], capture_output=True, text=True).stdout
    g = [re.search(r, o) for r in (r"status: (\w+)", r"ANSWER: (\d+)", r"EDE: (\d+)")]
    return tuple(m and m[1] for m in g)


DOH = ("-p", "8445", "+https")


def wait(name, want, t="A", secs=60):
    end = time.time() + secs
    while (got := dig(name, t)) != want and time.time() < end:
        time.sleep(1)
    check(f"{name} {t}", got, want)


def page(host, path="/", accept="text/html"):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a):
            return None
    try:
        r = urllib.request.build_opener(NoRedirect).open(urllib.request.Request(HTTP + path, headers={"Host": host, "Accept": accept}))
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


code = re.findall(r"use the code (\S+)", open(D + "/log/app.log").read())[-1]
pw = secrets.token_urlsafe(16)
op.open(urllib.request.Request(WEB + "/setup", urllib.parse.urlencode({"code": code, "username": "tester", "password": pw, "password2": pw}).encode(), {"Origin": WEB})).read()

print("-- list with exceptions, wildcards and regex")
post("/blocklist/add", name="Test list", url=f"http://127.0.0.1:{srv.server_port}/l.txt", format="adblock")
wait("example.com", "0.0.0.0")
wait("ietf.org", "0.0.0.0", secs=15)
for n, w in {"www.example.com": "IP", "www.ietf.org": "0.0.0.0", "IETF.org": "0.0.0.0", "www.wikipedia.org": "0.0.0.0",
             "en.wikipedia.org": "IP", "www.mozilla.org": "IP", "example.net": "IP"}.items():
    check(n, dig(n), w)

print("-- personal rules: they win over the list exceptions")
post("/blocklist/rules", rules="||mozilla.org^\n@@||ietf.org^\n/^en\\.wiki/")
wait("www.mozilla.org", "0.0.0.0")
wait("ietf.org", "IP", secs=40)
wait("en.wikipedia.org", "0.0.0.0", secs=15)

print("-- pause")
post("/pause", min=5)
wait("example.com", "IP", secs=12)
for n in ("www.mozilla.org", "www.wikipedia.org"):
    check(n, dig(n), "IP")
post("/pause", min=0)
wait("example.com", "0.0.0.0", secs=12)

print("-- block page")
post("/settings/page", title="Halt", text="", contact="dad@home.example", reason="1", ips="127.0.0.9 fd00::9")
post("/settings", mode="page")
wait("example.com", "127.0.0.9", secs=12)
check("example.com AAAA", dig("example.com", "AAAA"), "fd00::9")
check("example.com MX", dig("example.com", "MX"), "EMPTY")
c, b = page("example.com", "/something")
check("block page", (c, "Halt" in b, "example.com" in b, "Test list" in b), (403, True, True, True))
check("images", page("example.com", "/a.png", "image/*"), (403, ""))
check("unknown ACME challenge", page("example.com", "/.well-known/acme-challenge/x")[0], 404)
check("panel by IP", page("127.0.0.1")[0], 301)
post("/custom/add", kind="block", domains="wikimedia.org")  # it.wikipedia.org is an alias of dyna.wikimedia.org
wait("it.wikipedia.org", "127.0.0.9", secs=40)
check("blocked alias, AAAA", dig("it.wikipedia.org", "AAAA"), "fd00::9")
check("DoH, block page", ede("example.com", *DOH), ("NOERROR", "1", "17"))
post("/settings", mode="nxdomain")
wait("example.com", "NXDOMAIN", secs=12)
check("DoH, NXDOMAIN", ede("example.com", *DOH), ("NXDOMAIN", "0", "17"))
check("DoH, alias, NXDOMAIN", ede("it.wikipedia.org", *DOH), ("NXDOMAIN", "0", "17"))
post("/settings", mode="zero")
wait("example.com", "0.0.0.0", secs=12)

# with 0.0.0.0, or without 17 "Filtered", Firefox can get around the block
print("-- block notice (EDE): 17 in DoH, 15 elsewhere")
for n in ("example.com", "it.wikipedia.org"):  # blocked, alias of a blocked one
    check(n + " DNS", ede(n), ("NOERROR", "1", "15"))
    check(n + " DoH", ede(n, *DOH), ("NOERROR", "0", "17"))
    check(n + " without EDNS", ede(n, "-p", str(DNS), "+noedns"), ("NOERROR", "1", None))
check("DoH, not blocked", ede("example.net", *DOH)[2], None)

log = open(D + "/log/dnsdist.log").read()
check("dnsdist errors", re.findall(r'msg="nodusDNS: [^"]*(?:rror|not valid)[^"]*"', log), [])
print("ALL OK" if not bad else f"{bad} ERRORS")
sys.exit(bool(bad))
