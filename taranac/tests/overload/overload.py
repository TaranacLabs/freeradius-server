#!/usr/bin/env python3
"""Overload harness: max_queue_time, session_queues and the overload counters.

One radiusd per scenario, with ONE worker thread, and an rlm_python3 module which sleeps for
NAS-Port milliseconds before it accepts, and writes one line per call (time, packet kind,
NAS-Identifier) to seen.tsv.  With one worker, seen.tsv is the order in which requests were
taken from the queue.  Packets are built here (raw UDP on 127.0.0.1), so that State,
Message-Authenticator and retransmissions are exactly what each case needs.

    overload.py <workdir> [scenario ...]

Environment: RADIUSD, RADMIN, LIBDIR, DICTDIR (see run.sh).  Exit 0 if every case passes.
"""

import hashlib
import hmac
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time

RADIUSD = os.environ.get("RADIUSD", "radiusd")
RADMIN = os.environ.get("RADMIN", "radmin")
LIBDIR = os.environ.get("LIBDIR", "/usr/lib/freeradius")
DICTDIR = os.environ.get("DICTDIR", "/usr/share/freeradius")
SECRET = b"right"
AUTH_PORT, ACCT_PORT = 18120, 18130

W = os.path.abspath(sys.argv[1])
RESULTS = []


def say(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def record(scen, case, expected, actual, ok):
    verdict = "PASS" if ok else "FAIL"
    RESULTS.append((scen, case, str(expected), str(actual), verdict))
    print("  %-4s %-13s %-58s %s" % (verdict, scen, case, str(actual)[:90]), flush=True)


# --------------------------------------------------------------------------------------------
# Packets
# --------------------------------------------------------------------------------------------

def attr(t, v):
    return struct.pack("!BB", t, len(v) + 2) + v


def access_request(pid, tag, sleep_ms, state=None, ma="valid"):
    """ma: "valid", "forged" (wrong secret) or None (no Message-Authenticator)."""
    attrs = attr(1, b"user-" + tag.encode()) + attr(32, tag.encode()) + attr(5, struct.pack("!I", sleep_ms))
    if state is not None:
        attrs += attr(24, state)
    vector = os.urandom(16)
    if ma is None:
        return struct.pack("!BBH", 1, pid, 20 + len(attrs)) + vector + attrs
    attrs += attr(80, b"\0" * 16)
    pkt = struct.pack("!BBH", 1, pid, 20 + len(attrs)) + vector + attrs
    key = SECRET if ma == "valid" else b"wrong"
    digest = hmac.new(key, pkt, hashlib.md5).digest()
    return pkt[:-16] + digest


def accounting_request(pid, tag, sleep_ms):
    attrs = (attr(1, b"user-" + tag.encode()) + attr(32, tag.encode()) + attr(5, struct.pack("!I", sleep_ms))
             + attr(40, struct.pack("!I", 1)) + attr(44, tag.encode()))
    hdr = struct.pack("!BBH", 4, pid, 20 + len(attrs))
    vector = hashlib.md5(hdr + b"\0" * 16 + attrs + SECRET).digest()
    return hdr + vector + attrs


def status_server(pid):
    attrs = attr(32, b"status") + attr(80, b"\0" * 16)
    pkt = struct.pack("!BBH", 12, pid, 20 + len(attrs)) + os.urandom(16) + attrs
    return pkt[:-16] + hmac.new(SECRET, pkt, hashlib.md5).digest()


class Client:
    """One socket per request: no ID or dedup collisions, and a reply is matched by socket."""

    def __init__(self):
        self.reqs = []      # dicts: tag, kind, sock, pkt, port, sent, reply_at

    def send(self, tag, kind, pkt, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.setblocking(False)
        r = {"tag": tag, "kind": kind, "sock": s, "pkt": pkt, "port": port, "sent": time.monotonic(),
             "reply_at": None, "code": None}
        s.sendto(pkt, ("127.0.0.1", port))
        self.reqs.append(r)
        return r

    def resend(self, r):
        r["sock"].sendto(r["pkt"], ("127.0.0.1", r["port"]))

    def collect(self, until):
        """Read replies until monotonic time `until`."""
        by_fd = {r["sock"].fileno(): r for r in self.reqs}
        while True:
            left = until - time.monotonic()
            if left <= 0:
                break
            rd, _, _ = select.select(list(by_fd), [], [], min(left, 0.05))
            for fd in rd:
                r = by_fd[fd]
                try:
                    data = r["sock"].recv(4096)
                except BlockingIOError:
                    continue
                if r["reply_at"] is None:
                    r["reply_at"] = time.monotonic()
                    r["code"] = data[0]

    def close(self):
        for r in self.reqs:
            r["sock"].close()

    def answered(self, kind=None):
        return [r for r in self.reqs if r["reply_at"] is not None and (kind is None or r["kind"] == kind)]


# --------------------------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------------------------

PY_MODULE = '''
import time
OUT = "%(seen)s"

def _run(kind, p):
    d = dict(p)
    ms = int(d.get("NAS-Port", "0"))
    with open(OUT, "a") as f:
        f.write("%%.6f\\t%%s\\t%%s\\n" %% (time.time(), kind, d.get("NAS-Identifier", "-")))
    if ms:
        time.sleep(ms / 1000.0)
    return 2  # ok

def authorize(p):
    return _run("auth", p)

def accounting(p):
    return _run("acct", p)

def refused(p):
    return _run("refused", p)
'''


class Server:
    def __init__(self, scen, max_queue_time=0, session_queues=False, max_requests=16384,
                 max_queue_size=65536, cleanup_delay=0, max_request_time=30):
        self.d = os.path.join(W, scen)
        os.makedirs(os.path.join(self.d, "run"), exist_ok=True)
        os.makedirs(os.path.join(self.d, "py"), exist_ok=True)
        self.seen = os.path.join(self.d, "seen.tsv")
        open(self.seen, "w").close()
        self.log = os.path.join(self.d, "radiusd.log")
        self.sock = os.path.join(self.d, "run", "control.sock")
        with open(os.path.join(self.d, "py", "sleeper.py"), "w") as f:
            f.write(PY_MODULE % {"seen": self.seen})
        conf = """
prefix = /usr
raddbdir = {d}
confdir = {d}
run_dir = {d}/run
logdir = {d}
libdir = {libdir}
pidfile = {d}/run/radiusd.pid
max_request_time = {max_request_time}
max_queue_time = {max_queue_time}
cleanup_delay = {cleanup_delay}
max_requests = {max_requests}
hostname_lookups = no
security {{
	allow_core_dumps = no
	require_message_authenticator = no
	limit_proxy_state = no
	status_server = yes
}}
log {{
	destination = files
	file = {d}/radiusd.log
}}
thread pool {{
	start_servers = 1
	max_servers = 1
	min_spare_servers = 0
	max_spare_servers = 1
	max_queue_size = {max_queue_size}
	session_queues = {session_queues}
}}
client localhost {{
	ipaddr = 127.0.0.1
	secret = right
	require_message_authenticator = no
	limit_proxy_state = no
}}
modules {{
	python3 sleeper {{
		python_path = "{d}/py"
		module = sleeper
		mod_authorize = ${{.module}}
		func_authorize = authorize
		mod_accounting = ${{.module}}
		func_accounting = accounting
	}}
	python3 refused_log {{
		python_path = "{d}/py"
		module = sleeper
		mod_authorize = ${{.module}}
		func_authorize = refused
	}}
}}
listen {{
	type = control
	socket = {d}/run/control.sock
	mode = ro
}}
server main {{
	listen {{
		type = auth
		ipaddr = 127.0.0.1
		port = {auth}
		refused_virtual_server = refused
	}}
	listen {{
		type = acct
		ipaddr = 127.0.0.1
		port = {acct}
	}}
	authorize {{
		sleeper
		update control {{
			&Auth-Type := Accept
		}}
	}}
	authenticate {{
	}}
	preacct {{
	}}
	accounting {{
		sleeper
	}}
}}
server refused {{
	authorize {{
		refused_log
	}}
}}
""".format(d=self.d, libdir=LIBDIR, max_queue_time=max_queue_time, cleanup_delay=cleanup_delay,
           max_requests=max_requests, max_queue_size=max_queue_size, max_request_time=max_request_time,
           session_queues="yes" if session_queues else "no", auth=AUTH_PORT, acct=ACCT_PORT)
        with open(os.path.join(self.d, "radiusd.conf"), "w") as f:
            f.write(conf)
        with open(os.path.join(self.d, "dictionary"), "w") as f:
            f.write("$INCLUDE %s/dictionary\n" % DICTDIR)
        self.proc = None

    def start(self, args=("-f",)):
        self.proc = subprocess.Popen([RADIUSD] + list(args) + ["-d", self.d, "-n", "radiusd"],
                                     stdout=open(os.path.join(self.d, "stdout.log"), "w"),
                                     stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if os.path.exists(self.sock):
                time.sleep(0.3)
                return True
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        say("radiusd did not start, see %s" % self.d)
        return False

    def stats(self):
        out = subprocess.run([RADMIN, "-f", self.sock, "-e", "stats queue"], capture_output=True,
                             text=True, timeout=10).stdout
        return {k: int(v) for k, v in re.findall(r"^(\w+)\s+(\d+)$", out, re.M)}

    def rss_kb(self):
        with open("/proc/%d/status" % self.proc.pid) as f:
            return int(re.search(r"VmRSS:\s+(\d+)", f.read()).group(1))

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def seen_order(self):
        with open(self.seen) as f:
            return [line.rstrip("\n").split("\t")[2] for line in f if line.strip()]

    def stdout_text(self):
        with open(os.path.join(self.d, "stdout.log"), errors="replace") as f:
            return f.read()

    def log_text(self):
        with open(self.log, errors="replace") as f:
            return f.read()


OVERLOAD_RE = re.compile(r"Overload: expired auth=(\d+) acct=(\d+) other=(\d+); "
                         r"max_requests auth=(\d+) acct=(\d+) other=(\d+); "
                         r"queue_full auth=(\d+) acct=(\d+) other=(\d+); table=(\d+)$", re.M)


# --------------------------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------------------------

def burst(c, n, sleep_ms, prefix="r"):
    for i in range(n):
        c.send("%s%03d" % (prefix, i), "auth", access_request(i % 256, "%s%03d" % (prefix, i), sleep_ms), AUTH_PORT)


def scen_burst():
    """A burst larger than the server handles within Q: every request is answered or expired,
    answered + expired = sent, and nothing is answered later than Q + service."""
    q, svc, n = 2, 100, 60
    s = Server("burst", max_queue_time=q)
    if not s.start():
        return record("burst", "start", "up", "down", False)
    c = Client()
    burst(c, n, svc)
    c.collect(time.monotonic() + q + 3)
    st = s.stats()
    ans = c.answered()
    worst = max(r["reply_at"] - r["sent"] for r in ans) if ans else 0
    record("burst", "some answered, some expired", "0<answered<%d" % n, len(ans), 0 < len(ans) < n)
    record("burst", "answered + expired_auth = sent", n, len(ans) + st.get("expired_auth", -1),
           len(ans) + st.get("expired_auth", -1) == n)
    record("burst", "slowest reply <= Q + service + 0.3 s", "<= %.1f" % (q + svc / 1000 + 0.3),
           "%.3f" % worst, worst <= q + svc / 1000 + 0.3)
    # Every request which was answered was taken by the worker before its deadline.
    record("burst", "handled = answered", len(ans), len(s.seen_order()), len(s.seen_order()) == len(ans))
    record("burst", "warning logged", "Discarding request", "", "Discarding request" in s.log_text())
    c.close()
    s.stop()


def scen_retransmit():
    """A request which expired is gone from the request hash: its retransmission is a new
    request, and is answered."""
    s = Server("retransmit", max_queue_time=1)
    if not s.start():
        return record("retransmit", "start", "up", "down", False)
    c = Client()
    a = c.send("A", "auth", access_request(1, "A", 1500), AUTH_PORT)
    b = c.send("B", "auth", access_request(2, "B", 10), AUTH_PORT)
    c.collect(a["sent"] + 1.8)
    record("retransmit", "B expired: no reply before the retransmission", None, b["reply_at"],
           b["reply_at"] is None)
    exp = s.stats().get("expired_auth")
    record("retransmit", "expired_auth = 1", 1, exp, exp == 1)
    t = time.monotonic()
    c.resend(b)
    c.collect(t + 1.5)
    record("retransmit", "retransmission of B answered", "answered",
           "%.3f s after resend" % (b["reply_at"] - t) if b["reply_at"] else None,
           b["reply_at"] is not None and b["reply_at"] > t)
    record("retransmit", "A answered", "answered", a["reply_at"] is not None, a["reply_at"] is not None)
    record("retransmit", "B handled once", 1, s.seen_order().count("B"), s.seen_order().count("B") == 1)
    c.close()
    s.stop()


def scen_running():
    """A request which a thread has taken is never discarded by max_queue_time (a 3 s push wait
    with Q = 1); the request behind it is."""
    s = Server("running", max_queue_time=1)
    if not s.start():
        return record("running", "start", "up", "down", False)
    c = Client()
    p = c.send("push", "auth", access_request(1, "push", 3000), AUTH_PORT)
    time.sleep(0.1)
    b = c.send("behind", "auth", access_request(2, "behind", 10), AUTH_PORT)
    c.collect(p["sent"] + 4)
    took = p["reply_at"] - p["sent"] if p["reply_at"] else None
    record("running", "3 s request answered", ">= 3.0 s", took, took is not None and took >= 3.0)
    record("running", "request behind it expired", None, b["reply_at"], b["reply_at"] is None)
    st = s.stats()
    record("running", "expired_auth = 1", 1, st.get("expired_auth"), st.get("expired_auth") == 1)
    c.close()
    s.stop()


def scen_noqueuetime():
    """max_queue_time = 0: as before, everything is answered, however late."""
    svc, n = 100, 40
    s = Server("noqueuetime", max_queue_time=0)
    if not s.start():
        return record("noqueuetime", "start", "up", "down", False)
    c = Client()
    burst(c, n, svc)
    c.collect(time.monotonic() + n * svc / 1000 + 2)
    ans = c.answered()
    worst = max(r["reply_at"] - r["sent"] for r in ans) if ans else 0
    st = s.stats()
    record("noqueuetime", "all answered", n, len(ans), len(ans) == n)
    record("noqueuetime", "slowest reply as late as the queue", ">= %.1f" % (n * svc / 1000 - 0.5),
           "%.3f" % worst, worst >= n * svc / 1000 - 0.5)
    record("noqueuetime", "nothing expired", 0, st.get("expired_auth"), st.get("expired_auth") == 0)
    c.close()
    s.stop()


def scen_clamp():
    """max_queue_time is clamped below max_request_time."""
    s = Server("clamp", max_queue_time=30, max_request_time=30)
    out = subprocess.run([RADIUSD, "-XC", "-d", s.d, "-n", "radiusd"], capture_output=True, text=True)
    text = out.stdout + out.stderr
    ok = 'forcing to "max_queue_time = 29"' in text
    record("clamp", "max_queue_time = 30 with max_request_time = 30", "forced to 29",
           "forced to 29" if ok else text[-200:], ok)


def send_mix(c):
    """blocker, then (in this arrival order, 10 ms apart between groups): 3 new, 3 acct,
    2 new, 3 with State and a forged Message-Authenticator, 3 with State and none,
    5 with State and a valid one."""
    def group(tags, kind, make, port):
        for i, t in enumerate(tags):
            c.send(t, kind, make(i, t), port)
        time.sleep(0.01)

    c.send("blk", "auth", access_request(0, "blk", 400), AUTH_PORT)
    time.sleep(0.05)
    group(["new0", "new1", "new2"], "auth", lambda i, t: access_request(10 + i, t, 20), AUTH_PORT)
    group(["acct0", "acct1", "acct2"], "acct", lambda i, t: accounting_request(50 + i, t, 20), ACCT_PORT)
    group(["new3", "new4"], "auth", lambda i, t: access_request(13 + i, t, 20), AUTH_PORT)
    group(["forged%d" % i for i in range(3)], "auth",
          lambda i, t: access_request(20 + i, t, 20, state=os.urandom(16), ma="forged"), AUTH_PORT)
    group(["noma%d" % i for i in range(3)], "auth",
          lambda i, t: access_request(30 + i, t, 20, state=os.urandom(16), ma=None), AUTH_PORT)
    group(["cont%d" % i for i in range(5)], "auth",
          lambda i, t: access_request(40 + i, t, 20, state=os.urandom(16)), AUTH_PORT)


def scen_continuation():
    """session_queues: an Access-Request with State and a valid Message-Authenticator goes ahead
    of new work; State with a forged Message-Authenticator (handled by the refused server), or
    without one, does not; the rest, accounting included, keeps arrival order.  Without
    session_queues: arrival order on the auth queue, accounting after all of it."""
    new_a, acct, new_b = ["new0", "new1", "new2"], ["acct0", "acct1", "acct2"], ["new3", "new4"]
    forged, noma = ["forged%d" % i for i in range(3)], ["noma%d" % i for i in range(3)]
    cont = ["cont%d" % i for i in range(5)]
    for sq in (True, False):
        name = "continuation" if sq else "continuation_off"
        s = Server(name, max_queue_time=0, session_queues=sq)
        if not s.start():
            return record(name, "start", "up", "down", False)
        c = Client()
        send_mix(c)
        c.collect(time.monotonic() + 3)
        order = s.seen_order()
        if sq:
            want = ["blk"] + cont + new_a + acct + new_b + forged + noma
        else:
            want = ["blk"] + new_a + new_b + forged + noma + cont + acct
        record(name, "dequeue order", " ".join(want), " ".join(order), order == want)
        forged_replies = sum(1 for r in c.reqs if r["tag"].startswith("forged") and r["reply_at"])
        record(name, "forged MA: no reply", 0, forged_replies, forged_replies == 0)
        c.close()
        s.stop()


def scen_mixed():
    """session_queues: in an overload burst of auth and accounting (1:2), accounting gets its
    share of arrivals; without it, auth goes first and accounting is starved."""
    q, svc = 2, 40
    for sq in (True, False):
        name = "mixed" if sq else "mixed_off"
        s = Server(name, max_queue_time=q, session_queues=sq)
        if not s.start():
            return record(name, "start", "up", "down", False)
        c = Client()
        for i in range(50):
            c.send("a%d" % i, "auth", access_request(i, "a%d" % i, svc), AUTH_PORT)
            c.send("c%da" % i, "acct", accounting_request(i, "c%da" % i, svc), ACCT_PORT)
            c.send("c%db" % i, "acct", accounting_request(100 + i, "c%db" % i, svc), ACCT_PORT)
        c.collect(time.monotonic() + q + 2)
        st = s.stats()
        a, ac = len(c.answered("auth")), len(c.answered("acct"))
        share = ac / (a + ac) if a + ac else 0
        expired = st.get("expired_auth", 0) + st.get("expired_acct", 0)
        record(name, "answered + expired = sent", 150, a + ac + expired, a + ac + expired == 150)
        if sq:
            # 2/3 of what is sent is accounting.  When both sockets are backlogged (a slow
            # main thread, e.g. under ASan), the main thread reads them in turn, and the
            # share of what reaches the queue is nearer 1/2.
            record(name, "accounting share of answers ~ arrivals", "0.4..0.85",
                   "auth=%d acct=%d share=%.2f" % (a, ac, share), 0.4 <= share <= 0.85)
        else:
            record(name, "baseline: accounting starved", "share < 0.2",
                   "auth=%d acct=%d share=%.2f" % (a, ac, share), share < 0.2)
        c.close()
        s.stop()


def scen_status():
    """session_queues: Status-Server still goes first."""
    s = Server("status", max_queue_time=0, session_queues=True)
    if not s.start():
        return record("status", "start", "up", "down", False)
    c = Client()
    c.send("blk", "auth", access_request(0, "blk", 300), AUTH_PORT)
    time.sleep(0.05)
    for i in range(10):
        c.send("new%d" % i, "auth", access_request(10 + i, "new%d" % i, 50), AUTH_PORT)
    for i in range(3):
        c.send("cont%d" % i, "auth", access_request(40 + i, "cont%d" % i, 50, state=os.urandom(16)), AUTH_PORT)
    st = c.send("status", "status", status_server(99), AUTH_PORT)
    c.collect(time.monotonic() + 1.5)
    others = [r["reply_at"] for r in c.reqs if r["tag"] != "blk" and r is not st and r["reply_at"]]
    ok = st["reply_at"] is not None and all(st["reply_at"] < t for t in others)
    record("status", "Status-Server answered before queued requests", "first",
           "%.3f s" % (st["reply_at"] - st["sent"]) if st["reply_at"] else None, ok)
    c.close()
    s.stop()


def scen_maxreq():
    """Refusals at max_requests are counted, and the counters reach the log line every 10 s
    and at exit."""
    n = 30
    s = Server("maxreq", max_queue_time=0, max_requests=5, cleanup_delay=0)
    if not s.start():
        return record("maxreq", "start", "up", "down", False)
    c = Client()
    burst(c, n, 50)
    c.collect(time.monotonic() + n * 0.05 + 1)
    st = s.stats()
    ans = len(c.answered())
    record("maxreq", "answered + max_requests_auth = sent", n, ans + st.get("max_requests_auth", -1),
           ans + st.get("max_requests_auth", -1) == n and ans < n)
    record("maxreq", "requests_in_table back to 0", 0, st.get("requests_in_table"), st.get("requests_in_table") == 0)
    time.sleep(10.5)
    lines = OVERLOAD_RE.findall(s.log_text())
    ok = bool(lines) and int(lines[-1][3]) == st.get("max_requests_auth")
    record("maxreq", "periodic Overload line", "max_requests auth=%s" % st.get("max_requests_auth"),
           lines[-1] if lines else None, ok)
    before = len(lines)
    time.sleep(10.5)
    lines = OVERLOAD_RE.findall(s.log_text())
    record("maxreq", "no line when nothing moved", before, len(lines), len(lines) == before)
    s.stop()
    lines = OVERLOAD_RE.findall(s.log_text())
    record("maxreq", "final line at exit", before + 1, len(lines), len(lines) == before + 1)
    c.close()


def scen_queuefull():
    """A request which the queue refuses is counted and freed: with a full queue for 60 s, the
    server's memory stays flat."""
    n = 20
    s = Server("queuefull", max_queue_time=0, max_queue_size=2)
    if not s.start():
        return record("queuefull", "start", "up", "down", False)
    c = Client()
    burst(c, n, 100)
    c.collect(time.monotonic() + 3)
    st = s.stats()
    ans = len(c.answered())
    record("queuefull", "answered + queue_full_auth = sent", n, ans + st.get("queue_full_auth", -1),
           ans + st.get("queue_full_auth", -1) == n and ans < n)
    c.close()

    # Flood: 400 Access-Requests/s for 60 s against a worker which handles 50/s.
    socks = []
    for _ in range(100):
        k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        k.bind(("127.0.0.1", 0))
        k.setblocking(False)
        socks.append(k)
    pkts = [access_request(i % 256, "f", 20) for i in range(256)]
    rss = {}
    start = time.monotonic()
    sent = 0
    while True:
        el = time.monotonic() - start
        if el >= 60:
            break
        for sec in (5, 30, 59):
            if el >= sec and sec not in rss:
                rss[sec] = s.rss_kb()
        want = int(el * 400)
        while sent < want:
            k = socks[(sent // 256) % len(socks)]
            try:
                k.sendto(pkts[sent % 256], ("127.0.0.1", AUTH_PORT))
            except BlockingIOError:
                pass
            sent += 1
        for k in socks:
            try:
                while k.recv(4096):
                    pass
            except BlockingIOError:
                pass
        time.sleep(0.005)
    st = s.stats()
    grow = rss.get(59, 0) - rss.get(5, 0)
    record("queuefull", "flood: queue_full_auth counted", "> 10000", st.get("queue_full_auth"),
           st.get("queue_full_auth", 0) > 10000)
    record("queuefull", "flood: RSS growth 5 s -> 59 s < 16 MiB", "< 16384 kB",
           "%s kB (%s)" % (grow, rss), grow < 16384)
    for k in socks:
        k.close()
    s.stop()


def wait_for(fn, timeout):
    """Poll fn() until it returns something true, or timeout; return (value, seconds)."""
    start = time.monotonic()
    while True:
        v = fn()
        if v or time.monotonic() - start >= timeout:
            return v, time.monotonic() - start
        time.sleep(0.1)


def scen_idle():
    """Debug mode: an idle server prints "Ready to process requests" and does not wake up (the
    overload log timer is armed only by a drop); a drop still gives one Overload line about
    10 s later, after which the server is idle again.  With "-X" (no threads) and "-f -xx"."""
    for name, args in (("idle_X", ["-X", "-l", "stdout"]), ("idle_fxx", ["-f", "-xx", "-l", "stdout"])):
        s = Server(name, max_queue_time=0, max_requests=2, cleanup_delay=5)
        if not s.start(args):
            record(name, "start", "up", "down", False)
            continue
        ready, _ = wait_for(lambda: "Ready to process requests" in s.stdout_text(), 10)
        record(name, "Ready to process requests", "printed", ready, ready)
        mark = len(s.stdout_text())
        time.sleep(22)
        wakes = s.stdout_text()[mark:].count("Waking up in")
        record(name, "idle 22 s: no wake-ups", 0, wakes, wakes == 0)

        c = Client()
        burst(c, 10, 0)
        t_drop = time.monotonic()
        c.collect(t_drop + 1)
        st = s.stats()
        drops = st.get("max_requests_auth", 0)
        line, took = wait_for(lambda: OVERLOAD_RE.findall(s.stdout_text()), 14)
        took += 1  # the collect() above
        record(name, "Overload line ~10 s after a drop", "9.5..12 s, max_requests auth=%d" % drops,
               "%.1f s, %s" % (took, line[-1][3] if line else None),
               bool(line) and 9.5 <= took <= 12 and drops > 0 and int(line[-1][3]) == drops)
        # The server says it right after the line, often before we see the line.
        def ready_after_line():
            text = s.stdout_text()
            m = list(OVERLOAD_RE.finditer(text))
            return bool(m) and "Ready to process requests" in text[m[0].end():]
        again, _ = wait_for(ready_after_line, 10)
        record(name, "Ready again after the drop", "printed", again, again)
        time.sleep(12)
        n = len(OVERLOAD_RE.findall(s.stdout_text()))
        record(name, "no further line while idle", 1, n, n == 1)
        c.close()
        s.stop()


SCENARIOS = {
    "burst": scen_burst, "retransmit": scen_retransmit, "running": scen_running,
    "noqueuetime": scen_noqueuetime, "clamp": scen_clamp, "continuation": scen_continuation,
    "mixed": scen_mixed, "status": scen_status, "maxreq": scen_maxreq, "queuefull": scen_queuefull,
    "idle": scen_idle,
}


def main():
    os.makedirs(W, exist_ok=True)
    names = sys.argv[2:] or list(SCENARIOS)
    for name in names:
        say("scenario %s" % name)
        SCENARIOS[name]()
    with open(os.path.join(W, "results.tsv"), "w") as f:
        f.write("scenario\tcase\texpected\tactual\tverdict\n")
        for row in RESULTS:
            f.write("\t".join(x.replace("\t", " ") for x in row) + "\n")
    fails = sum(1 for r in RESULTS if r[4] != "PASS")
    say("%d cases, %d failed" % (len(RESULTS), fails))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
