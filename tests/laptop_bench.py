#!/usr/bin/env python3
"""Mustela laptop test: every provider and protocol, Automatic's comparison, the kill switch, DNS,
throughput, memory and idle CPU. Needs the kill switch off and VPN disconnected at the start.
usage: bench.py MUSTELA_BIN LABEL OUT.jsonl [RUNS] [case,case,... | all]
Drives the app's own `--request`. Each result is one JSON line in OUT; `summary` lines are medians."""
import json, os, random, re, signal, socket, statistics as st, struct, subprocess, sys, time

BIN, LABEL, OUT = sys.argv[1:4]
RUNS = int(sys.argv[4]) if len(sys.argv) > 4 else 3
ONLY = sys.argv[5].split(",") if len(sys.argv) > 5 and sys.argv[5] != "all" else None
NAMES = "wikipedia.org github.com mozilla.org kernel.org archlinux.org debian.org rust-lang.org python.org cloudflare.com quad9.net proton.me riseup.net reddit.com bbc.co.uk apple.com microsoft.com amazon.com netflix.com gnu.org ubuntu.com".split()
CASES = {  # name: (provider, enroll args or None, connect options)
 "warp-wg": ("warp", None, "endpoint/wireguard/default"),
 "warp-masque": ("warp", None, "endpoint/masque/default"),
 "proton-wg": ("proton", ("auto", "wireguard"), "endpoint/wireguard/default"),
 "proton-stealth": ("proton", ("auto", "stealth"), "endpoint/stealth/default"),
 "riseup-udp": ("riseup", None, "auto/udp/default"),
 "riseup-tcp": ("riseup", None, "auto/tcp/default"),
 "vpngate-udp": ("vpngate", None, "auto/udp/default"),
 "windscribe": ("windscribe", ("auto", ""), "endpoint/wireguard/default"),
 "layer-masque-riseup": ("riseup", None, "masque>auto/udp/default"),
 "layer-masque-proton": ("proton", ("auto", "wireguard"), "masque>endpoint/wireguard/default"),
 "layer-stealth-warp": ("warp", None, "stealth>endpoint/masque/default"),
 "layer-stealth-riseup": ("riseup", None, "stealth>auto/udp/default"),
 **{f"dns-{p}-{m}": ("warp", None, f"endpoint/wireguard/{p}-{m}") for p, m in
    [("auto","auto"),("quad9","h3"),("quad9","h2"),("quad9","dot"),("quad9","dnscrypt"),("adguard","doq"),("cloudflare","dot")]},
}
rows = []
def emit(**row):
    row = dict(label=LABEL, at=time.strftime("%H:%M:%S"), **row); rows.append(row)
    with open(OUT, "a") as f: f.write(json.dumps(row) + "\n")
    print(json.dumps(row), flush=True)

def req(*args, timeout=100):
    t = time.monotonic()
    try:
        p = subprocess.run([BIN, "--request", *args], capture_output=True, text=True, timeout=timeout)
        out, err = p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired: out, err = "", "timed out"
    ms = round((time.monotonic() - t) * 1000)
    try: reply = json.loads(out.splitlines()[-1])
    except Exception: reply = {"ok": False, "message": out[-200:] or err[-200:]}
    return ms, reply, err

def query(name, server=("127.0.0.53", 53), timeout=3):
    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout); t = time.monotonic()
        try:
            s.sendto(q, server); r = s.recv(4096)
            return (time.monotonic() - t) * 1000 if r[:2] == q[:2] and r[3] & 15 in (0, 3) else None
        except OSError: return None

def dns(n=40):
    tag = f"m{random.randrange(10**7)}"
    v = [query(f"{tag}{i}.{NAMES[i % len(NAMES)]}") for i in range(n)]
    ok = sorted(x for x in v if x is not None)
    return dict(dns_first=round(v[0]) if v[0] else None, dns_p50=round(ok[len(ok)//2]) if ok else None,
                dns_p90=round(ok[int(len(ok)*.9)]) if ok else None, dns_fail=v.count(None))

def ping(host="1.1.1.1"):
    p = subprocess.run(["ping", "-c", "8", "-i", "0.2", "-W", "1", "-q", host], capture_output=True, text=True).stdout
    m, l = re.search(r"= [\d.]+/([\d.]+)", p), re.search(r"([\d.]+)% packet loss", p)
    return dict(ping=float(m[1]) if m else None, loss=float(l[1]) if l else None)

def curl(*args, t=8):
    return subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", str(t), *args], capture_output=True, text=True)
def speed():
    down = curl("-w", "%{speed_download} %{size_download} %{http_code}", "https://speed.cloudflare.com/__down?bytes=99000000").stdout.split()
    source = "cloudflare"
    if len(down) < 3 or down[2] != "200":  # rate limited on a shared exit
        down = curl("-w", "%{speed_download} %{size_download} %{http_code}", "https://cachefly.cachefly.net/100mb.test").stdout.split(); source = "cachefly"
    up = subprocess.run("head -c 40000000 /dev/zero | curl -s -o /dev/null -m 6 -w %{speed_upload} --data-binary @- https://speed.cloudflare.com/__up",
        shell=True, capture_output=True, text=True).stdout
    mb = lambda v: round(float(v) * 8 / 1e6) if v else None
    return dict(down=mb(down[0]) if len(down) == 3 and down[2] == "200" else None, down_from=source, up=mb(up))

def service_pid(): return subprocess.run(["systemctl", "show", "-P", "MainPID", "mustela"], capture_output=True, text=True).stdout.strip()
def usage(seconds=20):
    pid = service_pid()
    def cpu(): f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split(); return int(f[11]) + int(f[12])
    def switches():
        # Per thread, so one that ended in between does not count against the rest.
        out = {}
        for t in os.listdir(f"/proc/{pid}/task"):
            try: out[t] = sum(int(l.split()[1]) for l in open(f"/proc/{pid}/task/{t}/status") if "ctxt_switches" in l)
            except OSError: pass
        return out
    a, w = cpu(), switches(); time.sleep(seconds)
    text = open(f"/proc/{pid}/status").read()
    g = lambda k: int(re.search(k + r":\s+(\d+)", text)[1])
    return dict(cpu_pct=round((cpu() - a) / os.sysconf("SC_CLK_TCK") / seconds * 100, 2), wakes_s=round(sum(n - w.get(t, 0) for t, n in switches().items()) / seconds, 1),
                rss_mb=round(g("VmRSS") / 1024, 1), anon_mb=round(g("RssAnon") / 1024, 1), threads=g("Threads"))

def down(provider="warp"):
    return req("disconnect", provider, "", timeout=60)
def reachable(): return curl("-I", "https://1.1.1.1/", t=2).returncode == 0
def bare_dns(): return query("example.com", ("9.9.9.9", 53), 1.5) is not None

def connect(provider, enroll, options):
    enroll_ms = 0
    if enroll:
        enroll_ms, reply, _ = req(f"{provider}_enroll", *enroll)
        if not reply.get("ok"): return enroll_ms, 0, reply
    ms, reply, _ = req("connect", provider, options)
    return enroll_ms, ms, reply

def case(name):
    provider, enroll, options = CASES[name]
    for run in range(RUNS):
        time.sleep(1.5)
        enroll_ms, ms, reply = connect(provider, enroll, options)
        row = dict(case=name, run=run, ok=bool(reply.get("ok")), enroll_ms=enroll_ms, connect_ms=ms)
        if row["ok"]:
            row.update(dns()); row.update(ping())
            if not name.startswith("dns-"): row.update(speed())
            if run == 0 and not name.startswith("dns-"): row.update(usage())
        else: row["error"] = str(reply.get("message") or reply)[:300]
        d_ms, d, _ = down(provider)
        row.update(disconnect_ms=d_ms, disconnect_ok=bool(d.get("ok")))
        t = time.monotonic()
        while not reachable() and time.monotonic() - t < 10: time.sleep(.05)
        row["online_again_ms"] = round((time.monotonic() - t) * 1000)
        emit(**row)
        if not row["ok"] and run == 1: break  # failed twice: enough to report

def automatic():
    for run in range(RUNS + 2):
        time.sleep(1)
        ms, reply, err = req("auto_pick", "auto", "auto")
        emit(case="auto-pick", run=run, ok=bool(reply.get("ok")), pick_ms=ms, provider=reply.get("provider"), protocol=reply.get("protocol"),
             region=reply.get("region"), error=None if reply.get("ok") else str(reply)[:300], log=err[-1500:])

def kill_switch():
    for run in range(RUNS):
        on, a, _ = req("lock_on"); blocked = not reachable(); dns_blocked = not bare_dns()
        ms, c, _ = req("connect", "warp", "endpoint/wireguard/default/guard"); through = reachable()
        d, _, _ = req("disconnect", "warp", ""); still = not reachable(); still_dns = not bare_dns()
        off, b, _ = req("lock_off"); back = reachable()
        emit(case="kill-switch", run=run, ok=bool(a.get("ok") and b.get("ok") and c.get("ok")) and blocked and dns_blocked and still and still_dns and through and back,
             on_ms=on, off_ms=off, connect_ms=ms, disconnect_ms=d, blocked=blocked, dns_blocked=dns_blocked, through=through,
             blocked_after_disconnect=still, dns_blocked_after_disconnect=still_dns, back=back, error=None if c.get("ok") else str(c)[:200])
    ms, c, _ = req("connect", "warp", "endpoint/wireguard/default")
    for run in range(max(RUNS, 10)):
        on, a, _ = req("lock_on"); up = reachable(); named = curl("-I", "https://example.com/", t=4).returncode == 0
        off, b, _ = req("lock_off")
        emit(case="kill-switch-connected", run=run, ok=bool(a.get("ok") and b.get("ok")) and up and named, on_ms=on, off_ms=off, by_address=up, by_name=named)
    down()
    req("lock_on")
    for run in range(RUNS):
        pick, reply, err = req("auto_pick", "auto", "auto")
        emit(case="auto-pick-locked", run=run, ok=bool(reply.get("ok")), pick_ms=pick, provider=reply.get("provider"), protocol=reply.get("protocol"), log=err[-1500:])
    req("lock_off")

def summary():
    for name in dict.fromkeys(r["case"] for r in rows):
        r = [x for x in rows if x["case"] == name]; good = [x for x in r if x["ok"]]
        keys = [k for k in dict.fromkeys(k for x in good for k in x) if k not in ("run", "ok") and any(type(x.get(k)) in (int, float) for x in good)]
        with open(OUT, "a") as f:
            line = json.dumps(dict(summary=name, label=LABEL, ok=f"{len(good)}/{len(r)}", **{k: round(st.median([x[k] for x in good if x.get(k) is not None]), 1) for k in keys}))
            f.write(line + "\n"); print(line)

def stop(*_): raise SystemExit(1)
signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGHUP, signal.SIG_IGN)
try:
    want = lambda n: ONLY is None or n in ONLY
    if want("idle"): emit(case="idle-disconnected", ok=True, **usage(30))
    if want("line"): emit(case="line-no-vpn", ok=True, **dns(), **ping(), **speed())
    if want("auto"): automatic()
    for name in CASES:
        if want(name): case(name)
    if want("kill"): kill_switch()
finally:
    down(); req("lock_off"); summary()
