#!/usr/bin/env python3
"""Mustela VPN speed bench: connect, encrypted-DNS latency, disconnect (Linux, service installed).
usage: bench.py MUSTELA_BIN LABEL RUNS provider:settings [provider:settings ...]
Prints one JSON line per run and a summary table."""
import json, os, random, socket, statistics, struct, subprocess, sys, time, concurrent.futures as cf

BIN, LABEL, RUNS = sys.argv[1], sys.argv[2], int(sys.argv[3])
CASES = [c.split(":", 1) for c in sys.argv[4:]]
FWD = ("127.0.0.2", 5053)
NAMES = ["wikipedia.org","github.com","mozilla.org","kernel.org","archlinux.org","debian.org","rust-lang.org",
 "python.org","cloudflare.com","quad9.net","proton.me","riseup.net","reddit.com","bbc.co.uk","nytimes.com",
 "apple.com","microsoft.com","amazon.com","netflix.com","spotify.com","stackoverflow.com","gnu.org",
 "fedoraproject.org","ubuntu.com","gitlab.com","duckduckgo.com","openstreetmap.org","imdb.com","twitch.tv","yahoo.com"]

def req(*args, timeout=90):
    t = time.monotonic()
    try: p = subprocess.run([BIN, "--request", *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired: return (time.monotonic() - t) * 1000, False, "timed out"
    ms = (time.monotonic() - t) * 1000
    try: ok = json.loads(p.stdout.strip().splitlines()[-1]).get("ok", False)
    except Exception: ok = False
    return ms, ok, (p.stdout.strip()[-300:] or p.stderr.strip()[-300:])

def query(name, qtype=1, timeout=5):
    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    t = time.monotonic()
    try:
        s.sendto(q, FWD); r, _ = s.recvfrom(4096)
        ms = (time.monotonic() - t) * 1000
        return ms if r[:2] == q[:2] and (r[3] & 15) in (0, 3) else None
    except Exception: return None
    finally: s.close()

def pct(v, p):
    v = sorted(x for x in v if x is not None)
    return round(v[min(len(v) - 1, int(len(v) * p))], 1) if v else None

def dns_bench(tag):
    first = query(f"{tag}-first.example.com")
    seq = [query(f"{tag}-{i}.{random.choice(NAMES)}") for i in range(20)]
    with cf.ThreadPoolExecutor(50) as ex:
        burst = list(ex.map(lambda i: query(f"{tag}-b{i}.{NAMES[i % len(NAMES)]}"), range(50)))
    time.sleep(35)  # idle past typical upstream idle timeouts
    after_idle = query(f"{tag}-idle.example.com")
    return dict(first=round(first, 1) if first else None, seq_p50=pct(seq, .5), seq_p90=pct(seq, .9),
                seq_fail=seq.count(None), burst_p50=pct(burst, .5), burst_p90=pct(burst, .9),
                burst_max=pct(burst, 1), burst_fail=burst.count(None),
                after_idle=round(after_idle, 1) if after_idle else None)

def stall_probe(tag, count):
    """Sequential queries on one upstream connection; lists the slow ones by index."""
    times = [query(f"{tag}-s{i}.{NAMES[i % len(NAMES)]}") for i in range(count)]
    return [(i, round(t)) for i, t in enumerate(times) if t is None or t > 400]

def ping(host="9.9.9.9"):
    p = subprocess.run(["ping", "-c", "5", "-i", "0.2", "-q", host], capture_output=True, text=True)
    line = [l for l in p.stdout.splitlines() if "min/avg" in l]
    return float(line[0].split("=")[1].split("/")[1]) if line else None

def lookup_ms(name, limit=10, retry=True):
    """Time until the system resolver answers name (retrying while it fails)."""
    t = time.monotonic()
    if not retry:  # any answer or error counts: unique names can be slow upstream
        try: socket.getaddrinfo(name, 443, socket.AF_INET)
        except Exception: pass
        return round((time.monotonic() - t) * 1000)
    while time.monotonic() - t < limit:
        try: socket.getaddrinfo(name, 443, socket.AF_INET); break
        except socket.gaierror as error:
            if error.errno == socket.EAI_NONAME: break  # NXDOMAIN is an answer
            time.sleep(0.05)
        except Exception: time.sleep(0.05)
    return round((time.monotonic() - t) * 1000)

# Plain DNS with no VPN, to compare "dns_back" against.
print(json.dumps(dict(label=LABEL, idle_unique=lookup_ms(f"m{random.randrange(10**6)}-idle.{random.choice(NAMES)}", retry=False),
                      idle_popular=lookup_ms("wikipedia.org"))), flush=True)
rows = []
for provider, settings in CASES:
    for run in range(RUNS):
        req("disconnect", provider, "", timeout=30)
        time.sleep(2)
        c_ms, c_ok, c_out = req("connect", provider, settings)
        row = dict(label=LABEL, provider=provider, settings=settings, run=run, connect_ms=round(c_ms), connect_ok=c_ok)
        if c_ok:
            tag = f"m{random.randrange(10**6)}"
            row.update(dns_bench(tag)); row["ping_quad9"] = ping()
            if os.environ.get("STALL"): row["slow"] = stall_probe(tag, int(os.environ["STALL"]))
            d_ms, d_ok, d_out = req("disconnect", provider, "", timeout=60)
            row.update(disconnect_ms=round(d_ms), disconnect_ok=d_ok)
            if not d_ok: row["disconnect_out"] = d_out
            # how soon normal DNS answers again after disconnect: a popular
            # name (the router has it cached) and a unique one (full lookup)
            row["dns_back_ms"] = lookup_ms("wikipedia.org")
            row["dns_back_unique_ms"] = lookup_ms(f"{tag}-after.{random.choice(NAMES)}", retry=False)
        else:
            row["connect_out"] = c_out
        print(json.dumps(row), flush=True); rows.append(row)

print("\nSUMMARY", LABEL)
for provider, settings in CASES:
    r = [x for x in rows if x["provider"] == provider and x["settings"] == settings and x["connect_ok"]]
    if not r: print(provider, settings, "all failed"); continue
    med = lambda k: statistics.median([x[k] for x in r if x.get(k) is not None]) if any(x.get(k) is not None for x in r) else None
    print(f"{provider:8} {settings:40} n={len(r)} connect={med('connect_ms')} disconnect={med('disconnect_ms')} "
          f"dns_back={med('dns_back_ms')}/{med('dns_back_unique_ms')} first={med('first')} seq50={med('seq_p50')} seq90={med('seq_p90')} "
          f"burst50={med('burst_p50')} burst90={med('burst_p90')} idle={med('after_idle')} ping={med('ping_quad9')}")
