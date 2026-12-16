//! Mustela VPN speed bench: connect, encrypted-DNS latency and disconnect
//! times on Linux with the service installed. Standard library only.
//!
//! Build: rustc --edition 2021 -O tests/speed_bench.rs -o build/speed-bench
//! Usage: build/speed-bench MUSTELA_BIN LABEL RUNS provider:settings [provider:settings ...]
//! Prints one JSON line per run and a summary table. STALL=N also lists slow
//! sequential queries on one upstream connection.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{ToSocketAddrs, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const FORWARDER: &str = "127.0.0.2:5053";
const NAMES: [&str; 30] = [
    "wikipedia.org", "github.com", "mozilla.org", "kernel.org", "archlinux.org", "debian.org", "rust-lang.org",
    "python.org", "cloudflare.com", "quad9.net", "proton.me", "riseup.net", "reddit.com", "bbc.co.uk", "nytimes.com",
    "apple.com", "microsoft.com", "amazon.com", "netflix.com", "spotify.com", "stackoverflow.com", "gnu.org",
    "fedoraproject.org", "ubuntu.com", "gitlab.com", "duckduckgo.com", "openstreetmap.org", "imdb.com", "twitch.tv",
    "yahoo.com",
];

thread_local! {
    static SEED: Cell<u64> = Cell::new({
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u128(Instant::now().elapsed().as_nanos());
        hasher.finish() | 1
    });
}

/// A xorshift number below `limit`: enough for unique names and query ids.
fn random(limit: u64) -> u64 {
    SEED.with(|seed| {
        let mut x = seed.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        seed.set(x);
        x % limit
    })
}

fn any_name() -> &'static str { NAMES[random(NAMES.len() as u64) as usize] }

fn ms(since: Instant) -> f64 { since.elapsed().as_secs_f64() * 1000.0 }

/// One controller request through `mustela --request`: (ms, ok, output tail).
fn request(bin: &str, args: &[&str], timeout: Duration) -> (f64, bool, String) {
    let start = Instant::now();
    let Ok(mut child) = Command::new(bin).arg("--request").args(args)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
    else { return (0.0, false, "could not start".into()) };
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return (ms(start), false, "timed out".into());
            }
        }
    }
    let elapsed = ms(start);
    let Ok(output) = child.wait_with_output() else { return (elapsed, false, String::new()) };
    let tail = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).trim().to_string();
        let cut = text.char_indices().rev().nth(299).map_or(0, |(index, _)| index);
        text[cut..].to_string()
    };
    let out = if output.stdout.is_empty() { tail(&output.stderr) } else { tail(&output.stdout) };
    (elapsed, output.status.success(), out)
}

/// One A query to the local DNS forwarder; None when it fails or times out.
fn query(name: &str) -> Option<f64> {
    let id = random(65_536) as u16;
    let mut packet = Vec::with_capacity(64);
    for field in [id, 0x0100, 1, 0, 0, 0] { packet.extend_from_slice(&field.to_be_bytes()); }
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let start = Instant::now();
    socket.send_to(&packet, FORWARDER).ok()?;
    let mut reply = [0u8; 4096];
    let (size, _) = socket.recv_from(&mut reply).ok()?;
    let elapsed = ms(start);
    // Same id, and NOERROR or NXDOMAIN.
    (size >= 4 && reply[..2] == packet[..2] && matches!(reply[3] & 15, 0 | 3)).then_some(elapsed)
}

fn percentile(values: &[Option<f64>], p: f64) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().flatten().copied().collect();
    if v.is_empty() { return None; }
    v.sort_by(f64::total_cmp);
    Some((v[((v.len() as f64 * p) as usize).min(v.len() - 1)] * 10.0).round() / 10.0)
}

fn failures(values: &[Option<f64>]) -> usize { values.iter().filter(|v| v.is_none()).count() }

/// A JSON object written field by field.
#[derive(Default)]
struct Row(Vec<(String, String)>);

impl Row {
    fn num(&mut self, key: &str, value: Option<f64>) {
        let text = value.map_or("null".into(), |v| if v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v}") });
        self.0.push((key.into(), text));
    }
    fn text(&mut self, key: &str, value: &str) {
        let escaped: String = value.chars().flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32).chars().collect(),
            c => vec![c],
        }).collect();
        self.0.push((key.into(), format!("\"{escaped}\"")));
    }
    fn raw(&mut self, key: &str, value: String) { self.0.push((key.into(), value)); }
    fn get(&self, key: &str) -> Option<f64> {
        self.0.iter().find(|(k, _)| k == key).and_then(|(_, v)| v.parse().ok())
    }
    fn json(&self) -> String {
        let fields: Vec<String> = self.0.iter().map(|(k, v)| format!("\"{k}\": {v}")).collect();
        format!("{{{}}}", fields.join(", "))
    }
}

fn dns_bench(tag: &str, row: &mut Row) {
    let first = query(&format!("{tag}-first.example.com"));
    let sequential: Vec<_> = (0..20).map(|i| query(&format!("{tag}-{i}.{}", any_name()))).collect();
    let burst: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..50)
            .map(|i| scope.spawn(move || query(&format!("{tag}-b{i}.{}", NAMES[i % NAMES.len()]))))
            .collect();
        handles.into_iter().map(|handle| handle.join().unwrap_or(None)).collect()
    });
    std::thread::sleep(Duration::from_secs(35)); // idle past typical upstream idle timeouts
    let after_idle = query(&format!("{tag}-idle.example.com"));
    let round = |v: Option<f64>| v.map(|v| (v * 10.0).round() / 10.0);
    row.num("first", round(first));
    row.num("seq_p50", percentile(&sequential, 0.5));
    row.num("seq_p90", percentile(&sequential, 0.9));
    row.num("seq_fail", Some(failures(&sequential) as f64));
    row.num("burst_p50", percentile(&burst, 0.5));
    row.num("burst_p90", percentile(&burst, 0.9));
    row.num("burst_max", percentile(&burst, 1.0));
    row.num("burst_fail", Some(failures(&burst) as f64));
    row.num("after_idle", round(after_idle));
}

/// Sequential queries on one upstream connection; lists the slow ones by index.
fn stall_probe(tag: &str, count: usize) -> String {
    let slow: Vec<String> = (0..count)
        .map(|i| query(&format!("{tag}-s{i}.{}", NAMES[i % NAMES.len()])))
        .enumerate()
        .filter(|(_, t)| t.is_none_or(|t| t > 400.0))
        .map(|(i, t)| format!("[{i}, {}]", t.map_or("null".into(), |t| format!("{t:.0}"))))
        .collect();
    format!("[{}]", slow.join(", "))
}

fn ping(host: &str) -> Option<f64> {
    let output = Command::new("ping").args(["-c", "5", "-i", "0.2", "-q", host]).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|line| line.contains("min/avg"))?;
    line.split('=').nth(1)?.split('/').nth(1)?.trim().parse().ok()
}

/// Time until the system resolver answers `name`. With `retry`, failed
/// lookups repeat until they succeed, NXDOMAIN arrives or `limit` passes.
fn lookup_ms(name: &str, retry: bool) -> f64 {
    let start = Instant::now();
    loop {
        match (name, 443).to_socket_addrs() {
            Ok(_) => break,
            // glibc's EAI_NONAME text: NXDOMAIN is an answer too.
            Err(error) if error.to_string().contains("not known") => break,
            Err(_) if retry && start.elapsed() < Duration::from_secs(10) =>
                std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }
    ms(start).round()
}

fn median(rows: &[&Row], key: &str) -> String {
    let mut v: Vec<f64> = rows.iter().filter_map(|row| row.get(key)).collect();
    if v.is_empty() { return "None".into(); }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    let m = if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 };
    format!("{m}")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(bin), Some(label), Some(runs)) = (args.first(), args.get(1), args.get(2).and_then(|r| r.parse::<usize>().ok()))
    else {
        eprintln!("usage: speed-bench MUSTELA_BIN LABEL RUNS provider:settings [provider:settings ...]");
        std::process::exit(2);
    };
    let cases: Vec<(&str, &str)> = args[3..].iter().map(|case| case.split_once(':').unwrap_or((case, ""))).collect();
    let stall = std::env::var("STALL").ok().and_then(|count| count.parse::<usize>().ok()).filter(|&count| count > 0);

    // Plain DNS with no VPN, to compare "dns_back" against.
    let mut idle = Row::default();
    idle.text("label", label);
    idle.num("idle_unique", Some(lookup_ms(&format!("m{}-idle.{}", random(1_000_000), any_name()), false)));
    idle.num("idle_popular", Some(lookup_ms("wikipedia.org", true)));
    println!("{}", idle.json());

    let mut rows: Vec<(usize, Row)> = Vec::new();
    for (case, &(provider, settings)) in cases.iter().enumerate() {
        for run in 0..runs {
            request(bin, &["disconnect", provider, ""], Duration::from_secs(30));
            std::thread::sleep(Duration::from_secs(2));
            let (connect, ok, out) = request(bin, &["connect", provider, settings], Duration::from_secs(90));
            let mut row = Row::default();
            row.text("label", label);
            row.text("provider", provider);
            row.text("settings", settings);
            row.num("run", Some(run as f64));
            row.num("connect_ms", Some(connect.round()));
            row.raw("connect_ok", ok.to_string());
            if ok {
                let tag = format!("m{}", random(1_000_000));
                dns_bench(&tag, &mut row);
                row.num("ping_quad9", ping("9.9.9.9"));
                if let Some(count) = stall { row.raw("slow", stall_probe(&tag, count)); }
                let (disconnect, disconnected, out) = request(bin, &["disconnect", provider, ""], Duration::from_secs(60));
                row.num("disconnect_ms", Some(disconnect.round()));
                row.raw("disconnect_ok", disconnected.to_string());
                if !disconnected { row.text("disconnect_out", &out); }
                // How soon normal DNS answers again after disconnect: a popular
                // name (the router has it cached) and a unique one (full lookup).
                row.num("dns_back_ms", Some(lookup_ms("wikipedia.org", true)));
                row.num("dns_back_unique_ms", Some(lookup_ms(&format!("{tag}-after.{}", any_name()), false)));
            } else {
                row.text("connect_out", &out);
            }
            println!("{}", row.json());
            rows.push((if ok { case } else { usize::MAX }, row));
        }
    }

    println!("\nSUMMARY {label}");
    for (case, &(provider, settings)) in cases.iter().enumerate() {
        let done: Vec<&Row> = rows.iter().filter(|(c, _)| *c == case).map(|(_, row)| row).collect();
        if done.is_empty() { println!("{provider} {settings} all failed"); continue; }
        let m = |key| median(&done, key);
        println!(
            "{provider:8} {settings:40} n={} connect={} disconnect={} dns_back={}/{} first={} seq50={} seq90={} \
             burst50={} burst90={} idle={} ping={}",
            done.len(), m("connect_ms"), m("disconnect_ms"), m("dns_back_ms"), m("dns_back_unique_ms"), m("first"),
            m("seq_p50"), m("seq_p90"), m("burst_p50"), m("burst_p90"), m("after_idle"), m("ping_quad9"));
    }
}
