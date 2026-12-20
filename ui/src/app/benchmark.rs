//! "Benchmark now" on Automatic's page: connects with each of Automatic's
//! provider and protocol pairs in turn, and has the core time the tunnel's
//! round trip, download and upload (`protocol_benchmark`). The core files the
//! numbers for this network, and every later Automatic comparison weighs them.
use super::*;

/// Every pair Automatic compares (VPN Gate is not one of them; Windscribe only runs a small transfer sample for its 2 GB free cap).
pub(crate) const BENCHMARK_PAIRS: [(&str, &str); 7] = [
    ("proton", "wireguard"), ("proton", "stealth"), ("warp", "wireguard"), ("warp", "masque"), ("windscribe", "wireguard"), ("riseup", "udp"), ("riseup", "tcp"),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BenchStep { Starting, Connecting, Measuring, Disconnecting }

pub(crate) struct Benchmark {
    pub(crate) pending: Vec<(&'static str, &'static str)>,
    pub(crate) current: Option<(&'static str, &'static str)>,
    pub(crate) step: BenchStep,
    pub(crate) results: Vec<String>,
    pub(crate) stopping: bool,
}

pub(super) fn pair_title(provider: &str, protocol: &str) -> String {
    let protocol = match protocol { "wireguard" => "WireGuard", "stealth" => "Stealth", "masque" => "MASQUE", "udp" => "UDP", "tcp" => "TCP", other => other };
    let provider = match provider { "warp" => "WARP", "proton" => "Proton", "riseup" => "Riseup", "windscribe" => "Windscribe", other => other };
    format!("{provider} {protocol}")
}

fn number(reply: &Object, key: &str) -> Option<f64> { reply.get(key).and_then(Value::as_f64) }

impl App {
    pub(super) fn can_benchmark(&self) -> bool {
        self.auto() && !self.smoke && self.initialized && self.benchmark.is_none() && !self.operation_busy && !self.picking
            && self.intent == Intent::None && !active(&self.vpn_state) && !self.active_transition() && !self.restart_after_disconnect
    }

    /// The status line under the power button while the benchmark runs.
    pub(super) fn benchmark_status(&self) -> Option<String> {
        let bench = self.benchmark.as_ref()?;
        let done = BENCHMARK_PAIRS.len() - bench.pending.len();
        Some(match (bench.current, bench.step) {
            (_, BenchStep::Starting) | (None, _) => "Starting the benchmark…".into(),
            (Some(_), _) if bench.stopping => "Stopping the benchmark…".into(),
            (Some((provider, protocol)), step) => format!("{} {} ({done}/{})…", match step {
                BenchStep::Measuring => "Measuring",
                BenchStep::Disconnecting => "Finishing",
                _ => "Connecting to",
            }, pair_title(provider, protocol), BENCHMARK_PAIRS.len()),
        })
    }

    pub(super) fn start_benchmark(&mut self) {
        if !self.can_benchmark() { return; }
        info("Benchmark started");
        self.benchmark = Some(Benchmark { pending: BENCHMARK_PAIRS.to_vec(), current: None, step: BenchStep::Starting, results: Vec::new(), stopping: false });
        // The core notes this network now, before a tunnel takes the default route.
        self.background(|| invoke("protocol_benchmark", "start", ""), |app, _| app.benchmark_next());
    }

    /// Stops after the pair being measured, which is then disconnected.
    pub(super) fn stop_benchmark(&mut self) {
        if let Some(bench) = &mut self.benchmark { bench.stopping = true; }
    }

    pub(super) fn benchmark_next(&mut self) {
        let Some(bench) = &mut self.benchmark else { return };
        if bench.stopping || bench.pending.is_empty() {
            let results = std::mem::take(&mut bench.results);
            let stopped = bench.stopping;
            self.benchmark = None;
            self.auto_pick = None;
            self.benchmark_summary = if results.is_empty() { "No results yet.".into() } else { results.join("\n") };
            info(&format!("Benchmark {}:\n{}", if stopped { "stopped" } else { "finished" }, self.benchmark_summary));
            self.poll();
            return;
        }
        let (provider, protocol) = bench.pending.remove(0);
        // The benchmark never signs up for Windscribe or spends its last free data.
        if provider == "windscribe" && (!flag(&self.windscribe, "account") || flag(&self.windscribe, "out_of_data")) {
            bench.results.push(format!("{}: skipped (no Windscribe account with free data left)", pair_title(provider, protocol)));
            return self.benchmark_next();
        }
        bench.current = Some((provider, protocol));
        bench.step = BenchStep::Connecting;
        // Connect exactly as Automatic would after choosing this pair.
        self.auto_failed.clear();
        self.apply_pick(AutoPick { provider: provider.into(), region: "auto".into(), protocol: protocol.into() });
        self.begin_connect();
    }

    /// The pair's connection is up: time it.
    pub(super) fn benchmark_connected(&mut self) {
        let Some(bench) = &mut self.benchmark else { return };
        let Some((provider, protocol)) = bench.current else { return };
        bench.step = BenchStep::Measuring;
        self.background(move || invoke("protocol_benchmark", provider, protocol), |app, reply| app.benchmark_measured(reply));
    }

    fn benchmark_measured(&mut self, reply: Object) {
        let Some(bench) = &mut self.benchmark else { return };
        let Some((provider, protocol)) = bench.current else { return };
        let line = if flag(&reply, "ok") {
            let value = |key: &str, unit: &str| number(&reply, key).map_or_else(|| "–".to_owned(), |value| format!("{value:.0} {unit}"));
            format!("{}: {} down, {} up, {}", pair_title(provider, protocol), value("down", "Mbit/s"), value("up", "Mbit/s"), value("ping", "ms"))
        } else {
            format!("{}: {}", pair_title(provider, protocol), text(&reply, "message"))
        };
        bench.results.push(line);
        bench.step = BenchStep::Disconnecting;
        if active(&self.vpn_state) && !self.operation_busy { self.request_vpn(true); } else { self.benchmark_next(); }
    }

    /// The pair did not connect: note it, have Automatic count it as failed on
    /// this network (else a pair that cannot connect here, having no speed,
    /// would rank as fast as the best one), and move on.
    pub(super) fn benchmark_failed(&mut self, message: &str) {
        let Some(bench) = &mut self.benchmark else { return };
        let current = bench.current;
        if let Some((provider, protocol)) = current {
            bench.results.push(format!("{}: did not connect ({message})", pair_title(provider, protocol)));
        }
        bench.step = BenchStep::Disconnecting;
        if let Some((provider, protocol)) = current {
            self.background(move || invoke("protocol_failed", provider, protocol), |_, _| {});
        }
        if active(&self.vpn_state) { self.request_vpn(true); } else { self.benchmark_next(); }
    }
}
