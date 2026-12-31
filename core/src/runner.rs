//! Runs the few system programs Mustela VPN needs, from fixed paths, with a
//! timeout and an output limit. Tests pass their own `Runner`.
use crate::{attempt, diagnostic};
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const OUTPUT_LIMIT: usize = 65536;

#[derive(Clone, Debug)]
pub struct Reply { pub success: bool, pub out: String, pub err: String }

pub trait Runner {
    fn run(&self, program: &str, args: &[&str], timeout: u64) -> Result<Reply, String>;
}
pub struct System;

fn drain<R: Read>(mut stream: R) -> String {
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let keep = n.min(OUTPUT_LIMIT.saturating_sub(output.len()));
                output.extend_from_slice(&chunk[..keep]);
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

impl Runner for System {
    fn run(&self, program: &str, args: &[&str], timeout: u64) -> Result<Reply, String> {
        if !["nmcli", "nft", "ip", "ss", "curl", "systemctl", "ping", "resolvectl", "powershell", "systemd-run", "systemd-sysusers", "groupdel", "journalctl", "tar"].contains(&program) {
            return Err("Unsupported system program".into());
        }
        let cancellable = matches!(program, "curl" | "ping");
        if cancellable { attempt::check()?; }
        let path = program_path(program).ok_or_else(|| format!("{program} is not installed"))?;
        let started=Instant::now();
        let journal = program == "systemctl" && args.contains(&"restart");
        let mut command = Command::new(path);
        // Keep console windows from flashing up from the desktop app.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
        let mut child = command.args(args)
            .env_remove("LD_LIBRARY_PATH")
            .env("LC_ALL", "C").env("NO_COLOR", "1")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e| format!("Could not start {program}: {e}"))?;
        let stdout = child.stdout.take().ok_or("Could not capture stdout")?;
        let stderr = child.stderr.take().ok_or("Could not capture stderr")?;
        let out_reader = thread::spawn(move || drain(stdout));
        let err_reader = thread::spawn(move || drain(stderr));
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let mut pause=Duration::from_millis(2);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline && !(cancellable && attempt::cancelled()) => {
                    thread::sleep(pause); pause=(pause*2).min(Duration::from_millis(20));
                },
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let out = out_reader.join().unwrap_or_default();
        let err = err_reader.join().unwrap_or_default();
        if journal {
            let status_text=status.as_ref().map(ToString::to_string).unwrap_or_else(||"timed out".into());
            diagnostic(if status.as_ref().is_some_and(|s| s.success()) {"INFO"} else {"WARN"},
                &format!("{program}: {status_text} after {} ms", started.elapsed().as_millis()));
        }
        match status {
            Some(status) => Ok(Reply { success: status.success(), out, err }),
            None if cancellable && attempt::cancelled() => Err(attempt::CANCELLED.into()),
            None => Err(format!("{program} timed out. Its service may still be completing the request; refresh status.")),
        }
    }
}

/// Ignore writable PATH entries for network-control commands.
#[cfg(unix)]
fn program_path(program: &str) -> Option<String> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"].iter()
        .map(|base| format!("{base}/{program}"))
        .find(|p| std::path::Path::new(p).is_file())
}
/// Windows ships curl and PowerShell in System32. Linux-only tools are
/// reported as not installed, which the callers already handle.
#[cfg(windows)]
fn program_path(program: &str) -> Option<String> {
    let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows")).join("System32");
    let path = match program {
        "curl" => system.join("curl.exe"),
        "powershell" => system.join(r"WindowsPowerShell\v1.0\powershell.exe"),
        "ping" => system.join("PING.EXE"),
        _ => return None,
    };
    path.is_file().then(|| path.to_string_lossy().into_owned())
}

pub(crate) fn checked<R: Runner>(runner: &R, program: &str, args: &[&str], timeout: u64) -> Result<String, String> {
    let reply = runner.run(program, args, timeout)?;
    if reply.success { Ok(reply.out.trim().into()) }
    else {
        let message = if reply.err.trim().is_empty() { &reply.out } else { &reply.err };
        let message: String = message.trim().chars().take(1600).collect();
        Err(if message.is_empty() { format!("{program} failed") } else { message })
    }
}
