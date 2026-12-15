//! Resolve and validate upstream engine versions before the unprivileged build.
#[allow(dead_code)]
#[path = "../core/src/json.rs"]
mod json;

use std::{fs, io::ErrorKind, path::Path, process::{Command, ExitCode}};

const API: &str = "https://api.github.com/repos";
const USQUE: &str = "Diniboy1123/usque";
const MAX_RESPONSE: usize = 256 * 1024;
const ENGINES: [&str; 3] = ["openvpn3", "gotatun", "usque"];

#[derive(Clone, Copy)]
struct Versions<'a> {
    openvpn3: &'a str,
    gotatun: &'a str,
    usque: &'a str,
    usque_rev: &'a str,
}

const DEFAULTS: Versions<'static> = Versions {
    openvpn3: "4f3bdef73245d4ee9e8216c5d65baccc9568f6ef",
    gotatun: "v0.11.0",
    usque: "v5.0.0",
    usque_rev: "671805cc9fd54748ace416710c886d556fb33bd0",
};

fn sha(value: &str) -> Result<&str, String> {
    if value.len() == 40 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Ok(value);
    }
    Err("Invalid upstream Git revision".into())
}

fn tag(value: &str) -> Result<&str, String> {
    if let Some(version) = value.strip_prefix('v') {
        let parts: Vec<_> = version.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
            return Ok(value);
        }
    }
    Err("Invalid upstream release tag".into())
}

fn field<'a>(data: &'a json::Json, path: &[&str]) -> Result<&'a str, String> {
    path.iter().try_fold(data, |value, name| value.get(name))
        .and_then(json::Json::text)
        .ok_or_else(|| format!("Missing {}", path.join(".")))
}

fn upstream(path: &str) -> Result<json::Json, String> {
    let output = Command::new("curl").args([
        "--disable", "--fail", "--silent", "--show-error", "--proto", "=https", "--max-time", "10",
        "--max-filesize", &MAX_RESPONSE.to_string(), &format!("{API}/{path}"),
    ]).output().map_err(|error| format!("Could not run curl: {error}"))?;
    if !output.status.success() {
        return Err(format!("{path}: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    json::parse_bounded(std::str::from_utf8(&output.stdout).map_err(|error| error.to_string())?, MAX_RESPONSE)
}

fn upstream_latest(engine: &str) -> Result<(String, Option<String>), String> {
    match engine {
        "openvpn3" => {
            let data = upstream("OpenVPN/openvpn3/git/ref/heads/released")?;
            Ok((sha(field(&data, &["object", "sha"])?)?.into(), None))
        }
        "gotatun" => {
            let data = upstream("mullvad/gotatun/releases/latest")?;
            Ok((tag(field(&data, &["tag_name"])?)?.into(), None))
        }
        "usque" => {
            let data = upstream(&format!("{USQUE}/releases/latest"))?;
            let release = tag(field(&data, &["tag_name"])?)?;
            let mut reference = upstream(&format!("{USQUE}/git/ref/tags/{release}"))?;
            if field(&reference, &["object", "type"])? == "tag" {
                let revision = sha(field(&reference, &["object", "sha"])?)?;
                reference = upstream(&format!("{USQUE}/git/tags/{revision}"))?;
            }
            if field(&reference, &["object", "type"])? != "commit" {
                return Err("The usque release tag did not resolve to a commit".into());
            }
            Ok((release.into(), Some(sha(field(&reference, &["object", "sha"])?)?.into())))
        }
        _ => Err("Unknown engine".into()),
    }
}

fn save(path: &Path, text: &str) -> Result<(), std::io::Error> {
    if fs::read_to_string(path).as_deref().ok() == Some(text) {
        return Ok(());
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temporary, text)?;
    fs::rename(temporary, path)
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (selected, strict) = match args {
        [] => (ENGINES.to_vec(), false),
        [flag] if flag == "--pinned" => (Vec::new(), false),
        [flag, engine] if flag == "--update-engine" && ENGINES.contains(&engine.as_str()) =>
            (vec![engine.as_str()], true),
        _ => return Err("Usage: ./install.sh [--pinned | --update-engine openvpn3|gotatun|usque]".into()),
    };
    let cache = Path::new("build/engines.json");
    let previous = match fs::read_to_string(cache) {
        Ok(text) => Some(json::parse(&text)?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let previous = match previous.as_ref() {
        Some(data) => Versions {
            openvpn3: sha(field(data, &["openvpn3"])?)?,
            gotatun: tag(field(data, &["gotatun"])?)?,
            usque: tag(field(data, &["usque"])?)?,
            usque_rev: sha(field(data, &["usque_rev"])?)?,
        },
        None => DEFAULTS,
    };
    let mut current = previous;
    let updates = std::thread::scope(|scope| {
        selected.iter().map(|&engine| (engine, scope.spawn(move || upstream_latest(engine))))
            .collect::<Vec<_>>().into_iter()
            .map(|(engine, thread)| (engine, thread.join().expect("engine check panicked")))
            .collect::<Vec<_>>()
    });
    for (engine, result) in &updates {
        match (*engine, result) {
            ("openvpn3", Ok((version, _))) => current.openvpn3 = version,
            ("gotatun", Ok((version, _))) => current.gotatun = version,
            ("usque", Ok((version, Some(revision)))) => {
                current.usque = version;
                current.usque_rev = revision;
            }
            (engine, Err(error)) if strict => return Err(format!("Could not update {engine}: {error}").into()),
            (engine, Err(error)) => eprintln!("Could not check {engine}: {error}. Keeping its saved or bundled version."),
            _ => return Err("Upstream engine response included an unexpected version".into()),
        }
    }
    let Versions { openvpn3, gotatun, usque, usque_rev } = current;
    save(cache, &format!(concat!(
        "{{\n  \"gotatun\": \"{}\",\n  \"openvpn3\": \"{}\",\n",
        "  \"usque\": \"{}\",\n  \"usque_rev\": \"{}\"\n}}\n"
    ), gotatun, openvpn3, usque, usque_rev))?;
    let config = [
        ("MUSTELA_OPENVPN3_REV", openvpn3), ("MUSTELA_GOTATUN_TAG", gotatun),
        ("MUSTELA_USQUE_TAG", usque), ("MUSTELA_USQUE_REV", usque_rev),
    ].map(|(name, version)| format!("set({name} \"{version}\" CACHE STRING \"Selected upstream engine\" FORCE)\n")).concat();
    save(Path::new("build/engines.cmake"), &config)?;
    Ok(())
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("{error}"); ExitCode::FAILURE }
    }
}
