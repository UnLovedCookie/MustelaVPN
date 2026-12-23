//! Makes release signing keys and signs a release's files. See "Signing a release" in docs/ARCHITECTURE.md.
//!   release-sign keygen KEY            writes a new private key and prints its public key
//!   release-sign sign KEY FILE...      prints the SIGNATURES file for these files
use mustela_core::signing;
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path};

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [mode, key] if mode == "keygen" => {
            let private = signing::generate()?;
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(key).and_then(|mut file| file.write_all(&private)).map_err(|error| format!("{key}: {error}"))?;
            println!("{}", signing::public_key(&private)?);
        }
        [mode, key, files @ ..] if mode == "sign" && !files.is_empty() => {
            let private = fs::read(key).map_err(|error| format!("{key}: {error}"))?;
            for file in files {
                let digest = Sha256::digest(fs::read(file).map_err(|error| format!("{file}: {error}"))?);
                let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
                let name = Path::new(file).file_name().and_then(|name| name.to_str()).ok_or("Invalid file name.")?;
                println!("{}", signing::sign(&private, name, &digest)?);
            }
        }
        _ => return Err("Usage: release-sign keygen KEY | sign KEY FILE...".into()),
    }
    Ok(())
}

fn main() {
    if let Err(error) = run(&std::env::args().skip(1).collect::<Vec<_>>()) { eprintln!("{error}"); std::process::exit(1); }
}
