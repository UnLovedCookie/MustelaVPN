//! mustela-service: the privileged Mustela VPN service (systemd on Linux, the
//! SCM on Windows). It also runs the OpenVPN 3 client as a subprocess of
//! itself. All of its logic is in the core; see `mustela_core::run_service`.
use std::process::ExitCode;

#[cfg(openvpn3)]
fn openvpn3_client() -> i32 {
    use mustela_core::openvpn3_client::{Engine, Ready};
    use std::ffi::{c_char, c_int, c_uint, c_void};
    extern "C" {
        fn mustela_openvpn3_run(profile: *const c_char, dco: c_int, mark: c_uint, ready: Ready, context: *mut c_void) -> c_int;
        fn mustela_openvpn3_stop();
        fn mustela_openvpn3_reconnect();
    }
    mustela_core::openvpn3_client::run(Engine { run: mustela_openvpn3_run, stop: mustela_openvpn3_stop, reconnect: mustela_openvpn3_reconnect })
}

/// Gives Automatic's speed test of Riseup (core/src/auto/openvpn_speed.rs) its OpenVPN 3.
#[cfg(openvpn3)]
fn install_speed_test() { mustela_core::openvpn_speed::install(mustela_core::linked_engine!(mustela_core::openvpn_speed)); }

#[cfg(not(openvpn3))]
fn install_speed_test() {}

#[cfg(not(openvpn3))]
fn openvpn3_client() -> i32 {
    eprintln!("This build of the Mustela VPN service has no OpenVPN 3 client.");
    1
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--version"] => { println!("{}", mustela_core::VERSION); 0 }
        ["--openvpn3-client"] => openvpn3_client(),
        _ => { install_speed_test(); mustela_core::run_service() }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
