//! Builds AWS-LC's libssl with prefixed symbols, with the desktop core's own
//! build script (Proton Stealth and Windscribe need it, see control_http/chrome_tls.rs).
#[path = "../../core/build.rs"]
mod aws_lc_ssl;

fn main() { aws_lc_ssl::main() }
