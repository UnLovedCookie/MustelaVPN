//! Linux: applies the nftables rules of the kill switch and the IPv6 block.
//!
//! Two of their expressions are separate kernel modules, which the kernel loads
//! on first use. A system update can delete the running kernel's modules, and
//! nft then refuses the whole table until a restart. So the service loads them
//! when it starts, and rules that still lack one use a stricter stand-in.
use crate::{checked, Runner};

/// Lets replies from the tunnel through to forwarded traffic, such as containers (module nft_ct).
pub(crate) const REPLIES: &str = "ct state { established, related } accept;";
/// Tells programs at once that IPv6 is unavailable (module nft_reject_ipv6).
pub(crate) const REFUSE: &str = "reject with icmpv6 type no-route;";
/// Each expression with its stand-in, which needs no module and never lets more through.
const STAND_INS: [(&str, &str); 2] = [(REPLIES, "drop;"), (REFUSE, "drop;")];

/// Loads the modules while they are still on disk. Checking rules loads what they need and changes nothing.
pub(crate) fn load_modules<R: Runner>(r: &R) {
    for (expression, _) in STAND_INS {
        let rules = format!("table ip6 mustela_check {{\n chain check {{\n {expression}\n }}\n}}");
        if let Err(error) = checked(r, "nft", &["--check", &rules], 5) {
            eprintln!("Mustela VPN firewall: the kernel cannot use \"{expression}\" ({error})");
        }
    }
}

/// Applies `rules`, with the stand-ins if the kernel lacks a module.
pub(crate) fn apply<R: Runner>(r: &R, rules: &str) -> Result<(), String> {
    let Err(error) = checked(r, "nft", &[rules], 6) else { return Ok(()) };
    let strict = STAND_INS.iter().fold(rules.to_owned(), |rules, (expression, stand_in)| rules.replace(expression, stand_in));
    if strict == rules || !error.contains("No such file or directory") { return Err(error); }
    checked(r, "nft", &[&strict], 6)?;
    eprintln!("Mustela VPN firewall: a kernel module is missing, probably since a system update, so stricter rules are \
        in use until the computer restarts: containers and virtual machines get no replies through the VPN ({error})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reply;
    use std::cell::RefCell;

    /// An nft that refuses rules containing one of `missing`.
    struct Nft { missing: &'static [&'static str], error: &'static str, ran: RefCell<Vec<String>> }
    impl Runner for Nft {
        fn run(&self, _: &str, args: &[&str], _: u64) -> Result<Reply, String> {
            let rules = args.last().unwrap();
            self.ran.borrow_mut().push(rules.to_string());
            let success = !self.missing.iter().any(|expression| rules.contains(expression));
            Ok(Reply { success, out: String::new(), err: if success { String::new() } else { self.error.into() } })
        }
    }
    const MISSING: &str = "Error: Could not process rule: No such file or directory";

    #[test]
    fn stricter_rules_replace_only_what_the_kernel_lacks() {
        let rules = format!("iifname \"mustela0\" {REPLIES}\noifname != \"lo\" {REFUSE}");
        let nft = |missing, error| Nft { missing, error, ran: RefCell::default() };

        let complete = nft(&[], MISSING);
        apply(&complete, &rules).unwrap();
        assert_eq!(*complete.ran.borrow(), std::slice::from_ref(&rules));

        let lacking = nft(&["ct state", "reject"], MISSING);
        apply(&lacking, &rules).unwrap();
        assert_eq!(lacking.ran.borrow()[1], "iifname \"mustela0\" drop;\noifname != \"lo\" drop;");

        // Other errors, and rules without a stand-in, are reported unchanged.
        let refused = nft(&["ct state"], "Error: Operation not permitted");
        assert!(apply(&refused, &rules).is_err());
        assert_eq!(refused.ran.borrow().len(), 1);
        assert!(apply(&nft(&["policy"], MISSING), "policy drop;").is_err());
    }
}
