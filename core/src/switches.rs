//! The on/off settings of both apps. The desktop and Android (`table` is what the
//! `switches` request returns) draw them from here, on the Settings page or on a
//! provider's page (`Card::switches` in providers.rs), and save each under its id.
//! A new setting is one entry here, plus the code that acts on it. An id is what
//! people have saved, so it never changes.

pub const KILL_SWITCH: &str = "killSwitch";
pub const TOR_SETUP: &str = "torSetup";
pub const AUTO_CONNECT: &str = "autoConnect";
pub const START_AT_LOGIN: &str = "startAtLogin";
pub const AUTO_UPDATE: &str = "autoUpdate";
#[cfg(not(target_os = "android"))]
pub const CLOSE_TO_TRAY: &str = "closeToTray";
pub const TAILSCALE: &str = "tailscale";
pub const TAILSCALE_BLOCK: &str = "tailscaleBlockIncoming";
pub const DAILY_ACCOUNTS: &str = "windscribeDaily";

pub struct Switch {
    pub id: &'static str,
    pub title: &'static str,
    /// One line under the title. Empty for a setting that needs none.
    pub summary: &'static str,
    pub note: &'static str,
    /// What it is until the user changes it.
    pub default: bool,
}

/// The wording for this app, where the two work differently.
const fn either(desktop: &'static str, android: &'static str) -> &'static str {
    if cfg!(target_os = "android") { android } else { desktop }
}

/// The Settings page's switches in display order, one list per card.
pub const CARDS: [&[Switch]; 2] = [
    &[
        // Android has its own, which the app only shows (`killSwitchRow` in MainActivity.kt).
        #[cfg(not(target_os = "android"))]
        Switch { id: KILL_SWITCH, title: "Kill switch", summary: "Blocks internet whenever the VPN is off", default: false,
            note: "Block internet access even after disconnecting and at startup." },
        Switch { id: TOR_SETUP, title: "Use Tor relays", summary: "Hides setup, lookups and updates", default: true,
            note: "Sends everything Mustela VPN fetches itself through Tor: provider setup, server and region lists, and updates. Your VPN traffic does not use Tor." },
    ],
    &[
        Switch { id: AUTO_CONNECT, title: "Auto connect", summary: "", default: false,
            note: either("Connect to the selected VPN when Mustela VPN starts and whenever an internet connection comes up. Turning the VPN off stays off until the next connection.",
                "Connects when you open Mustela VPN and after the phone restarts, as soon as there is internet.") },
        // On Android, Auto connect starts with the phone.
        #[cfg(not(target_os = "android"))]
        Switch { id: START_AT_LOGIN, title: "Start at login", summary: "", default: false,
            note: "Start Mustela VPN when you log in. With Auto connect it also connects." },
        Switch { id: AUTO_UPDATE, title: "Auto update", summary: "", default: true,
            note: either("Download and install new versions by itself, then restart into them. While the VPN is connected, an update waits until it is off.",
                "Installs new versions while you are not using the phone. The VPN stops for a few seconds and connects again.") },
        #[cfg(not(target_os = "android"))]
        Switch { id: CLOSE_TO_TRAY, title: "Close to tray", summary: "", default: true,
            note: "Keep Mustela VPN in the system tray when the window is closed." },
    ],
];

/// The switches on the Tailscale page.
pub const TAILSCALE_PAGE: &[Switch] = &[
    Switch { id: TAILSCALE, title: "Tailscale", summary: "Reach your devices through the VPN", default: false,
        note: either("Reach your Tailscale devices while the VPN is on. Tailscale runs inside the VPN, so it sees the VPN's address and not yours. Disconnect the Tailscale app: both cannot run at once.",
            "Reach your Tailscale devices while the VPN is on. Tailscale runs inside the VPN, so it sees the VPN's address and not yours. Turn off the Tailscale app: Android allows one VPN at a time.") },
    Switch { id: TAILSCALE_BLOCK, title: "Block incoming", summary: "", default: false,
        note: either("Your Tailscale devices cannot start a connection to this computer. Connections you start still work.",
            "Your Tailscale devices cannot start a connection to this phone. Connections you start still work.") },
];

/// The switches on Windscribe's page.
pub const WINDSCRIBE: &[Switch] = &[
    Switch { id: DAILY_ACCOUNTS, title: "Daily Accounts", summary: "", default: false,
        note: "Connecting to Windscribe replaces a free account over 24 hours old, so days cannot be linked. Windscribe may ask for a captcha more often. When off, an account is kept until its data runs out or it stops working." },
];

/// Every switch, wherever it is shown.
fn all() -> impl Iterator<Item = &'static Switch> {
    CARDS.into_iter().chain(crate::providers::VPN.iter().map(|card| card.switches)).chain([TAILSCALE_PAGE]).flatten()
}

/// Whether a setting starts out on.
pub fn default(id: &str) -> bool { all().any(|switch| switch.id == id && switch.default) }

/// Switches as JSON: `[{id,title,summary,note}]`.
pub fn rows(switches: &[Switch]) -> String {
    let rows: Vec<_> = switches.iter().map(|switch| crate::object(&[
        ("id", crate::quote(switch.id)), ("title", crate::quote(switch.title)),
        ("summary", crate::quote(switch.summary)), ("note", crate::quote(switch.note)),
    ])).collect();
    format!("[{}]", rows.join(","))
}

/// The Settings page's cards, the Tailscale page's switches, and every switch's default:
/// `{"ok":true,"cards":[[...]],"tailscale":[...],"defaults":{id:bool}}`.
pub fn table() -> String {
    let defaults: Vec<_> = all().map(|switch| (switch.id, switch.default.to_string())).collect();
    crate::object(&[("ok", "true".into()), ("cards", format!("[{}]", CARDS.map(rows).join(","))), ("tailscale", rows(TAILSCALE_PAGE)), ("defaults", crate::object(&defaults))])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saved_ids_and_defaults_stay() {
        let ids: Vec<_> = all().map(|switch| (switch.id, switch.default)).collect();
        assert!(ids.starts_with(&[("killSwitch", false), ("torSetup", true), ("autoConnect", false), ("startAtLogin", false), ("autoUpdate", true)]));
        assert!(ids.contains(&("windscribeDaily", false)));
        assert!(default(TOR_SETUP) && !default(AUTO_CONNECT) && !default("nothing"));
        assert!(table().starts_with(r#"{"ok":true,"cards":[[{"id":"killSwitch","title":"Kill switch""#));
    }
}
