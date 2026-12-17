//! The phone a guest identity presents itself as.
//!
//! Proton's guest login exists only in its Android app, so Mustela signs in
//! the way that app does. Every request then carries details of a phone: the
//! User-Agent, the certificate's device name and the sign-up's challenge frame.
//! Sending one fixed set of made-up values, as Mustela did before, set every
//! Mustela user apart from real Android users at a glance, and sending this
//! computer's own details would tie separate guest sessions together. So each
//! new guest identity draws a common phone and US time zone at random, and
//! fills in every field the way Proton's Android app does
//! (ProtonMail/protoncore_android, `ChallengeFrame.Device` and `DeviceUtils`).
use super::*;

/// The Proton VPN Android release Mustela presents as, and the Play Store
/// build suffix that release sends in `x-pm-appversion`. Proton checks the
/// version against a supported range, so it needs bumping over time; the
/// guest login answers code 5003 once it falls out of range.
pub(super) const APP_RELEASE: &str = "5.22.38.0";
const STORE_SUFFIX: &str = "+play";
/// The challenge format version of the Proton core library that release uses.
const CHALLENGE_VERSION: &str = "2.0.7";
/// The challenge frame name for the VPN Android app (`Product.Vpn.framePrefix()` + "-0").
pub(super) const FRAME: &str = "vpn-android-v4-challenge-0";

/// A phone model: what Android's `Build` reports and the storage it has.
struct Phone {
    brand: &'static str,
    model: &'static str,
    device: &'static str,
    release: &'static str,
    /// Total storage as the app reports it, in decimal GB.
    storage: &'static str,
    keyboards: &'static [&'static str],
}

const GBOARD: &[&str] = &["com.google.android.inputmethod.latin"];
const SAMSUNG_KEYBOARD: &[&str] = &["com.samsung.android.honeyboard"];

/// Common phones in the US, where most of Proton's Android users are.
const PHONES: [Phone; 8] = [
    Phone { brand: "google", model: "Pixel 7", device: "panther", release: "15", storage: "128.0", keyboards: GBOARD },
    Phone { brand: "google", model: "Pixel 7a", device: "lynx", release: "15", storage: "128.0", keyboards: GBOARD },
    Phone { brand: "google", model: "Pixel 8", device: "shiba", release: "15", storage: "128.0", keyboards: GBOARD },
    Phone { brand: "google", model: "Pixel 8 Pro", device: "husky", release: "15", storage: "256.0", keyboards: GBOARD },
    Phone { brand: "google", model: "Pixel 9", device: "tokay", release: "15", storage: "128.0", keyboards: GBOARD },
    Phone { brand: "samsung", model: "SM-S911U", device: "dm1q", release: "14", storage: "128.0", keyboards: SAMSUNG_KEYBOARD },
    Phone { brand: "samsung", model: "SM-S921U", device: "e1q", release: "14", storage: "256.0", keyboards: SAMSUNG_KEYBOARD },
    Phone { brand: "samsung", model: "SM-A546U", device: "a54x", release: "14", storage: "128.0", keyboards: SAMSUNG_KEYBOARD },
];

/// US time zones and their standard offset east of UTC, in minutes. All of
/// them follow US daylight saving time.
const ZONES: [(&str, i64); 4] = [
    ("America/New_York", -300), ("America/Chicago", -360), ("America/Denver", -420), ("America/Los_Angeles", -480),
];

/// The phone, time zone and display setting one guest identity uses, as
/// indexes into the tables above, so it can be saved with the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Device { phone: u8, zone: u8, dark: bool }

impl Device {
    /// A phone, time zone and dark-mode setting drawn at random.
    pub(super) fn random() -> Device {
        let mut noise = [0u8; 3];
        // The draw only has to differ between identities; without randomness
        // every identity falls back to the first, like the old fixed frame.
        let _ = crate::sys::random(&mut noise);
        Device {
            phone: noise[0] % PHONES.len() as u8,
            zone: noise[1] % ZONES.len() as u8,
            dark: noise[2] & 1 == 1,
        }
    }

    /// As saved with a guest identity ("phone zone dark"); None if out of range.
    pub(super) fn from_text(text: &str) -> Option<Device> {
        let mut fields = text.split(' ').map(str::parse::<u8>);
        let (phone, zone, dark) = (fields.next()?.ok()?, fields.next()?.ok()?, fields.next()?.ok()?);
        ((phone as usize) < PHONES.len() && (zone as usize) < ZONES.len() && dark <= 1 && fields.next().is_none())
            .then_some(Device { phone, zone, dark: dark == 1 })
    }
    pub(super) fn text(&self) -> String { format!("{} {} {}", self.phone, self.zone, u8::from(self.dark)) }

    fn phone(&self) -> &'static Phone { &PHONES[self.phone as usize] }

    /// The model name the certificate request sends as `DeviceName` (`Build.MODEL`).
    pub(super) fn model(&self) -> &'static str { self.phone().model }

    /// `x-pm-appversion`, as the Play Store build sends it.
    pub(super) fn app_version(&self) -> String { format!("android-vpn@{APP_RELEASE}{STORE_SUFFIX}") }

    /// The app's User-Agent: "ProtonVPN/<version> (Android <release>; <brand> <model>)".
    pub(super) fn user_agent(&self) -> String {
        let phone = self.phone();
        format!("ProtonVPN/{APP_RELEASE} (Android {}; {} {})", phone.release, phone.brand, phone.model)
    }

    /// The device challenge frame the Android app sends with the anonymous
    /// session and the guest login, at the time `now`.
    pub(super) fn frame(&self, now: SystemTime) -> String {
        let phone = self.phone();
        let (zone, standard) = ZONES[self.zone as usize];
        let unix = now.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs() as i64);
        let offset = standard + if us_daylight_time(unix, standard) { 60 } else { 0 };
        let keyboards = phone.keyboards.iter().map(|name| quote(name)).collect::<Vec<_>>().join(",");
        crate::object(&[
            ("v", quote(CHALLENGE_VERSION)),
            ("appLang", quote("en")),
            ("timezone", quote(zone)),
            ("deviceName", rolling_hash(&format!("{}/{} {}", phone.model, phone.brand, phone.device)).to_string()),
            ("regionCode", quote("US")),
            // Java's offset is minutes west of UTC.
            ("timezoneOffset", (-offset).to_string()),
            ("isJailbreak", "false".into()),
            ("preferredContentSize", quote("1.0")),
            ("storageCapacity", phone.storage.into()),
            ("isDarkmodeOn", self.dark.to_string()),
            ("keyboards", format!("[{keyboards}]")),
        ])
    }
}

/// The hash Proton's Android library sends as the frame's `deviceName`
/// (`String.rollingHash` in `DeviceUtils`).
fn rolling_hash(text: &str) -> i64 {
    const BASE: i64 = 7;
    const MODULUS: i64 = 100_000_007;
    let (mut answer, mut coefficient) = (0i64, 0i64);
    for byte in text.bytes() {
        coefficient = if coefficient == 0 { 1 } else { coefficient * BASE % MODULUS };
        // Kotlin's bytes are signed.
        answer += i64::from(byte as i8) * coefficient;
    }
    answer
}

/// Days since 1970-01-01 for a date in the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_era_days - 719_468
}

/// The year a day since 1970-01-01 falls in.
fn year_of(days: i64) -> i64 {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days - era * 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * of_year + 2) / 153;
    year_of_era + era * 400 + i64::from(month >= 10)
}

/// The `nth` Sunday (1-based) of a month, as days since 1970-01-01.
fn nth_sunday(year: i64, month: i64, nth: i64) -> i64 {
    let first = days_from_civil(year, month, 1);
    // 1970-01-01 was a Thursday; 0 is Sunday.
    let weekday = (first + 4).rem_euclid(7);
    first + (7 - weekday) % 7 + 7 * (nth - 1)
}

/// Whether US daylight saving time is on at `unix` seconds in a zone whose
/// standard offset is `standard` minutes east of UTC: from 2:00 standard time
/// on the second Sunday of March to 2:00 daylight time on the first Sunday of
/// November.
fn us_daylight_time(unix: i64, standard: i64) -> bool {
    let local = unix + standard * 60;
    let year = year_of(local.div_euclid(86_400));
    let start = nth_sunday(year, 3, 2) * 86_400 + 2 * 3600;
    // 2:00 daylight time is 1:00 standard time.
    let end = nth_sunday(year, 11, 1) * 86_400 + 3600;
    (start..end).contains(&local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_hash_matches_protons() {
        // Worked by hand from DeviceUtils.rollingHash: 'a' + 'b'*7 + 'c'*49.
        assert_eq!(rolling_hash("abc"), 97 + 98 * 7 + 99 * 49);
        assert_eq!(rolling_hash(""), 0);
    }

    #[test]
    fn daylight_time_follows_us_rules() {
        let at = |y, m, d, h: i64| days_from_civil(y, m, d) * 86_400 + h * 3600;
        // 2026: DST from 8 March to 1 November.
        assert_eq!(nth_sunday(2026, 3, 2), days_from_civil(2026, 3, 8));
        assert_eq!(nth_sunday(2026, 11, 1), days_from_civil(2026, 11, 1));
        // New York (UTC-5): 2:00 EST on 8 March is 7:00 UTC.
        assert!(!us_daylight_time(at(2026, 3, 8, 6), -300));
        assert!(us_daylight_time(at(2026, 3, 8, 7), -300));
        assert!(us_daylight_time(at(2026, 7, 1, 12), -300));
        // 2:00 EDT on 1 November is 6:00 UTC.
        assert!(us_daylight_time(at(2026, 11, 1, 5), -300));
        assert!(!us_daylight_time(at(2026, 11, 1, 6), -300));
        assert!(!us_daylight_time(at(2026, 12, 17, 12), -480));
        assert_eq!(year_of(days_from_civil(2026, 12, 31)), 2026);
        assert_eq!(year_of(days_from_civil(2027, 1, 1)), 2027);
        assert_eq!(year_of(days_from_civil(2024, 2, 29)), 2024);
    }

    #[test]
    fn frame_and_headers_look_like_the_android_app() {
        let device = Device { phone: 0, zone: 3, dark: true };
        let winter = UNIX_EPOCH + Duration::from_secs(days_from_civil(2026, 12, 17) as u64 * 86_400);
        let frame = json::parse(&device.frame(winter)).unwrap();
        assert_eq!(frame.get("v").and_then(Json::text), Some("2.0.7"));
        assert_eq!(frame.get("timezone").and_then(Json::text), Some("America/Los_Angeles"));
        assert!(matches!(frame.get("timezoneOffset"), Some(Json::Number(n)) if *n == 480.0));
        assert!(matches!(frame.get("deviceName"), Some(Json::Number(n)) if *n == rolling_hash("Pixel 7/google panther") as f64));
        assert!(matches!(frame.get("storageCapacity"), Some(Json::Number(n)) if *n == 128.0));
        assert!(device.frame(winter).contains(r#""storageCapacity":128.0"#));
        assert_eq!(device.user_agent(), "ProtonVPN/5.22.38.0 (Android 15; google Pixel 7)");
        assert_eq!(device.app_version(), "android-vpn@5.22.38.0+play");
        assert_eq!(device.model(), "Pixel 7");
    }

    #[test]
    fn devices_save_and_read_back() {
        for _ in 0..20 {
            let device = Device::random();
            assert_eq!(Device::from_text(&device.text()), Some(device));
        }
        assert_eq!(Device::from_text("99 0 0"), None);
        assert_eq!(Device::from_text("0 0 2"), None);
        assert_eq!(Device::from_text("0 0"), None);
    }
}
