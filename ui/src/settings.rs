//! settings.ini in the data directory. The format matches the [General]
//! section that earlier builds wrote, so existing settings carry over.
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

pub struct Settings {
    path: PathBuf,
    values: BTreeMap<String, String>,
}

impl Settings {
    pub fn open(path: PathBuf) -> Self {
        let values = fs::read_to_string(&path).map(|text| parse(&text)).unwrap_or_default();
        Self { path, values }
    }
    pub fn string(&self, key: &str) -> Option<&str> { self.values.get(key).map(String::as_str) }
    pub fn text(&self, key: &str, default: &str) -> String { self.string(key).unwrap_or(default).to_owned() }
    pub fn flag(&self, key: &str, default: bool) -> bool {
        match self.string(key) { Some("true") => true, Some("false") => false, _ => default }
    }
    /// Whether one of the `switches` is on.
    pub fn on(&self, id: &str) -> bool { self.flag(id, mustela_core::switches::default(id)) }
    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        let value = value.into();
        if self.values.get(key) == Some(&value) { return; }
        self.values.insert(key.to_owned(), value);
        self.save();
    }
    pub fn set_flag(&mut self, key: &str, value: bool) { self.set(key, if value { "true" } else { "false" }); }
    pub fn remove(&mut self, key: &str) {
        if self.values.remove(key).is_some() { self.save(); }
    }

    /// Writes a temporary file and renames it over settings.ini.
    pub fn save(&self) -> bool {
        let mut text = String::from("[General]\n");
        for (key, value) in &self.values { text.push_str(&format!("{key}={}\n", encode(value))); }
        mustela_core::atomic::write(&self.path, text).is_ok()
    }
}

fn parse(text: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    let mut general = true;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') { continue; }
        if line.starts_with('[') { general = line.eq_ignore_ascii_case("[General]"); continue; }
        if !general { continue; }
        if let Some((key, value)) = line.split_once('=') {
            values.insert(key.trim().to_owned(), decode(value.trim()));
        }
    }
    values
}

fn decode(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {}
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('0') => out.push('\0'),
                Some(other) => out.push(other),
                None => {}
            },
            _ => out.push(c),
        }
    }
    out
}

fn encode(value: &str) -> String {
    let special = value.starts_with(' ') || value.ends_with(' ') || value.starts_with('@') ||
        value.chars().any(|c| matches!(c, ',' | ';' | '=' | '"' | '\\' | '\n' | '\r' | '\t'));
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    if special { format!("\"{out}\"") } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saved_switches_win_over_their_defaults() {
        use mustela_core::switches::*;
        let settings = Settings { path: PathBuf::new(), values: parse("[General]\nautoConnect=true\nautoUpdate=false\nwindscribeDaily=true\n") };
        assert!(settings.on(AUTO_CONNECT) && !settings.on(AUTO_UPDATE) && settings.on(DAILY_ACCOUNTS));
        assert!(settings.on(CLOSE_TO_TRAY) && !settings.on(START_AT_LOGIN));
    }
    #[test]
    fn reads_and_writes_the_general_section() {
        let values = parse("[General]\nautoConnect=true\nregion=\"a, b\"\nname=C:\\\\x\n[Other]\nskip=1\n");
        assert_eq!(values["autoConnect"], "true");
        assert_eq!(values["region"], "a, b");
        assert_eq!(values["name"], "C:\\x");
        assert!(!values.contains_key("skip"));
        assert_eq!(decode(&encode("a, \"b\"\\")), "a, \"b\"\\");
        assert_eq!(encode("plain"), "plain");
    }
}
