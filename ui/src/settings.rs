//! The desktop's settings, which the service keeps so that no other program can change them
//! (core/src/store.rs). The format is an INI file's [General] section.
use std::collections::BTreeMap;
use std::sync::mpsc::{channel, Sender};
use std::time::{Duration, Instant};

const NAME: &str = "settings";

pub struct Settings {
    values: BTreeMap<String, String>,
    /// Takes the text to save. None in tests.
    saver: Option<Sender<Job>>,
}

enum Job { Save(String), Done(Sender<()>) }

impl Settings {
    /// Loads the settings, waiting up to `patience` for the service, which may still be starting.
    /// Without them the app must not go on, or it would replace them with its defaults.
    pub fn load(patience: Duration) -> Result<Self, String> {
        let deadline = Instant::now() + patience;
        let text = loop {
            match mustela_core::store::load(NAME) {
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(250)),
                result => break result?,
            }
        };
        let (saver, jobs) = channel();
        // The service answers in order, and a connect takes seconds, so the window doesn't wait for it.
        std::thread::spawn(move || {
            while let Ok(first) = jobs.recv() {
                let (mut latest, mut waiting) = (None, Vec::new());
                for job in std::iter::once(first).chain(std::iter::from_fn(|| jobs.try_recv().ok())) {
                    match job { Job::Save(text) => latest = Some(text), Job::Done(sender) => waiting.push(sender) }
                }
                if let Some(Err(error)) = latest.map(|text| mustela_core::store::save(NAME, &text)) {
                    crate::diagnostics::warn(&format!("Could not save the settings: {error}"));
                }
                for sender in waiting { let _ = sender.send(()); }
            }
        });
        Ok(Self { values: parse(&text), saver: Some(saver) })
    }

    /// Settings that are never saved, for tests.
    pub fn unsaved(text: &str) -> Self { Self { values: parse(text), saver: None } }

    /// Waits until every change is saved. Call it before the process ends or is replaced.
    pub fn finish(&self) {
        let (sender, done) = channel();
        if self.saver.as_ref().is_some_and(|saver| saver.send(Job::Done(sender)).is_ok()) { let _ = done.recv_timeout(Duration::from_secs(20)); }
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

    fn save(&self) {
        let Some(saver) = &self.saver else { return };
        let mut text = String::from("[General]\n");
        for (key, value) in &self.values { text.push_str(&format!("{key}={}\n", encode(value))); }
        let _ = saver.send(Job::Save(text));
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
        let settings = Settings::unsaved("[General]\nautoConnect=true\nautoUpdate=false\nwindscribeDaily=true\n");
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
