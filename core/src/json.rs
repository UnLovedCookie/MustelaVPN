//! Bounded JSON decoder for the provider's metadata. No configuration text is executed.
use std::collections::BTreeMap;

#[derive(Debug, PartialEq)]
pub enum Json {
    Null, Bool(bool), Number(f64), String(String),
    Array(Vec<Json>), Object(BTreeMap<String, Json>),
}
impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        if let Self::Object(map) = self { map.get(key) } else { None }
    }
    pub fn text(&self) -> Option<&str> {
        if let Self::String(s) = self { Some(s) } else { None }
    }
    pub fn array(&self) -> Option<&[Json]> {
        if let Self::Array(a) = self { Some(a) } else { None }
    }
}
pub fn parse(text: &str) -> Result<Json, String> {
    parse_bounded(text, 65_536)
}
pub fn parse_bounded(text: &str, maximum: usize) -> Result<Json, String> {
    if text.len() > maximum { return Err(format!("JSON exceeds {maximum} bytes")); }
    let mut p = Parser { bytes: text.as_bytes(), pos: 0 };
    let result = p.value(0)?;
    p.space();
    if p.pos != p.bytes.len() { return Err("Trailing JSON data".into()); }
    Ok(result)
}
struct Parser<'a> { bytes: &'a [u8], pos: usize }
impl Parser<'_> {
    fn space(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\n' | b'\r' | b'\t')) { self.pos += 1; }
    }
    fn take(&mut self) -> Result<u8, String> {
        let ch = *self.bytes.get(self.pos).ok_or("Incomplete JSON")?;
        self.pos += 1;
        Ok(ch)
    }
    fn expect(&mut self, ch: u8) -> Result<(), String> {
        if self.take()? == ch { Ok(()) } else { Err("Invalid JSON punctuation".into()) }
    }
    fn literal(&mut self, rest: &[u8]) -> Result<(), String> {
        for ch in rest { self.expect(*ch)?; }
        Ok(())
    }
    fn hex(&mut self) -> Result<u32, String> {
        let mut n = 0;
        for _ in 0..4 {
            n = n * 16 + (self.take()? as char).to_digit(16).ok_or("Invalid Unicode escape")?;
        }
        Ok(n)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.take()? {
                b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8 JSON string".into()),
                b'\\' => match self.take()? {
                    ch @ (b'"' | b'\\' | b'/') => out.push(ch),
                    b'b' => out.push(8), b'f' => out.push(12),
                    b'n' => out.push(b'\n'), b'r' => out.push(b'\r'), b't' => out.push(b'\t'),
                    b'u' => {
                        let mut n = self.hex()?;
                        if (0xd800..=0xdbff).contains(&n) {
                            self.literal(b"\\u")?;
                            let low = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&low) { return Err("Invalid surrogate pair".into()); }
                            n = 0x10000 + ((n - 0xd800) << 10) + low - 0xdc00;
                        }
                        let ch = char::from_u32(n).ok_or("Invalid Unicode scalar")?;
                        let mut buf = [0; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return Err("Invalid JSON escape".into()),
                },
                0..=31 => return Err("Unescaped control character in JSON".into()),
                ch => out.push(ch),
            }
        }
    }
    fn value(&mut self, depth: u8) -> Result<Json, String> {
        if depth > 32 { return Err("JSON nesting exceeds limit".into()); }
        self.space();
        match self.bytes.get(self.pos).copied().ok_or("Missing JSON value")? {
            b'"' => Ok(Json::String(self.string()?)),
            b'n' => { self.literal(b"null")?; Ok(Json::Null) }
            b't' => { self.literal(b"true")?; Ok(Json::Bool(true)) }
            b'f' => { self.literal(b"false")?; Ok(Json::Bool(false)) }
            b'[' => {
                self.pos += 1;
                let mut a = Vec::new();
                self.space();
                if self.bytes.get(self.pos) == Some(&b']') { self.pos += 1; return Ok(Json::Array(a)); }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.space();
                    match self.take()? {
                        b']' => return Ok(Json::Array(a)),
                        b',' => {}
                        _ => return Err("Invalid JSON array".into()),
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.space();
                if self.bytes.get(self.pos) == Some(&b'}') { self.pos += 1; return Ok(Json::Object(map)); }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    self.expect(b':')?;
                    if map.insert(key, self.value(depth + 1)?).is_some() { return Err("Duplicate JSON key".into()); }
                    self.space();
                    match self.take()? {
                        b'}' => return Ok(Json::Object(map)),
                        b',' => {}
                        _ => return Err("Invalid JSON object".into()),
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' { self.pos += 1; }
                if self.bytes.get(self.pos) == Some(&b'0') { self.pos += 1; }
                else { self.digits()?; }
                if self.bytes.get(self.pos) == Some(&b'.') { self.pos += 1; self.digits()?; }
                if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
                    self.pos += 1;
                    if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) { self.pos += 1; }
                    self.digits()?;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "Invalid number")?;
                let n: f64 = s.parse().map_err(|_| "Invalid number")?;
                if !n.is_finite() { return Err("Nonfinite JSON number".into()); }
                Ok(Json::Number(n))
            }
            _ => Err("Invalid JSON value".into()),
        }
    }
    fn digits(&mut self) -> Result<(), String> {
        let start = self.pos;
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) { self.pos += 1; }
        if start == self.pos { Err("Missing JSON digits".into()) } else { Ok(()) }
    }
}

/// `value` as a JSON string.
pub(crate) fn quote(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for c in value.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c < ' ' => result.push_str(&format!("\\u{:04x}", c as u32)),
            c => result.push(c),
        }
    }
    result.push('"');
    result
}
/// A JSON object of `fields`, whose values are already JSON.
pub(crate) fn object(fields: &[(&str, String)]) -> String {
    format!("{{{}}}", fields.iter().map(|(k, v)| format!("{}:{v}", quote(k))).collect::<Vec<_>>().join(","))
}
/// The reply to a request that failed, with the message the user sees.
pub(crate) fn failure(message: &str) -> String {
    object(&[("ok", "false".into()), ("message", quote(message))])
}
pub(crate) fn success(message: &str) -> String {
    object(&[("ok", "true".into()), ("message", quote(message))])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn valid_unicode_and_structure() {
        let j = parse(r#"{"city":"Montr\u00e9al \ud83d\ude80","items":[true,false,null,-1.25e2]}"#).unwrap();
        assert_eq!(j.get("city").and_then(Json::text), Some("Montréal 🚀"));
        assert_eq!(j.get("items").and_then(Json::array).unwrap().len(), 4);
    }
    #[test] fn rejects_ambiguous_or_incomplete_json() {
        for bad in [r#"{"a":1,"a":2}"#, r#"["\ud800"]"#, "[1,]", "01", "1e", "-",
                    r#"{"a":null}false"#, r#"{"a":"line
break"}"#, "1e999", "[true"] {
            assert!(parse(bad).is_err(), "accepted {bad}");
        }
    }
    #[test] fn limits_depth_and_size() {
        assert!(parse(&format!("{}0{}", "[".repeat(40), "]".repeat(40))).is_err());
        assert!(parse(&" ".repeat(65537)).is_err());
    }

    #[test]
    fn writers_escape_what_the_parser_reads() {
        assert_eq!(quote("a\"\\\n\u{0}é"), "\"a\\\"\\\\\\n\\u0000é\"");
        assert_eq!(success("x"), r#"{"ok":true,"message":"x"}"#);
        assert_eq!(parse(&failure("a\tb")).unwrap().get("message").and_then(Json::text), Some("a\tb"));
    }
}
