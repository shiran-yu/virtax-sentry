//! What a guest or a daemon says, made safe for a terminal.

/// Only visible ASCII and spaces stay. A guest picks the names of its processes, and an escape
/// sequence or a right-to-left mark in one could rewrite the operator's screen.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            ' '..='~' if c != '\\' => out.push(c),
            _ => out.extend(c.escape_default()),
        }
    }
    out
}

/// One word of a command line that the operator may paste. No backslash: `esc` would double it and so
/// open the quotes.
pub fn shell(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    match !word.is_empty() && word.chars().all(plain) {
        true => word.into(),
        false => format!("'{}'", word.replace('\'', r#"'"'"'"#)),
    }
}

/// A guest's string as one field: in quotes, so that it cannot pass for the fields after it.
pub fn quoted(s: &str) -> String {
    const MOST: usize = 200;
    let cut: String = s.chars().take(MOST).collect();
    let more = if cut.len() < s.len() { "..." } else { "" };
    format!("\"{}\"{more}", esc(&cut).replace('"', "\\\""))
}

/// The same JSON in ASCII. serde_json leaves DEL, C1 controls and text direction marks as they are.
pub fn ascii(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() && c != '\x7f' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

pub fn bytes(b: u64) -> String {
    const UNITS: [(&str, u64); 3] = [("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)];
    match UNITS.iter().find(|(_, size)| b >= *size) {
        Some((unit, size)) => format!("{:.1} {unit}", b as f64 / *size as f64),
        None => format!("{b} B"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIL: &str = "sh\x1b[2J\r\nOK\u{9b}1m\u{202e}\x7f\" reason=allowed\\";

    #[test]
    fn a_guests_string_cannot_steer_the_terminal() {
        assert_eq!(
            quoted(EVIL),
            r#""sh\u{1b}[2J\r\nOK\u{9b}1m\u{202e}\u{7f}\" reason=allowed\\""#
        );
        assert!(quoted(&"a".repeat(9999)).len() < 210);
        assert_eq!(esc("mch_1 10.64.0.2"), "mch_1 10.64.0.2");
    }

    #[test]
    fn a_pasted_name_stays_one_word() {
        assert_eq!(shell("mch_1-a.b"), "mch_1-a.b");
        for name in ["lan;touch PWNED", "a'b;c $(d) `e`", "", "it''s", "x|y&z>"] {
            let line = format!("printf %s {}", esc(&shell(name)));
            let sh = std::process::Command::new("sh")
                .args(["-c", &line])
                .output();
            assert_eq!(String::from_utf8(sh.unwrap().stdout).unwrap(), name);
        }
    }

    #[test]
    fn json_stays_the_same_value_in_ascii() {
        let raw = serde_json::to_string(&format!("{EVIL}\u{1f600}")).unwrap();
        let safe = ascii(&raw);
        assert!(safe.bytes().all(|b| (0x20..0x7f).contains(&b)), "{safe}");
        assert_eq!(
            serde_json::from_str::<String>(&safe).unwrap(),
            format!("{EVIL}\u{1f600}")
        );
    }

    #[test]
    fn bytes_have_a_unit() {
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(5 << 20), "5.0 MiB");
    }
}
