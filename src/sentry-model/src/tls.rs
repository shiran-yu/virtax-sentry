//! Hellos to send, and a reader that shares no code with `sentry_common::hello`.

pub fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = kind.to_be_bytes().to_vec();
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

pub fn sni(name: &str) -> Vec<u8> {
    let n = name.len() as u16;
    let mut body = (n + 3).to_be_bytes().to_vec();
    body.push(0);
    body.extend(n.to_be_bytes());
    body.extend(name.as_bytes());
    ext(0, &body)
}

/// The handshake message, without a record header.
pub fn message(exts: &[Vec<u8>]) -> Vec<u8> {
    let exts = exts.concat();
    let mut body = vec![3, 3];
    body.extend([0x52; 32]);
    body.push(0);
    body.extend([0, 2, 0x13, 1, 1, 0]);
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let mut out = vec![1];
    out.extend(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend(body);
    out
}

pub fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

pub fn hello(exts: &[Vec<u8>]) -> Vec<u8> {
    record(0x16, &message(exts))
}

/// A hello filled up to `len` bytes with an extension nobody knows.
pub fn hello_of(len: usize, exts: &[Vec<u8>]) -> Vec<u8> {
    let short = hello(exts).len() + 4;
    let mut exts = exts.to_vec();
    exts.push(ext(0x7777, &vec![0x2e; len - short]));
    let out = hello(&exts);
    assert_eq!(out.len(), len);
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Read {
    /// Names in whole hellos, one list per hello.
    pub hellos: Vec<Vec<String>>,
    /// Names that are complete in a hello that is not.
    pub early: Vec<String>,
    /// Nothing that follows can be read as a hello any more.
    pub over: bool,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn number(&mut self, n: usize) -> Option<usize> {
        Some(self.take(n)?.iter().fold(0, |v, b| v << 8 | *b as usize))
    }
}

/// Collects names and whether early data is offered. `None`: the body ends too soon.
fn body(b: &[u8], names: &mut Vec<String>, early: &mut bool) -> Option<()> {
    let mut c = Cursor(b);
    c.take(34)?;
    let n = c.number(1)?;
    c.take(n)?;
    let n = c.number(2)?;
    c.take(n)?;
    let n = c.number(1)?;
    c.take(n)?;
    if c.0.is_empty() {
        return Some(());
    }
    c.take(2)?;
    while !c.0.is_empty() {
        let kind = c.number(2)?;
        let len = c.number(2)?;
        let data = c.take(len)?;
        match kind {
            0 => {
                let mut l = Cursor(data);
                l.take(2)?;
                while !l.0.is_empty() {
                    l.take(1)?;
                    let n = l.number(2)?;
                    names.push(String::from_utf8_lossy(l.take(n)?).into_owned());
                }
            }
            // A front that holds the key acts on the inner name. Here it is in the clear.
            0xfe0d => names.push(String::from_utf8_lossy(data).into_owned()),
            42 => *early = true,
            _ => {}
        }
    }
    Some(())
}

/// What the most lenient server reads from a stream: it accepts everything that
/// some TLS library accepts. Any version byte below 16, empty records, any number of
/// ChangeCipherSpec and alert records, several messages in one record, any number of
/// hellos, records it has only part of, and application data after a hello that
/// offered early data. Not counted: wolfSSL built with early data skips it even if none was offered.
pub fn read(stream: &[u8]) -> Read {
    let (out, early) = pass(stream, false);
    if early { pass(stream, true).0 } else { out }
}

fn pass(stream: &[u8], skip_data: bool) -> (Read, bool) {
    let mut out = Read::default();
    let mut shakes = Vec::new();
    let mut early = false;
    let mut c = Cursor(stream);
    while let Some(kind) = c.0.first() {
        let known = matches!(kind, 0x14..=0x16) || *kind == 0x17 && skip_data;
        if !known || c.0.get(1).is_some_and(|v| *v >= 0x10) {
            out.over = true;
            break;
        }
        let Some(head) = c.take(5) else { break };
        let len = (head[3] as usize) << 8 | head[4] as usize;
        let data = &c.0[..len.min(c.0.len())];
        c.0 = &c.0[data.len()..];
        if head[0] == 0x16 {
            shakes.extend(data);
        }
    }
    let mut m = Cursor(&shakes);
    while let Some(kind) = m.number(1) {
        if kind != 1 {
            out.over = true;
            break;
        }
        let Some(len) = m.number(3) else { break };
        let mut names = Vec::new();
        let Some(b) = m.take(len) else {
            body(m.0, &mut names, &mut early);
            out.early = names;
            break;
        };
        if body(b, &mut names, &mut early).is_none() {
            out.over = true;
            break;
        }
        out.hellos.push(names);
    }
    (out, early)
}
