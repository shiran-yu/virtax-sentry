//! What real TLS clients sent to a local server, and a source of random choices.

/// xorshift64*: the same cases in every run.
pub struct Dice(pub u64);

impl Dice {
    pub fn roll(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.roll() >> 16) as usize % n
    }
}

pub enum Event {
    Client(Vec<u8>),
    /// How many bytes, and the first ones, up to `HEAD`.
    Server(usize, Vec<u8>),
}

/// Case, server name, events: written by `tests/data/capture.py`.
pub fn recorded() -> Vec<(String, String, Vec<Event>)> {
    let mut out: Vec<(String, String, Vec<Event>)> = Vec::new();
    let bytes = |h: &str| -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..][..2], 16).unwrap())
            .collect()
    };
    for l in include_str!("../tests/data/streams.txt").lines() {
        let w: Vec<&str> = l.split(' ').collect();
        match w[0] {
            "#" => out.push((w[1].into(), w[2].into(), Vec::new())),
            "c" => out.last_mut().unwrap().2.push(Event::Client(bytes(w[1]))),
            "s" => {
                let e = Event::Server(w[1].parse().unwrap(), bytes(w[2]));
                out.last_mut().unwrap().2.push(e);
            }
            _ => panic!("{l}"),
        }
    }
    assert!(out.len() >= 30, "{} recorded streams", out.len());
    out
}
