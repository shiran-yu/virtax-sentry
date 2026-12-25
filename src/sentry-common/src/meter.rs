//! Arithmetic of the meter, shared by kernel and tests.

/// What one machine may send to sentry-gw's port 53, in datagrams and TCP segments together. All machines
/// of the node share the socket behind it.
pub const DNS_PER_SEC: u64 = 100;
/// So many at once after a pause.
pub const DNS_BURST: u64 = 200;

/// Segments a frame becomes and their bytes together, each with its own `head` bytes of headers.
/// Counted here: a guest can write any `gso_segs`.
#[inline(always)]
pub fn on_the_wire(len: u32, head: u32, gso_size: u32) -> (u32, u32) {
    let payload = len.saturating_sub(head);
    if gso_size == 0 || payload <= gso_size {
        return (1, len);
    }
    let segs = (payload - 1) / gso_size + 1;
    // A gso_size of 1 at 64 KB of payload is 4 MB.
    (segs, len + (segs - 1) * head)
}

/// Tokens for the time from `last` to `now`, and the time they stand for. 0 tokens: too early. The
/// caller adds no more than the bucket has room for.
#[inline(always)]
pub fn refill(bytes_per_sec: u64, last: u64, now: u64) -> (u64, u64) {
    let ms = now.saturating_sub(last) / 1_000_000;
    if ms == 0 {
        return (0, last);
    }
    // After a minute, or at a rate that would overflow, it is full, however far below 0 it was.
    if ms > 60_000 || bytes_per_sec > 1_000_000_000_000 {
        return (i64::MAX as u64, now);
    }
    (ms * bytes_per_sec / 1000, last + ms * 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second in nanoseconds.
    const S: u64 = 1_000_000_000;

    #[test]
    fn a_frame_costs_what_its_segments_carry() {
        assert_eq!(on_the_wire(1514, 54, 0), (1, 1514));
        assert_eq!(on_the_wire(54, 54, 1448), (1, 54));
        assert_eq!(on_the_wire(66 + 1448, 66, 1448), (1, 1514));
        assert_eq!(on_the_wire(66 + 1449, 66, 1448), (2, 1515 + 66));
        for payload in [1u32, 1447, 1448, 2896, 65_000, 200_000] {
            for size in [1u32, 536, 1448] {
                let (segs, wire) = on_the_wire(66 + payload, 66, size);
                let cut = (0..payload).step_by(size as usize);
                assert_eq!(segs as usize, cut.clone().count());
                assert_eq!(wire, cut.map(|at| 66 + size.min(payload - at)).sum::<u32>());
            }
        }
    }

    #[test]
    fn tokens_come_at_the_rate_whatever_the_steps() {
        let (mut last, mut sum) = (S, 0);
        // Ten seconds in steps of 1.7 ms.
        for i in 1..=5882u64 {
            let (added, upto) = refill(1_000_000, last, S + i * 1_700_000);
            (last, sum) = (upto, sum + added);
        }
        assert!((9_998_000..=10_000_000).contains(&sum), "{sum}");
        assert_eq!(refill(1_000_000, S, S + 999_999), (0, S));
        const FULL: u64 = i64::MAX as u64;
        assert_eq!(refill(u64::MAX, S, 2 * S), (FULL, 2 * S));
        assert_eq!(refill(9, 0, u64::MAX), (FULL, u64::MAX));
    }

    #[test]
    fn a_longer_pause_never_gives_less() {
        let rate = 10_000;
        let mut before = 0;
        for secs in [1, 59, 60, 61, 3600, 1 << 30] {
            let (added, _) = refill(rate, S, S + secs * S);
            assert!(
                added >= before && added >= secs * rate,
                "{added} after {secs} s"
            );
            before = added;
        }
    }
}
