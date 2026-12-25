//! Which guest process an event is about: read by the host from the guest kernel's memory. It decides
//! nothing, and nothing waits for it.

mod memory;

use std::net::Ipv4Addr;
use std::sync::Arc;

use sentry_common::SentryEvent;
use sentry_common::ctrl::AttribBridgeRequest;

use crate::DaemonState;
use crate::events::RowId;

const LONGEST_TEXT: usize = 256;

/// Text from inside a guest: control characters escaped, and cut.
fn plain(text: &str) -> String {
    let escaped = text.chars().flat_map(|c| {
        let raw = !c.is_control() && !is_format(c);
        let escaped = (!raw).then(|| c.escape_default());
        raw.then_some(c)
            .into_iter()
            .chain(escaped.into_iter().flatten())
    });
    escaped.take(LONGEST_TEXT).collect()
}

/// Characters that change how the text around them is shown.
fn is_format(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// The machine to ask about, or why nobody can be asked.
fn whom<'a>(ev: &SentryEvent, machine: Option<&'a str>) -> Result<&'a str, &'static str> {
    // A breach by incoming bytes.
    if ev.src_port == 0 {
        return Err("the event names no connection");
    }
    machine.ok_or("the machine was not known yet")
}

/// Asks about the event of a row that is in the history already. Never waits for the answer.
pub async fn ask(state: &Arc<DaemonState>, ev: &SentryEvent, machine: Option<&str>) {
    let row = RowId::of(ev);
    let flow = AttribBridgeRequest {
        vm_ip: Ipv4Addr::from(ev.vm_ip).to_string(),
        src_port: ev.src_port,
        dst_ip: Ipv4Addr::from(ev.dst_ip).to_string(),
        dst_port: ev.dst_port,
        proto: ev.proto,
    };
    let none = memory::off().or_else(|| match whom(ev, machine) {
        Ok(machine) => memory::ask(state, row, machine, &flow),
        Err(why) => Some(memory::unknown(why)),
    });
    if none.is_some() {
        row.amend(&mut *state.events.lock().await, |row| {
            row.guest_kernel_memory = none;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_nobody_can_be_asked_about_says_why() {
        let mut ev = SentryEvent::default();
        assert!(whom(&ev, Some("a")).unwrap_err().contains("no connection"));
        ev.src_port = 40_000;
        assert_eq!(whom(&ev, Some("a")), Ok("a"));
        assert!(whom(&ev, None).unwrap_err().contains("not known yet"));
    }

    #[test]
    fn text_from_a_guest_is_one_short_line() {
        assert_eq!(plain("/usr/bin/curl -d 'x=1'"), "/usr/bin/curl -d 'x=1'");
        assert_eq!(plain("a\nb\u{1b}[2J\u{202e}c"), "a\\nb\\u{1b}[2J\\u{202e}c");
        assert_eq!(plain("a\u{61c}b\u{e0041}"), "a\\u{61c}b\\u{e0041}");
        assert_eq!(plain(&"x".repeat(9000)).len(), LONGEST_TEXT);
    }
}
