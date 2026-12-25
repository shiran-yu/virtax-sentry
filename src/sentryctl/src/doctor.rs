//! What holds on this node, judged from what sentryd reads back from the kernel.

use std::path::Path;

use sentry_common::ctrl::{DoctorCheck, ROUTED, VmStatusRow};
use serde::Serialize;

use crate::text::esc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    /// Counted, not held back: the operator gave this machine no policy.
    Watched,
    Fail,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub level: Level,
    pub what: String,
    pub detail: String,
}

fn finding(level: Level, what: impl Into<String>, detail: impl Into<String>) -> Finding {
    let (what, detail) = (what.into(), detail.into());
    Finding {
        level,
        what,
        detail,
    }
}

/// Exit codes of `sentryctl doctor`; clap uses 2.
pub mod code {
    pub const HELD: u8 = 0;
    pub const BROKEN: u8 = 1;
    /// Nothing is broken, but some machines have no policy.
    pub const WATCHED: u8 = 3;
}

/// Whether the policy given to this machine's net is what the kernel enforces.
pub fn judge(vm: &VmStatusRow) -> (Level, String) {
    let fail = |why: String| (Level::Fail, why);
    let first = vm.ingress_chain.first();
    if vm.net.as_deref() == Some(ROUTED) {
        return fail(format!("unprotected: {ROUTED}"));
    }
    if vm.state == "unprotected" || (vm.ingress_chain.is_empty() && vm.egress_chain.is_empty()) {
        return fail("unprotected: no program of sentry on this TAP".into());
    }
    if !first.is_some_and(|p| p.starts_with("sentry_ingress")) {
        return fail("sentry_ingress is not the first program".into());
    }
    if !vm.ingress_chain.iter().any(|p| p.starts_with("at_the_")) {
        return fail("virtax's own program is missing behind sentry_ingress".into());
    }
    if !vm
        .egress_chain
        .iter()
        .any(|p| p.starts_with("sentry_egress"))
    {
        return fail("sentry_egress is missing".into());
    }
    let named = vm.policy.as_deref().filter(|name| !name.is_empty());
    let differs = vm.applied_policy_id.is_some_and(|id| id != vm.policy_id)
        || vm.applied_flags.is_some_and(|flags| flags != vm.flags);
    match (vm.state.as_str(), named) {
        ("enforce", _) if differs => fail(format!(
            "the kernel holds policy {} flags {:#x}, given were policy {} flags {:#x}",
            vm.policy_id,
            vm.flags,
            vm.applied_policy_id.unwrap_or_default(),
            vm.applied_flags.unwrap_or_default(),
        )),
        ("enforce", Some(name)) => (Level::Ok, format!("policy {name} is enforced")),
        ("enforce", None) => fail("enforces, but no policy is named".into()),
        ("observe", Some(name)) => fail(format!("policy {name} is not enforced, only watched")),
        ("observe", None) if differs => fail("its policy is not enforced, only watched".into()),
        ("observe", None) => (Level::Watched, "no policy: only watched".into()),
        ("unresolved", _) => {
            let why = vm.why.as_deref().unwrap_or("its machine is not known");
            fail(format!("everything is dropped: {why}"))
        }
        ("", _) => fail("sentryd does not say whether the kernel enforces".into()),
        (other, _) => fail(format!("unknown state {other}")),
    }
}

/// The node's own switches.
pub fn judge_node(mode: &str, gate: Option<bool>) -> Vec<Finding> {
    let mode = match mode {
        "enforce" => finding(Level::Ok, "mode", "enforce"),
        "" => finding(Level::Fail, "mode", "unknown"),
        other => finding(
            Level::Fail,
            "mode",
            format!(
                "{other}: sentry drops nothing; what a breach shut in virtax stays shut until `reset-budget`"
            ),
        ),
    };
    let gate = match gate {
        Some(true) => finding(Level::Ok, "gate", "on"),
        Some(false) => finding(
            Level::Fail,
            "gate",
            "off or not whole: unjudged packets can leave (sentryctl doctor, exit_gate)",
        ),
        None => finding(Level::Fail, "gate", "unknown"),
    };
    vec![mode, gate]
}

/// `taps`: what `/sys/class/net` shows, so that a TAP sentryd does not know of cannot stay hidden.
pub fn examine(
    (mode, gate): (&str, Option<bool>),
    vms: &[VmStatusRow],
    checks: &[DoctorCheck],
    taps: &[(u32, String)],
) -> Vec<Finding> {
    let mut found = judge_node(mode, gate);
    for check in checks {
        let level = if check.ok { Level::Ok } else { Level::Fail };
        found.push(finding(level, &check.name, &check.detail));
    }
    for vm in vms {
        let (level, detail) = judge(vm);
        let machine = vm.machine_id.as_deref().unwrap_or("unknown machine");
        let net = vm.net.as_deref().unwrap_or("?");
        let what = format!("{machine}/{net} {} if={}", vm.vm_ip, vm.ifindex);
        found.push(finding(level, what, detail));
    }
    for (ifindex, name) in taps {
        if !vms.iter().any(|vm| vm.ifindex == *ifindex) {
            let detail = "unprotected: sentryd does not know this TAP";
            found.push(finding(Level::Fail, format!("{name} if={ifindex}"), detail));
        }
    }
    if vms.is_empty() && taps.is_empty() {
        found.push(finding(
            Level::Ok,
            "taps",
            "no machine is running here yet: there was none to check",
        ));
    }
    found
}

pub fn exit_code(found: &[Finding], allow_monitor_only: bool) -> u8 {
    let any = |level| found.iter().any(|f| f.level == level);
    if any(Level::Fail) {
        code::BROKEN
    } else if any(Level::Watched) && !allow_monitor_only {
        code::WATCHED
    } else {
        code::HELD
    }
}

pub fn print(found: &[Finding]) {
    for f in found {
        let level = match f.level {
            Level::Ok => "OK   ",
            Level::Watched => "WATCH",
            Level::Fail => "FAIL ",
        };
        let detail = if f.detail.is_empty() {
            "none"
        } else {
            &f.detail
        };
        println!("{level} {}: {}", esc(&f.what), esc(detail));
    }
    let count = |level| found.iter().filter(|f| f.level == level).count();
    println!(
        "doctor: {} ok, {} without a policy, {} failed",
        count(Level::Ok),
        count(Level::Watched),
        count(Level::Fail)
    );
}

/// Every TAP the worker made (`--taps virtax-x`), those of connected networks included.
pub fn live_taps(net: &Path) -> std::io::Result<Vec<(u32, String)>> {
    let mut taps = Vec::new();
    for entry in std::fs::read_dir(net)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("virtax-x")
            // One that went away in between is no TAP any more.
            && let Ok(ifindex) = std::fs::read_to_string(entry.path().join("ifindex"))
            && let Ok(ifindex) = ifindex.trim().parse()
        {
            taps.push((ifindex, name));
        }
    }
    taps.sort();
    Ok(taps)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn armed() -> VmStatusRow {
        VmStatusRow {
            ifindex: 7,
            vm_ip: "10.64.0.2".into(),
            machine_id: Some("mch_1".into()),
            net: Some("lan".into()),
            state: "enforce".into(),
            policy: Some("web".into()),
            epoch: 3,
            ingress_chain: vec!["sentry_ingress#1".into(), "at_the_machine#2".into()],
            egress_chain: vec!["sentry_egress#3".into()],
            ..VmStatusRow::default()
        }
    }

    fn watched() -> VmStatusRow {
        VmStatusRow {
            state: "observe".into(),
            policy: None,
            ..armed()
        }
    }

    fn code_of(vms: &[VmStatusRow], taps: &[(u32, String)]) -> u8 {
        exit_code(&examine(("enforce", Some(true)), vms, &[], taps), false)
    }

    #[test]
    fn only_an_enforced_policy_is_ok() {
        assert_eq!(judge(&armed()).0, Level::Ok);
        assert_eq!(judge(&watched()).0, Level::Watched);
        let but = |change: fn(&mut VmStatusRow)| {
            let mut vm = armed();
            change(&mut vm);
            judge(&vm)
        };
        for (broken, says) in [
            (but(|vm| vm.state = "unprotected".into()), "unprotected"),
            (
                but(|vm| (vm.state, vm.net) = ("unprotected".into(), Some(ROUTED.into()))),
                "routed network",
            ),
            (but(|vm| vm.state = "observe".into()), "not enforced"),
            (but(|vm| vm.state = "unresolved".into()), "not known"),
            (but(|vm| vm.state = String::new()), "does not say"),
            (but(|vm| vm.policy = None), "no policy is named"),
            // Restored with weaker flags than were given.
            (
                but(|vm| (vm.flags, vm.applied_flags) = (0x04, Some(0x1f))),
                "flags 0x4",
            ),
            (
                but(|vm| (vm.policy_id, vm.applied_policy_id) = (0, Some(1))),
                "policy 0",
            ),
            (but(|vm| vm.ingress_chain.reverse()), "not the first"),
            (but(|vm| vm.ingress_chain.truncate(1)), "virtax's own"),
            (but(|vm| vm.egress_chain.clear()), "sentry_egress"),
        ] {
            assert_eq!(broken.0, Level::Fail, "{}", broken.1);
            assert!(broken.1.contains(says), "{} / {says}", broken.1);
        }
    }

    #[test]
    fn exit_codes_tell_broken_from_unarmed_on_purpose() {
        assert_eq!(code_of(&[armed()], &[]), code::HELD);
        assert_eq!(code_of(&[armed(), watched()], &[]), code::WATCHED);
        let mixed = examine(("enforce", Some(true)), &[armed(), watched()], &[], &[]);
        assert_eq!(exit_code(&mixed, true), code::HELD);
        let drifted = VmStatusRow {
            state: "observe".into(),
            ..armed()
        };
        let both = examine(("enforce", Some(true)), &[watched(), drifted], &[], &[]);
        assert_eq!(exit_code(&both, true), code::BROKEN);
    }

    #[test]
    fn a_tap_that_sentryd_leaves_out_fails_and_a_node_without_machines_does_not() {
        let tap = |ifindex| (ifindex, "virtax-xabc".to_string());
        assert_eq!(code_of(&[armed()], &[tap(7)]), code::HELD);
        assert_eq!(code_of(&[armed()], &[tap(7), tap(9)]), code::BROKEN);
        assert_eq!(code_of(&[], &[tap(9)]), code::BROKEN);
        assert_eq!(code_of(&[], &[]), code::HELD);
        // What is wrong with the node is wrong without machines too.
        let found = examine(("enforce", Some(false)), &[], &[], &[]);
        assert_eq!(exit_code(&found, false), code::BROKEN);
    }

    #[test]
    fn a_node_that_does_not_enforce_fails() {
        for node in [
            ("observe", Some(true)),
            ("enforce", Some(false)),
            ("", Some(true)),
            ("enforce", None),
        ] {
            let found = examine(node, &[armed()], &[], &[]);
            assert_eq!(exit_code(&found, true), code::BROKEN, "{node:?}");
        }
        let bad = DoctorCheck {
            name: "maps".into(),
            ok: false,
            detail: "stale".into(),
        };
        let found = examine(("enforce", Some(true)), &[armed()], &[bad], &[]);
        assert_eq!(exit_code(&found, true), code::BROKEN);
    }

    #[test]
    fn taps_are_read_from_sysfs() {
        let dir = std::env::temp_dir().join(format!("sentryctl-taps-{}", std::process::id()));
        for (name, ifindex) in [
            ("virtax-xab", "12\n"),
            ("virtax-net0", "3\n"),
            ("eth0", "2\n"),
        ] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("ifindex"), ifindex).unwrap();
        }
        let taps = live_taps(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(taps, [(12, "virtax-xab".to_string())]);
    }
}
