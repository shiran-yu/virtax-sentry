//! The binary against a stand-in for sentryd. `SENTRYCTL=PATH` tests another build.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};

struct Fake {
    dir: PathBuf,
}

impl Fake {
    /// Answers each request with what `answers` has for its `op`: of a list one after the other, the
    /// last one again and again. For null it hangs up.
    fn new(name: &str, mut answers: Value) -> Self {
        let dir = std::env::temp_dir().join(format!("sentryctl-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("sock")).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let asked: Value = serde_json::from_str(&line).unwrap();
                let answer = match &mut answers[asked["op"].as_str().unwrap()] {
                    Value::Array(all) if all.len() > 1 => all.remove(0),
                    Value::Array(all) => all[0].clone(),
                    one => one.clone(),
                };
                if !answer.is_null() {
                    let _ = writeln!(stream, "{answer}");
                }
            }
        });
        let fake = Self { dir };
        fake.vx("");
        fake
    }

    /// A vx that notes how it was called.
    fn vx(&self, then: &str) {
        let vx = self.dir.join("vx");
        let note = "#!/bin/sh\necho \"$@\" >> \"$(dirname \"$0\")/called\"\n";
        std::fs::write(&vx, format!("{note}{then}\n")).unwrap();
        std::fs::set_permissions(&vx, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self, words: &str) -> Output {
        let bin = std::env::var("SENTRYCTL").unwrap_or(env!("CARGO_BIN_EXE_sentryctl").into());
        let words = words.replace("VX", self.dir.join("vx").to_str().unwrap());
        Command::new(bin)
            .arg("--ctrl-sock")
            .arg(self.dir.join("sock"))
            .args(words.split(' '))
            .output()
            .unwrap()
    }

    fn vx_called(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("called")).ok()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn row(state: &str, policy: Option<&str>) -> Value {
    json!({
        "ifindex": 7, "vm_ip": "10.64.0.2", "machine_id": "mch_1", "net": "lan",
        "state": state, "policy": policy, "epoch": 3,
        "policy_id": 1, "flags": 0x1f, "applied_policy_id": 1, "applied_flags": 0x1f,
        "tx_packets": 0, "tx_bytes": 0, "rx_packets": 0, "rx_bytes": 0,
        "drops_policy": 0, "drops_quota": 0, "drops_dns": 0, "drops_sni": 0,
        "dns_redirects": 0, "sni_checked": 0, "sni_allowed": 0,
        "ingress_chain": ["sentry_ingress#1", "at_the_machine#2"], "egress_chain": ["sentry_egress#3"],
    })
}

fn but(mut row: Value, key: &str, value: Value) -> Value {
    row[key] = value;
    row
}

fn answers(vms: &[Value], egress: &str) -> Value {
    json!({
        "get_status": {"status": "status", "gateway_ip": "10.64.0.1", "sentry_gw_ip": null,
                       "vms": vms, "mode": "enforce", "gate": true},
        "doctor": {"status": "doctor", "checks": [{"name": "maps", "ok": true, "detail": "same"}]},
        "arm": {"status": "armed", "machine": "mch_1", "net": "lan", "policy": "allow", "epoch": 3,
                "state": "enforce", "egress": egress},
        "get_events": {"status": "events", "events": [{
            "ts_ns": 1, "vm_ip": "10.64.0.2", "machine_id": null, "dst_ip": "1.1.1.1", "src_port": 1,
            "dst_port": 443, "proto": 6, "kind": "drop", "reason": "no_sni", "action": "drop", "bytes": 1,
            "sni_hash": "", "expected_hash": "", "enforcement_trust": "",
            "guest_kernel_memory": {"state": "held", "processes": [
                {"pid": 7, "comm": "x", "exe": "\u{1b}[2J\n\u{9b}1m"}]}}]},
        "disarm": {"status": "error", "error": "no machine \u{1b}[2J"},
    })
}

#[test]
fn doctor_exit_codes() {
    let armed = || row("enforce", Some("allow"));
    let watched = || {
        let row = but(row("observe", None), "applied_policy_id", Value::Null);
        but(but(row, "applied_flags", Value::Null), "flags", json!(0))
    };
    let cases = [
        ("held", vec![armed()], 0),
        ("mixed", vec![armed(), watched()], 3),
        ("fresh-node", vec![], 0),
        ("none-guarded", vec![row("unprotected", None)], 1),
        ("unprotected", vec![armed(), row("unprotected", None)], 1),
        (
            "no-policy",
            vec![but(row("enforce", None), "policy_id", json!(0))],
            1,
        ),
        ("weaker-flags", vec![but(armed(), "flags", json!(4))], 1),
        ("unresolved", vec![row("unresolved", None)], 1),
    ];
    let mut wrong = Vec::new();
    for (name, vms, code) in cases {
        let fake = Fake::new(name, answers(&vms, "nothing"));
        let said = fake.run("doctor");
        if said.status.code() != Some(code) {
            wrong.push(format!("{name}: {:?}, not {code}", said.status.code()));
        }
        if name == "mixed" {
            let meant = fake.run("doctor --allow-monitor-only");
            assert_eq!(meant.status.code(), Some(0));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

const ARM: &str = "arm mch_1 --allow example.com --timeout-secs 0 --vx-bin VX";

/// `ARM` must fail, say `says` and leave vx alone.
#[track_caller]
fn stays_shut(name: &str, answers: Value, says: &str) -> String {
    let fake = Fake::new(name, answers);
    let said = fake.run(ARM);
    let text = String::from_utf8(said.stderr).unwrap();
    assert_eq!(fake.vx_called(), None, "{name}: {text}");
    assert_eq!(said.status.code(), Some(1), "{name}: {text}");
    assert!(text.contains(says), "{name}: {text}");
    text
}

fn budget(tripped: bool) -> Value {
    json!({"limit_tx": 20_000_000, "limit_rx": 0, "spent_tx": 20_000_100, "spent_rx": 0,
           "action": "egress_none", "tripped": tripped})
}

#[test]
fn arm_does_not_open_what_a_breach_closed() {
    let armed = row("enforce", Some("allow"));
    let spent = but(armed.clone(), "budget", budget(true));
    let raised = but(armed.clone(), "budget", budget(false));
    let reset = "sentryctl reset-budget --net=lan -- mch_1";
    stays_shut(
        "spent",
        answers(std::slice::from_ref(&spent), "nothing"),
        "budget is spent",
    );

    // The new limit is higher, so the row after `Arm` does not show the breach any more.
    let mut all = answers(std::slice::from_ref(&raised), "nothing");
    let after = all["get_status"].take();
    let before = answers(&[spent], "nothing")["get_status"].take();
    all["get_status"] = json!([before, after]);
    stays_shut("raised", all, reset);

    // sentryd may say so itself.
    let all = answers(&[raised], "nothing (breach)");
    stays_shut("breach", all, reset);
}

#[test]
fn arm_does_not_open_egress_without_the_exit_gate() {
    let armed = row("enforce", Some("allow"));
    for (name, gate) in [("gate-off", json!(false)), ("gate-unknown", Value::Null)] {
        let mut all = answers(std::slice::from_ref(&armed), "nothing");
        all["get_status"]["gate"] = gate;
        let said = stays_shut(name, all, "this node's gate is");
        // `sentryctl gate on` does not mend one that cannot be attached: doctor says what is wrong.
        assert_eq!(said.contains("exit_gate"), name == "gate-off", "{said}");
    }
}

#[test]
fn arm_says_not_armed_only_if_nothing_was_stored() {
    let with = |answer: Value| {
        let mut all = answers(&[row("enforce", Some("allow"))], "nothing");
        all["arm"] = answer;
        all
    };
    let error = |error: &str| with(json!({"status": "error", "error": error}));
    stays_shut("refused", error("no machine mch_1"), "not armed: sentryd");
    let saved = error("saved, but not all of it is in the kernel yet; sentryd tries on: boom");
    for (name, all) in [("saved", saved), ("hung-up", with(Value::Null))] {
        let said = stays_shut(name, all, "may have stored the policy");
        assert!(!said.contains("not armed"), "{said}");
    }
}

#[test]
fn a_failed_vx_is_no_proof_that_egress_is_closed() {
    let all = || answers(&[row("enforce", Some("allow"))], "nothing");
    let fake = Fake::new("vx-fails", all());
    fake.vx("echo 'the connection was lost' >&2; exit 1");
    let said = fake.run(ARM);
    let text = String::from_utf8(said.stderr).unwrap();
    assert_eq!(said.status.code(), Some(1));
    assert!(!text.contains("lets nothing out"), "{text}");
    assert!(text.contains("not known") && text.contains("vx machine get -- mch_1"));

    let fake = Fake::new("vx-missing", all());
    let said = fake.run(&ARM.replace("VX", "/nonexistent/vx"));
    let text = String::from_utf8(said.stderr).unwrap();
    assert!(text.contains("still lets nothing out"), "{text}");
}

#[test]
fn commands_to_paste_keep_a_name_in_quotes() {
    let mut all = answers(&[], "everything");
    all["arm"]["net"] = json!("lan;touch PWNED");
    stays_shut(
        "quotes",
        all,
        "vx machine egress --none -- mch_1 'lan;touch PWNED'",
    );
}

#[test]
fn disarm_says_that_egress_may_be_open() {
    let mut all = answers(&[], "nothing");
    all["disarm"] = json!({"status": "ok", "message": "mch_1 is only watched"});
    let said = Fake::new("disarm", all).run("disarm mch_1");
    assert!(said.status.success());
    let text = String::from_utf8(said.stderr).unwrap();
    assert!(
        text.contains("vx machine egress --none -- mch_1 NET"),
        "{text}"
    );
}

#[test]
fn arm_opens_egress_only_behind_the_whole_policy() {
    let armed = row("enforce", Some("allow"));

    let fake = Fake::new("arm-ok", answers(std::slice::from_ref(&armed), "nothing"));
    let said = fake.run(ARM);
    assert!(said.status.success(), "{said:?}");
    // The net is the one sentryd named, not eth0.
    let called = fake.vx_called().unwrap();
    assert_eq!(called, "machine egress --all -- mch_1 lan\n");

    // sentryd restarted in between and brought an older, weaker policy back: rows agree, epoch does not.
    let weaker = but(armed.clone(), "applied_flags", json!(4));
    let weaker = but(but(weaker, "flags", json!(4)), "epoch", json!(2));
    let fake = Fake::new(
        "arm-weaker",
        answers(std::slice::from_ref(&weaker), "nothing"),
    );
    assert_eq!(fake.run(ARM).status.code(), Some(1));
    assert_eq!(fake.vx_called(), None);

    // No claim of "closed" when it is not.
    let fake = Fake::new("arm-open", answers(&[weaker], "everything"));
    let said = String::from_utf8(fake.run(ARM).stderr).unwrap();
    assert!(said.contains("IS OPEN"), "{said}");

    let fake = Fake::new(
        "arm-rules",
        answers(std::slice::from_ref(&armed), "rules(2)"),
    );
    assert!(fake.run(ARM).status.success());
    assert_eq!(fake.vx_called(), None);

    let fake = Fake::new("arm-unknown", answers(&[armed], "unknown"));
    let said = String::from_utf8(fake.run(ARM).stderr).unwrap();
    assert!(said.contains("vx machine get -- mch_1"), "{said}");
    assert_eq!(fake.vx_called(), None);
}

#[test]
fn nothing_a_guest_or_sentryd_says_reaches_the_terminal_raw() {
    let fake = Fake::new("raw", answers(&[], "nothing"));
    for words in ["events", "--json events", "disarm mch_1"] {
        let said = fake.run(words);
        let all = [said.stdout, said.stderr].concat();
        assert!(!all.is_empty());
        let raw = all
            .iter()
            .find(|b| **b != b'\n' && !(0x20..0x7f).contains(*b));
        assert_eq!(raw, None, "{words}: {}", String::from_utf8_lossy(&all));
    }
    let lines = fake
        .run("events")
        .stdout
        .iter()
        .filter(|b| **b == b'\n')
        .count();
    assert_eq!(lines, 1);
}
