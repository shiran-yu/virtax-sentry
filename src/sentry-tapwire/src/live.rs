//! Real TLS clients on a real TCP stack: a second TAP plays the guest's network card, and its frames go
//! through the chain with the virtio header the guest kernel chose.
use crate::cases::GOOD;
use crate::rig::{Rig, enter, sh, tap};
use anyhow::{Context, Result};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

const VM: &str = "tapwire-vm";
const EVIL: &str = "evil.tapwire.test";

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = sh(&format!("ip netns del {VM}"));
    }
}

/// Carries frames both ways until told to stop. Returns nothing but counts GSO frames of the guest.
fn relay(
    mut guest: File,
    mut chain: File,
    stop: &AtomicBool,
    gso: &AtomicU64,
    partial: &AtomicU64,
) {
    let mut buf = vec![0u8; 70000];
    while !stop.load(Relaxed) {
        let mut p = [&guest, &chain].map(|f| libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        unsafe { libc::poll(p.as_mut_ptr(), 2, 100) };
        while let Ok(n) = guest.read(&mut buf) {
            gso.fetch_add(u64::from(buf[1] != 0), Relaxed);
            partial.fetch_add(u64::from(buf[0] & 1), Relaxed);
            let _ = chain.write_all(&buf[..n]);
        }
        while let Ok(n) = chain.read(&mut buf) {
            let _ = guest.write_all(&buf[..n]);
        }
    }
}

pub fn run(rig: Rig, clients: &Path, out: &Path) -> Result<()> {
    let _ = sh(&format!("ip netns del {VM} || true"));
    sh(&format!(
        "ip netns add {VM}; ip netns exec {VM} sysctl -qw net.ipv6.conf.all.disable_ipv6=1"
    ))?;
    sh(&format!(
        "nsenter --net=/run/netns/{} sh -ec '
           ip link set lo up; ip link set tw-out down; ip link set tw-out arp on address 02:00:0a:40:00:01 up
           ip addr add 198.51.100.10/24 dev tw-out; ip route add 10.64.0.0/16 dev tw-out
           ip neigh replace {} lladdr 02:00:0a:40:00:02 nud permanent dev tw-out'",
        rig.out, rig.vm()
    ))?;
    let log = out.join("server.log");
    let _ = std::fs::remove_file(&log);
    let script = out.join("server.py");
    std::fs::write(&script, include_str!("server.py"))?;
    let _server = Kill(
        Command::new("nsenter")
            .args([&format!("--net=/run/netns/{}", rig.out), "python3", "-I"])
            .args([&script, &log])
            .stderr(File::create(out.join("server.err"))?)
            .spawn()?,
    );
    for _ in 0..100 {
        if std::fs::read_to_string(&log).is_ok_and(|s| s.contains("ready")) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let seen = |name: &str| {
        std::fs::read_to_string(&log)
            .map(|s| s.lines().filter(|l| *l == name).count())
            .unwrap_or(0)
    };

    let dir = clients.display();
    let get = |n: &str, opt: &str| {
        format!(
            "printf 'GET / HTTP/1.0\\r\\nHost: {n}\\r\\n\\r\\n' | openssl s_client -quiet -connect 198.51.100.10:443 -servername {n} {opt} | wc -c | grep -qE '^[0-9]{{6}}'"
        )
    };
    let curl = |n: &str, opt: &str| {
        format!("curl -skf -o /dev/null {opt} --resolve {n}:443:198.51.100.10 https://{n}/")
    };
    let own = |c: &str, n: &str, opt: &str| format!("{dir}/{c}-client 198.51.100.10:443 {n} {opt}");
    let mut t = format!(
        "{:18}{:>5}{:>20}{:>20}{:>14}{:>14}\n",
        "client", "TSO", "granted name ok", "denied name ok", "GSO frames", "csum partial"
    );
    for tso in [true, false] {
        enter(VM)?;
        let guest = tap("vm0", if tso { 3 } else { 0 })?;
        sh(
            "ip link set lo up; ip link set vm0 address 02:00:0a:40:00:02 mtu 1450 up
            ip addr add 10.64.0.2/32 dev vm0; ip route add default dev vm0
            ip neigh replace 198.51.100.10 lladdr 02:00:0a:40:00:01 nud permanent dev vm0",
        )?;
        for (client, tries) in [
            ("openssl-pq", 10),
            ("openssl-x25519", 10),
            ("openssl-tls12", 10),
            ("curl-pq", 10),
            ("go-pq", 10),
            ("go-x25519", 10),
            ("rustls-pq", 30),
            ("rustls-x25519", 10),
        ] {
            let cmd = |n: &str| match client {
                "openssl-pq" => get(n, ""),
                "openssl-x25519" => get(n, "-groups X25519"),
                "openssl-tls12" => get(n, "-tls1_2"),
                "curl-pq" => curl(n, ""),
                "go-pq" => own("go", n, ""),
                "go-x25519" => own("go", n, "x25519"),
                "rustls-pq" => own("rustls", n, ""),
                _ => own("rustls", n, "x25519"),
            };
            let (stop, gso, partial) = (
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicU64::new(0)),
                Arc::new(AtomicU64::new(0)),
            );
            let (g, c) = (guest.try_clone()?, rig.tap.try_clone()?);
            let (s2, g2, p2) = (stop.clone(), gso.clone(), partial.clone());
            let carrier = std::thread::spawn(move || relay(g, c, &s2, &g2, &p2));
            let mut ok = [0, 0];
            // side by side, because a stopped one only ends at its time limit
            let all: Vec<(usize, Child)> = [(0, GOOD, tries), (1, EVIL, 3)]
                .into_iter()
                .flat_map(|(i, name, n)| (0..n).map(move |_| (i, name)))
                .map(|(i, name)| {
                    let mut c = Command::new("timeout");
                    c.args(["4", "sh", "-c", &cmd(name)]);
                    Ok((i, c.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?))
                })
                .collect::<Result<_>>()?;
            for (i, mut c) in all {
                ok[i] += u32::from(c.wait()?.success());
            }
            stop.store(true, Relaxed);
            carrier.join().ok().context("relay")?;
            writeln!(
                t,
                "{client:18}{:>5}{:>17}/{tries}{:>18}/3{:>14}{:>14}",
                if tso { "on" } else { "off" },
                ok[0],
                ok[1],
                gso.load(Relaxed),
                partial.load(Relaxed)
            )?;
        }
    }
    writeln!(
        t,
        "\nserver's log: {} hellos named {GOOD}, {} named {EVIL}\n\n{}",
        seen(GOOD),
        seen(EVIL),
        {
            enter(&rig.ns)?;
            rig.chain()?
        }
    )?;
    std::fs::write(out.join("live.txt"), &t)?;
    print!("{t}");
    Ok(())
}
