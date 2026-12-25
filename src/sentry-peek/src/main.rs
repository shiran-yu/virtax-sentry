//! The library as a tool. Needs root to open /dev/virtax-control and gives it up right after.

use std::io::Error;
use std::process::ExitCode;
use std::time::Instant;

use sentry_peek::abi;
use sentry_peek::memory::{Machine, Raw, Source};
use sentry_peek::walk::{Answer, Connection, Guest, Process, Protocol};

const USAGE: &str = "usage: sentry-peek machines
       sentry-peek tasks MACHINE
       sentry-peek who MACHINE tcp|udp LOCAL_IP:PORT PEER_IP:PORT [TIMES]
MACHINE is a virtax machine's id, or file:PATH for a memory file of QEMU";

/// The guest chose these bytes: nothing of them reaches a terminal raw, and a space cannot start a field of its own.
fn plain(text: &str) -> String {
    text.escape_default().to_string().replace(' ', "\\x20")
}

fn shown(p: &Process) -> String {
    let pids: Vec<String> = p.pids.iter().map(u32::to_string).collect();
    let exe = p.exe.as_deref().map_or_else(|| "-".into(), plain);
    format!(
        "pid={} ppid={} uid={} kernel={} started_ns={} namespace={} name={} exe={exe}",
        pids.join("/"),
        p.parent,
        p.uid,
        p.kernel,
        p.started_ns,
        if p.apart { "own" } else { "first" },
        plain(&p.name)
    )
}

fn give_up_root() -> Result<(), Error> {
    const NOBODY: libc::uid_t = 65534;
    // SAFETY: plain numbers and an empty list.
    let done = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setresgid(NOBODY, NOBODY, NOBODY) == 0
            && libc::setresuid(NOBODY, NOBODY, NOBODY) == 0
            && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
    };
    if done {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

fn answer(guest: &Guest, wanted: &Connection) -> String {
    match guest.who(wanted) {
        Ok(Answer::Held {
            state,
            port_only,
            sockets,
            unheld,
            by,
        }) => {
            let by_what = if port_only { "port" } else { "connection" };
            let mut said = format!(
                "held state={state} match={by_what} sockets={sockets} unheld={unheld} holders={}",
                by.len()
            );
            for process in &by {
                said += &format!("\n  {}", shown(process));
            }
            said
        }
        Ok(Answer::Unheld { state, open }) => format!("unheld state={state} open={open}"),
        Ok(Answer::Absent) => "absent".into(),
        Err(why) => format!("unknown {why:?}"),
    }
}

fn run() -> Result<ExitCode, String> {
    let said: Vec<String> = std::env::args().skip(1).collect();
    let said: Vec<&str> = said.iter().map(String::as_str).collect();
    let control;
    let source: Box<dyn Source> = match said[..] {
        ["machines"] | ["tasks" | "who", _, ..] => {
            match said.get(1).and_then(|m| m.strip_prefix("file:")) {
                Some(path) => {
                    let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
                    let size = file.metadata().map_err(|e| format!("{path}: {e}"))?.len();
                    Box::new(Raw { file, size })
                }
                None => {
                    control = abi::Control::open().map_err(|e| format!("the host module: {e}"))?;
                    give_up_root().map_err(|e| format!("cannot give up root: {e}"))?;
                    let regions = control.regions().map_err(|e| format!("the regions: {e}"))?;
                    let Some(machine) = said.get(1) else {
                        for r in &regions {
                            println!(
                                "{} region={} size={} taken={}",
                                plain(&r.memory),
                                plain(&r.name),
                                r.size,
                                r.taken
                            );
                        }
                        return Ok(ExitCode::SUCCESS);
                    };
                    let memory = format!("virtax-{machine}");
                    let its: Vec<_> = regions.iter().filter(|r| r.memory == memory).collect();
                    // The module does not say where in the memory a region lies, so only a memory of one region is read.
                    let [region] = its[..] else {
                        return Err(format!("{} regions belong to {machine}, not 1", its.len()));
                    };
                    if !region.taken {
                        return Err(format!("no vmm runs {machine}"));
                    }
                    Box::new(Machine {
                        control: &control,
                        region: region.name.clone(),
                        size: region.size,
                    })
                }
            }
        }
        _ => return Err(USAGE.into()),
    };
    let began = Instant::now();
    let guest = match Guest::find(&*source) {
        Ok(guest) => guest,
        Err(why) => {
            println!("unknown {why:?}");
            return Ok(ExitCode::from(2));
        }
    };
    let placed = guest.placed;
    println!(
        "kernel physical={:#x} slide={:#x} levels={} found_us={} trust=guest_kernel_memory",
        placed.physical,
        placed.slide,
        placed.root.levels,
        began.elapsed().as_micros()
    );
    match (said[0], &said[2..]) {
        ("tasks", []) => {
            let began = Instant::now();
            let found = guest.processes();
            println!("took_us={}", began.elapsed().as_micros());
            match found {
                Ok(all) => all.iter().for_each(|p| println!("{}", shown(p))),
                Err(why) => {
                    println!("unknown {why:?}");
                    return Ok(ExitCode::from(2));
                }
            }
        }
        ("who", [protocol @ ("tcp" | "udp"), local, peer, times @ ..]) => {
            let wanted = Connection {
                protocol: if *protocol == "tcp" {
                    Protocol::Tcp
                } else {
                    Protocol::Udp
                },
                local: local.parse().map_err(|_| USAGE)?,
                peer: peer.parse().map_err(|_| USAGE)?,
            };
            let times: u32 = times
                .first()
                .map_or(Ok(1), |t| t.parse())
                .map_err(|_| USAGE)?;
            for _ in 0..times {
                let began = Instant::now();
                let said = answer(&guest, &wanted);
                println!("took_us={} {said}", began.elapsed().as_micros());
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    run().unwrap_or_else(|why| {
        eprintln!("sentry-peek: {why}");
        ExitCode::FAILURE
    })
}
