//! model: all rules on, then each rule left out. Prints every bound and count.

use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use sentry_common::hello::rule;
use sentry_model::frames;
use sentry_model::search::{Alphabet, Lock, Outcome, Server, pairs, search, servers, special};

const LIMIT: usize = 5_000_000;
const THREADS: usize = 4;

/// Runs all jobs, or with `first` until one finds something, and returns the outcomes in order.
fn run<const R: u32>(
    jobs: &[(&Alphabet, Server)],
    lock: Lock,
    first: bool,
) -> Vec<(usize, Outcome)> {
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let out = Mutex::new(Vec::new());
    std::thread::scope(|t| {
        for _ in 0..THREADS {
            t.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((a, s)) = jobs.get(i) else { break };
                    let o = search::<R>(a, *s, lock, LIMIT);
                    if first && o.found.is_some() {
                        stop.store(true, Ordering::Relaxed);
                    }
                    out.lock().unwrap().push((i, o));
                }
            });
        }
    });
    let mut out = out.into_inner().unwrap();
    out.sort_by_key(|(i, _)| *i);
    out
}

fn without<const R: u32>(
    all: &[Vec<Alphabet>; 3],
    only: Option<usize>,
    name: &str,
    lock: Lock,
) -> bool {
    // The cheap ones first: one of them finds nearly everything.
    let mut jobs = Vec::new();
    type Pick = fn(&Server) -> bool;
    let order: [(usize, Pick); 6] = [
        (0, |s| s.window == 1000 && !s.cookies && !s.plain),
        (0, |s| s.window == 1000 && (s.cookies || s.plain)),
        (2, |s| s.window == 1000),
        (1, |s| s.window == 1000 && s.cookies),
        (0, |s| s.window == 80),
        (1, |s| s.window == 1000 && !s.cookies),
    ];
    for (group, pick) in order {
        if only.is_some_and(|o| o != group) {
            continue;
        }
        for s in servers(false).into_iter().filter(pick) {
            jobs.extend(all[group].iter().map(|a| (a, s)));
        }
    }
    report(&jobs, run::<R>(&jobs, lock, true), name)
}

/// Plain data on an open flow without the lock. Since a new connection waits for `QUIET` this finds nothing; the
/// lock stays.
fn open_flow_unlocked(all: &[Vec<Alphabet>; 3]) {
    let ahead = &all[2][3];
    let jobs: Vec<_> = servers(true).into_iter().map(|s| (ahead, s)).collect();
    let name = "the lock for data on an open flow";
    report(
        &jobs,
        run::<{ rule::ALL }>(&jobs, Lock::NotOpen, true),
        name,
    );
}

/// Prints the first counterexample; false if there is none.
fn report(jobs: &[(&Alphabet, Server)], done: Vec<(usize, Outcome)>, name: &str) -> bool {
    let states: usize = done.iter().map(|(_, o)| o.states).sum();
    let Some((i, o)) = done.iter().find(|(_, o)| o.found.is_some()) else {
        println!(
            "\nwithout {name}: NO COUNTEREXAMPLE in {} searches, {states} states",
            done.len()
        );
        return false;
    };
    let (bad, trace) = o.found.as_ref().unwrap();
    println!(
        "\nwithout {name}: {bad}\n  streams {}; server: {}",
        jobs[*i].0.name, jobs[*i].1
    );
    for (i, m) in trace.iter().enumerate() {
        println!("  {}. {m}", i + 1);
    }
    true
}

macro_rules! each {
    ($all:expr, $only:expr, $ok:expr, $one:expr, $($rule:ident)*) => {
        $( if $one(stringify!($rule)) {
            $ok &= without::<{ rule::ALL & !rule::$rule }>($all, $only, stringify!($rule), Lock::All);
        } )*
    };
}

fn confirm(all: &[Vec<Alphabet>; 3]) -> bool {
    // Exact acknowledgements would do the work of CONFIRM as well. Here the server wants none.
    let lax = Server {
        last_wins: false,
        cookies: false,
        window: 1000,
        plain: false,
        outlives: false,
        lax: true,
        quits: false,
    };
    let jobs: Vec<_> = all[1].iter().map(|a| (a, lax)).collect();
    let done = run::<{ rule::ALL }>(&jobs, Lock::All, true);
    let bad = done.iter().find_map(|(_, o)| o.found.as_ref());
    println!(
        "\nall rules on ({lax}): {}",
        if bad.is_none() {
            "no violation"
        } else {
            "VIOLATION"
        }
    );
    let ok = bad.is_none() && done.iter().all(|(_, o)| o.complete);
    ok & report(
        &jobs,
        run::<{ rule::ALL & !rule::CONFIRM }>(&jobs, Lock::All, true),
        "CONFIRM",
    )
}

fn gap(all: &[Vec<Alphabet>; 3]) {
    // Not covered, and stated as limits: a late segment opens a cookie server again, and a server gives its
    // connection up by itself just after an answer that a whole new handshake then overtakes.
    for cookies in [true, false] {
        let gap = Server {
            last_wins: false,
            cookies,
            window: 1000,
            plain: false,
            outlives: true,
            lax: false,
            quits: !cookies,
        };
        let sets = if cookies { &all[1][..] } else { &all[2][5..] };
        let jobs: Vec<_> = sets.iter().map(|a| (a, gap)).collect();
        let done = run::<{ rule::ALL }>(&jobs, Lock::All, true);
        println!("\nKNOWN GAP, all rules on ({gap}):");
        match done.iter().find_map(|(_, o)| o.found.as_ref()) {
            Some((bad, trace)) => {
                println!("  {bad}");
                for (i, m) in trace.iter().enumerate() {
                    println!("  {}. {m}", i + 1);
                }
            }
            None => println!("  nothing found"),
        }
    }
}

fn all_frames() -> bool {
    println!("\nframes:");
    let mut ok = true;
    match frames::check::<{ rule::ALL }>() {
        Ok(n) => println!(
            "  all rules on: {n} frames, classify and the receiver agree on every one that passes"
        ),
        Err(e) => {
            println!("  VIOLATION {e}");
            ok = false;
        }
    }
    macro_rules! frame {
        ($($rule:ident)*) => { $(
            match frames::check::<{ rule::ALL & !rule::$rule }>() {
                Ok(_) => { println!("  without {}: NO COUNTEREXAMPLE", stringify!($rule)); ok = false; }
                Err(e) => println!("  without {}: {e}", stringify!($rule)),
            }
        )* };
    }
    frame!(LENGTH TRAILER FRAGMENT OPTIONS);
    ok
}

fn main() {
    // `model find WHAT [N [SET]]`: one group (0 to 2) or `frames`, up to the first violation; with
    // N only the server of that number, with SET only that set of streams. `open`, `torn`: with a part
    // of the lock left out.
    let find = std::env::args().nth(1).is_some_and(|a| a == "find");
    let what = std::env::args().nth(2).unwrap_or_default();
    if find && what == "frames" {
        match frames::check::<{ rule::ALL }>() {
            Ok(n) => println!("{n} frames"),
            Err(e) => {
                println!("VIOLATION {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if what == "open" {
        return open_flow_unlocked(&[vec![], vec![], special()]);
    }
    let number = |i| {
        std::env::args()
            .nth(i)
            .and_then(|a| a.parse::<usize>().ok())
    };
    let (group, only, set) = (what.parse::<usize>().ok(), number(3), number(4));
    // Not part of the whole run: whether a half-read `Peer` alone lets anything through.
    if what == "torn" {
        let (once, late) = (pairs(false), special());
        let few = [
            "\"evil\" with \"good, ccs, good\"",
            "\"evil\" with \"good, ccs, evil\"",
            "\"good, ccs, good\" with \"good, ccs, evil\"",
        ];
        let jobs: Vec<_> = servers(true)
            .into_iter()
            .filter(|s| !s.plain)
            .enumerate()
            .filter(|(n, _)| only.is_none_or(|o| o == *n))
            .flat_map(|(_, s)| {
                let once = once.iter().filter(|a| few.contains(&a.name.as_str()));
                once.chain([&late[3]]).map(move |a| (a, s))
            })
            .collect();
        let done = run::<{ rule::ALL }>(&jobs, Lock::NotPeer, true);
        for (i, o) in &done {
            let end = if o.complete {
                "complete"
            } else {
                "STOPPED AT THE LIMIT"
            };
            println!(
                "{}; {}: {} states, {end}",
                jobs[*i].0.name, jobs[*i].1, o.states
            );
        }
        report(&jobs, done, "the lock for the server's side");
        return;
    }
    // `model rules [WHAT [GROUP]]`: only what comes after the searches with all rules on. WHAT: only
    // without that rule, or `lock`, `gap`, `frames`; GROUP: only with the streams of that group.
    let rules = std::env::args().nth(1).is_some_and(|a| a == "rules");
    let all = [pairs(false), pairs(true), special()];
    let mut ok = true;
    for (v, network) in all.iter().zip([
        "a segment arrives at once or never",
        "one segment and one SYN-ACK may arrive late",
        "round the number space, the last four with late arrivals",
    ]) {
        if rules || group.is_some_and(|g| !std::ptr::eq(v, &all[g])) {
            continue;
        }
        println!("all rules on, {} sets of streams, {network}:", v.len());
        for (n, s) in servers(!std::ptr::eq(v, &all[0])).into_iter().enumerate() {
            if only.is_some_and(|o| o != n) {
                continue;
            }
            let t = Instant::now();
            let jobs: Vec<_> = v.iter().map(|a| (a, s)).collect();
            let jobs = match set {
                Some(i) => &jobs[i..i + 1],
                None => &jobs[..],
            };
            let done = run::<{ rule::ALL }>(jobs, Lock::All, find);
            let bad = done
                .iter()
                .find_map(|(i, o)| o.found.as_ref().map(|f| (*i, f)));
            let cut = done.iter().filter(|(_, o)| !o.complete).count();
            println!(
                "  {s}: {} states (largest search {}), {} moves, depth up to {}, {}, {}{} ({:.0} s)",
                done.iter().map(|(_, o)| o.states).sum::<usize>(),
                done.iter().map(|(_, o)| o.states).max().unwrap(),
                done.iter().map(|(_, o)| o.moves).sum::<u64>(),
                done.iter().map(|(_, o)| o.depth).max().unwrap(),
                if cut == 0 {
                    "all complete".into()
                } else {
                    format!("{cut} SEARCHES STOPPED AT THE LIMIT")
                },
                if bad.is_none() {
                    "no violation"
                } else {
                    "VIOLATION"
                },
                if s.plain {
                    String::new()
                } else {
                    format!(
                        "; {} sets reach the end, {} open after a second hello",
                        done.iter().filter(|(_, o)| o.reached_free).count(),
                        done.iter().filter(|(_, o)| o.reached_second).count()
                    )
                },
                t.elapsed().as_secs_f32()
            );
            if let Some((i, (what, trace))) = bad {
                println!("    {what}, streams {}", jobs[i].0.name);
                for m in trace {
                    println!("    {m}");
                }
                if find {
                    std::process::exit(1);
                }
            }
            ok &= cut == 0
                && bad.is_none()
                && (s.plain
                    || std::ptr::eq(v, &all[2])
                    || done.iter().any(|(_, o)| o.reached_second));
        }
    }
    if find {
        std::process::exit(!ok as i32);
    }
    let ran = Cell::new(false);
    let one = |name: &str| {
        let is = what.is_empty() || what == name;
        ran.set(ran.get() || is);
        is
    };
    each!(&all, only, ok, one, QUIET WINDOW RETRY SYN_DATA IN_ORDER BEFORE REWRITE URGENT ACK_RANGE CLOSE ONE_END
        EARLY_NAME SKIP SECOND SAME_NAME EARLY_DATA RECORD_END ONE_NAME NEED_NAME ENCRYPTED
        ANSWERED HOLD ACKED GRANT);
    if one("CONFIRM") {
        ok &= confirm(&all);
    }
    if one("lock") {
        ok &= without::<{ rule::ALL }>(&all, only, "the lock", Lock::None);
        open_flow_unlocked(&all);
    }
    if one("gap") {
        gap(&all);
    }
    if one("frames") {
        ok &= all_frames();
    }
    assert!(ran.get(), "there is no rule {what}");
    println!("\n{}", if ok { "PASS" } else { "FAIL" });
    std::process::exit(!ok as i32);
}
