//! loader OBJECT PIN_DIR [PROGRAM...]: loads each classifier on its own,
//! pins it and the maps, and prints what the verifier did.
use std::path::Path;

use anyhow::{Context, Result};
use aya::programs::SchedClassifier;
use aya::{EbpfLoader, VerifierLogLevel};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (object, pins) = (&args[0], Path::new(&args[1]));
    std::fs::create_dir_all(pins)?;
    let mut ebpf = EbpfLoader::new()
        .default_map_pin_directory(pins)
        .verifier_log_level(VerifierLogLevel::STATS)
        .load_file(object)
        .context("object")?;
    let mut failed = false;
    for (name, program) in ebpf.programs_mut() {
        if args.len() > 2 && !args[2..].iter().any(|wanted| wanted == name) {
            continue;
        }
        let program: &mut SchedClassifier = program.try_into()?;
        let started = std::time::Instant::now();
        match program.load() {
            Ok(()) => {
                let took = started.elapsed();
                let info = program.info()?;
                println!(
                    "LOADED {name} id={} tag={:016x} xlated={:?} jited={} verified_insns={:?} load_ms={}",
                    info.id(), info.tag(), info.size_translated(), info.size_jitted(),
                    info.verified_instruction_count(), took.as_millis()
                );
                let _ = std::fs::remove_file(pins.join(name));
                program.pin(pins.join(name))?;
            }
            Err(error) => {
                failed = true;
                let text = format!("{error:?}");
                let tail: String = text.replace("\\n", "\n").lines().rev().take(25).collect::<Vec<_>>()
                    .into_iter().rev().collect::<Vec<_>>().join("\n");
                println!("REFUSED {name}\n{tail}");
            }
        }
    }
    std::process::exit(i32::from(failed));
}
