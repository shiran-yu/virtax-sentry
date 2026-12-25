//! Runs `vx` for whoever typed the command.

use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::{Context, Result, bail};

/// Who called sudo. `vx` finds its session in their home, and root must not run a program from there.
#[derive(Debug, PartialEq, Eq)]
pub struct Caller {
    uid: u32,
    gid: u32,
    home: String,
}

/// `None`: nobody used sudo, so `vx` runs as we do.
fn caller_from(
    our_uid: u32,
    var: impl Fn(&str) -> Option<String>,
    passwd: impl Fn(u32) -> Option<String>,
) -> Result<Option<Caller>> {
    let Some(uid) = var("SUDO_UID").filter(|_| our_uid == 0) else {
        return Ok(None);
    };
    let uid: u32 = uid.parse().context("SUDO_UID is not a number")?;
    if uid == 0 {
        return Ok(None);
    }
    let line = passwd(uid).with_context(|| format!("no user has the id {uid} of SUDO_UID"))?;
    let fields: Vec<&str> = line.trim_end().split(':').collect();
    let [_, _, _, gid, _, home, ..] = fields[..] else {
        bail!("cannot read the passwd entry of user {uid}");
    };
    Ok(Some(Caller {
        uid,
        gid: gid.parse().context("the user's group is not a number")?,
        home: home.to_string(),
    }))
}

fn caller() -> Result<Option<Caller>> {
    caller_from(
        std::fs::metadata("/proc/self")?.uid(),
        |name| std::env::var(name).ok(),
        |uid| {
            let args = ["passwd", &uid.to_string()];
            let said = Command::new("getent").args(args).output().ok()?;
            String::from_utf8(said.stdout)
                .ok()
                .filter(|l| !l.is_empty())
        },
    )
}

fn command(vx: &Path, caller: Option<&Caller>) -> Command {
    let mut cmd = Command::new(vx);
    if let Some(who) = caller {
        // Setting the uid also drops root's other groups.
        cmd.uid(who.uid).gid(who.gid).current_dir("/").env_clear();
        for kept in ["VIRTAX_API", "VIRTAX_API_KEY", "XDG_CONFIG_HOME"] {
            if let Some(value) = std::env::var_os(kept) {
                cmd.env(kept, value);
            }
        }
        // sudo's PATH lacks ~/.local/bin, where upstream's install script puts vx.
        let path = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}/.local/bin:{path}", who.home));
        cmd.env("HOME", &who.home);
    }
    cmd
}

/// `vx machine egress --all`, as the person who called sudo. An error means that it did not run.
pub fn lift_egress(vx: &Path, machine: &str, net: &str) -> Result<Output> {
    command(vx, caller()?.as_ref())
        .args(["machine", "egress", "--all", "--", machine, net])
        .output()
        .with_context(|| format!("cannot run {}", vx.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn under_sudo_vx_belongs_to_who_called_it() {
        let sudo = |name: &str| (name == "SUDO_UID").then(|| "1000".to_string());
        let ann = |uid| (uid == 1000).then(|| "ann:x:1000:1001:Ann:/home/ann:/bin/sh\n".into());
        let who = Caller {
            uid: 1000,
            gid: 1001,
            home: "/home/ann".into(),
        };
        assert_eq!(caller_from(0, sudo, ann).unwrap().as_ref(), Some(&who));
        // Not root, or root without sudo.
        assert_eq!(caller_from(1000, sudo, ann).unwrap(), None);
        assert_eq!(caller_from(0, |_| None, ann).unwrap(), None);
        // Better no vx than one with root's rights.
        assert!(caller_from(0, sudo, |_| None).is_err());

        let cmd = command(Path::new("vx"), Some(&who));
        let env = |name: &str| {
            let mut all = cmd.get_envs();
            let (_, value) = all.find(|(k, _)| *k == name)?;
            value?.to_str().map(str::to_string)
        };
        assert_eq!(env("HOME").as_deref(), Some("/home/ann"));
        assert!(env("PATH").unwrap().starts_with("/home/ann/.local/bin:"));
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }
}
