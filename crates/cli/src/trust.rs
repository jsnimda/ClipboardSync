use clipsync_core::{ForgetPolicy, Identity, Storage, TrustError, TrustStore};
use ssh_key::{Fingerprint, HashAlg, PublicKey};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const HELP: &str = "Usage:
  clipsync trust list [--revoked]
  clipsync trust add <key-file>
  clipsync trust revoke <fingerprint>
  clipsync trust revoke --key-file <key-file>
  clipsync trust forget <fingerprint> [--revoked]
  clipsync trust forget --key-file <key-file> [--revoked]
  clipsync trust restore <fingerprint>
  clipsync trust status <key-file>
  clipsync trust -h | --help

Revoke blocks a peer. Forget removes trust and leaves the peer unknown.
Use a complete SHA256 OpenSSH fingerprint or an Ed25519 public key file.
--revoked also permits explicitly clearing revocation.
";

#[derive(Debug, PartialEq)]
pub enum Action {
    Help,
    List { revoked: bool },
    Add(PathBuf),
    RevokeFile(PathBuf),
    Revoke(Fingerprint),
    Restore(Fingerprint),
    Forget(Selector, ForgetPolicy),
    Status(PathBuf),
}

#[derive(Debug, PartialEq)]
pub enum Selector {
    Fingerprint(Fingerprint),
    File(PathBuf),
}

pub fn path(arg: &OsString) -> Result<PathBuf, String> {
    if arg.is_empty() || arg.as_encoded_bytes().starts_with(b"-") {
        return Err("expected a key file path".into());
    }
    Ok(arg.into())
}

fn fingerprint(arg: &OsString) -> Result<Fingerprint, String> {
    let input = arg.to_str().unwrap_or_default();
    input
        .parse::<Fingerprint>()
        .ok()
        .filter(|fp| matches!(fp, Fingerprint::Sha256(_)) && fp.to_string() == input)
        .ok_or_else(|| "expected a complete SHA256 OpenSSH fingerprint".into())
}

pub fn parse(args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let args: Vec<_> = args.collect();
    match args.as_slice() {
        [cmd] if cmd == "-h" || cmd == "--help" => Ok(Action::Help),
        [cmd] if cmd == "list" => Ok(Action::List { revoked: false }),
        [cmd, option] if cmd == "list" && option == "--revoked" => {
            Ok(Action::List { revoked: true })
        }
        [cmd, file] if cmd == "add" => Ok(Action::Add(path(file)?)),
        [cmd, file] if cmd == "status" => Ok(Action::Status(path(file)?)),
        [cmd, option, file] if cmd == "revoke" && option == "--key-file" => {
            Ok(Action::RevokeFile(path(file)?))
        }
        [cmd, fp] if cmd == "revoke" => Ok(Action::Revoke(fingerprint(fp)?)),
        [cmd, rest @ ..] if cmd == "forget" => {
            let (selector, policy) = match rest {
                [args @ .., flag] if flag == "--revoked" => (args, ForgetPolicy::IncludeRevoked),
                args => (args, ForgetPolicy::TrustedOnly),
            };
            let peer = match selector {
                [fp] => Selector::Fingerprint(fingerprint(fp)?),
                [option, file] if option == "--key-file" => Selector::File(path(file)?),
                _ => return Err("expected one fingerprint or --key-file <key-file>".into()),
            };
            Ok(Action::Forget(peer, policy))
        }
        [cmd, fp] if cmd == "restore" => Ok(Action::Restore(fingerprint(fp)?)),
        _ => Err("invalid trust command or arguments".into()),
    }
}

const LIMIT: usize = 64 * 1024;

pub fn read_key(path: &Path) -> Result<PublicKey, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|err| format!("cannot read key file {path:?}: {err}"))?;
    if bytes.len() > LIMIT {
        return Err("key file exceeds 64 KiB".into());
    }
    let invalid = || "expected one OpenSSH Ed25519 public key".to_string();
    let input = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let line = input
        .strip_suffix("\r\n")
        .or_else(|| input.strip_suffix('\n'))
        .unwrap_or(input);
    if line
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(invalid());
    }
    PublicKey::from_openssh(line)
        .ok()
        .filter(|key| key.key_data().ed25519().is_some())
        .ok_or_else(invalid)
}

fn resolve<'a>(
    keys: impl Iterator<Item = &'a PublicKey>,
    fp: Fingerprint,
    allow_overlap: bool,
) -> Result<&'a PublicKey, String> {
    let mut matches = keys.filter(|key| key.fingerprint(HashAlg::Sha256) == fp);
    let key = matches.next().ok_or("unknown fingerprint")?;
    if matches.any(|other| !allow_overlap || other.key_data() != key.key_data()) {
        return Err("ambiguous fingerprint".into());
    }
    Ok(key)
}

pub fn run(action: Action) -> Result<(), String> {
    run_with(action, Storage::open_default, io::stdout().lock())
}

fn run_with(
    action: Action,
    open: impl FnOnce() -> io::Result<Storage>,
    mut output: impl Write,
) -> Result<(), String> {
    if action == Action::Help {
        return output
            .write_all(HELP.as_bytes())
            .map_err(|err| err.to_string());
    }
    let storage = open().map_err(|err| format!("cannot open storage: {err}"))?;
    let result = execute(&storage, action)?;
    writeln!(output, "{result}").map_err(|err| format!("cannot write output: {err}"))
}

fn execute(storage: &Storage, action: Action) -> Result<String, String> {
    let mut store = TrustStore::open(storage).map_err(|err| err.to_string())?;
    let key = {
        let revoked = store.revoked_keys().map_err(|err| err.to_string())?;
        let trusted = store.trusted_keys().map_err(|err| err.to_string())?;
        match &action {
            Action::Help => return Ok(HELP.into()),
            Action::List {
                revoked: show_revoked,
            } => {
                let mut keys: Vec<_> = if *show_revoked {
                    revoked.collect()
                } else {
                    trusted.collect()
                };
                if keys.is_empty() {
                    return Ok(if *show_revoked {
                        "No revoked keys."
                    } else {
                        "No trusted keys."
                    }
                    .into());
                }
                keys.sort_by_key(|key| key.fingerprint(HashAlg::Sha256).to_string());
                let mut lines = Vec::new();
                for key in keys {
                    let comment = key.comment().as_str().map_err(|err| err.to_string())?;
                    let name = if comment.is_empty() {
                        "(unnamed)"
                    } else {
                        comment
                    };
                    lines.push(format!(
                        "{} {} {name}",
                        key.algorithm(),
                        key.fingerprint(HashAlg::Sha256)
                    ));
                }
                return Ok(lines.join("\n"));
            }
            Action::Add(file) | Action::RevokeFile(file) | Action::Status(file) => read_key(file)?,
            Action::Forget(Selector::File(file), _) => read_key(file)?,
            Action::Forget(Selector::Fingerprint(fp), _) => {
                resolve(trusted.chain(revoked), *fp, true)?.clone()
            }
            Action::Revoke(fp) => resolve(trusted.chain(revoked), *fp, false)?.clone(),
            Action::Restore(fp) => resolve(revoked, *fp, false)?.clone(),
        }
    };
    let fp = key.fingerprint(HashAlg::Sha256);
    if matches!(action, Action::Status(_)) {
        let status = store.status(&key).map_err(|err| err.to_string())?;
        return Ok(format!("{fp} {status:?}"));
    }
    let identity = Identity::load_or_create(storage).map_err(|err| err.to_string())?;
    if identity.public_key().key_data() == key.key_data() {
        return Err("cannot change trust for the local identity".into());
    }
    let message = match action {
        Action::Forget(_, policy) => {
            return match store.forget(&key, policy) {
                Ok(true) => Ok(format!("Forgot peer {fp}")),
                Ok(false) => Ok(format!("Peer {fp} is already unknown.")),
                Err(TrustError::RevokedForgetRequiresConsent) => {
                    Err("use --revoked to explicitly clear revocation for this peer".into())
                }
                Err(err) => Err(err.to_string()),
            };
        }
        Action::Add(_) => store.trust(&key).map(|changed| {
            if changed {
                "Trusted"
            } else {
                "Already trusted"
            }
        }),
        Action::Revoke(_) | Action::RevokeFile(_) => store.revoke(&key).map(|changed| {
            if changed {
                "Revoked"
            } else {
                "Already revoked"
            }
        }),
        Action::Restore(_) => store.restore(&key).map(|_| "Explicitly restored trust for"),
        _ => unreachable!(),
    }
    .map_err(|err| err.to_string())?;
    Ok(format!("{message} {fp}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::public::Ed25519PublicKey;
    use std::fs;

    fn command(args: &[&str]) -> Result<crate::Command, String> {
        crate::parse_command(
            std::iter::once("trust")
                .chain(args.iter().copied())
                .map(OsString::from),
        )
    }

    #[test]
    fn forms() {
        let fp = Fingerprint::Sha256([1; 32]).to_string();
        for args in [
            &["-h"][..],
            &["--help"],
            &["forget", &fp],
            &["forget", &fp, "--revoked"],
            &["forget", "--key-file", "key"],
            &["forget", "--key-file", "key", "--revoked"],
            &["list"],
            &["list", "--revoked"],
            &["add", "key"],
            &["status", "key"],
            &["restore", &fp],
            &["revoke", &fp],
            &["revoke", "--key-file", "key"],
        ] {
            assert!(command(args).is_ok());
            let mut extra = args.to_vec();
            extra.push("extra");
            assert!(command(&extra).is_err());
        }
        for args in [
            &[][..],
            &["forget"],
            &["forget", "--revoked"],
            &["forget", "--key-file"],
            &["forget", "--key-file", "--revoked"],
            &["forget", &fp, "--key-file", "key"],
            &["forget", "--key-file", "key", &fp],
            &["forget", &fp, "--revoked", "--revoked"],
            &["forget", &fp, "--bad"],
            &["forget", &fp[..fp.len() - 1]],
            &["forget", &Fingerprint::Sha512([0; 64]).to_string()],
            &["unknown"],
            &["list", "--bad"],
            &["add"],
            &["add", "-h"],
            &["status"],
            &["revoke"],
            &["revoke", "--key-file"],
            &["restore"],
            &["restore", "bad"],
            &["revoke", &fp[..fp.len() - 1]],
            &["restore", &Fingerprint::Sha512([0; 64]).to_string()],
        ] {
            assert!(command(args).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let file = OsString::from_vec(vec![255]);
        assert_eq!(
            parse(["add".into(), file.clone()].into_iter()),
            Ok(Action::Add(file.into()))
        );
    }

    #[test]
    fn input() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        let key = PublicKey::new(Ed25519PublicKey([1; 32]).into(), "device name");
        let line = key.to_openssh().unwrap();
        for suffix in ["", "\n", "\r\n"] {
            fs::write(&file, format!("{line}{suffix}")).unwrap();
            assert_eq!(read_key(&file).unwrap(), key);
        }
        let other = ssh_key::public::OpaquePublicKey::new(
            vec![1, 2],
            ssh_key::Algorithm::new("test@example.org").unwrap(),
        );
        for bad in [
            "bad".into(),
            "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            format!("{line}\n{line}"),
            format!("{line}\n\n"),
            PublicKey::new(ssh_key::public::KeyData::Other(other), "")
                .to_openssh()
                .unwrap(),
        ] {
            fs::write(&file, bad).unwrap();
            assert!(read_key(&file).is_err());
            let storage = Storage::open(dir.path().join("data")).unwrap();
            assert!(
                execute(
                    &storage,
                    Action::Forget(Selector::File(file.clone()), ForgetPolicy::TrustedOnly)
                )
                .is_err()
            );
            assert!(!storage.root().join("identity").exists());
        }
        let mut long = line;
        long.push_str(&"x".repeat(LIMIT - long.len()));
        fs::write(&file, &long).unwrap();
        assert!(read_key(&file).is_ok());
        long.push('\n');
        fs::write(&file, long).unwrap();
        assert!(read_key(&file).unwrap_err().contains("64 KiB"));
        let fp = key.fingerprint(HashAlg::Sha256);
        assert!(resolve([&key, &key].into_iter(), fp, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("data")).unwrap();
        let run = |action| execute(&storage, action);
        let file = dir.path().join("peer");
        let key = PublicKey::new(Ed25519PublicKey([2; 32]).into(), "desk");
        fs::write(&file, key.to_openssh().unwrap()).unwrap();
        let fp = key.fingerprint(HashAlg::Sha256);
        let status = || run(Action::Status(file.clone())).unwrap();
        let add = || run(Action::Add(file.clone()));
        let list = |revoked| run(Action::List { revoked }).unwrap();
        assert_eq!(status(), format!("{fp} Unknown"));
        assert_eq!(list(false), "No trusted keys.");
        assert!(!storage.root().join("identity").exists());
        assert!(run(Action::Revoke(fp)).is_err());
        assert!(run(Action::Restore(fp)).is_err());
        assert_eq!(add().unwrap(), format!("Trusted {fp}"));
        assert_eq!(add().unwrap(), format!("Already trusted {fp}"));
        assert_eq!(list(false), format!("ssh-ed25519 {fp} desk"));
        assert_eq!(run(Action::Revoke(fp)).unwrap(), format!("Revoked {fp}"));
        assert_eq!(
            run(Action::Revoke(fp)).unwrap(),
            format!("Already revoked {fp}")
        );
        assert_eq!(status(), format!("{fp} Revoked"));
        assert_eq!(list(true), format!("ssh-ed25519 {fp} desk"));
        assert!(add().is_err());
        assert!(run(Action::Restore(fp)).unwrap().contains("Explicitly"));
        assert_eq!(status(), format!("{fp} Trusted"));
        let other = PublicKey::new(Ed25519PublicKey([3; 32]).into(), "");
        fs::write(&file, other.to_openssh().unwrap()).unwrap();
        run(Action::RevokeFile(file.clone())).unwrap();
        assert!(list(true).contains("(unnamed)"));
        assert!(add().is_err());
        let local = Identity::load_or_create(&storage).unwrap();
        let renamed = PublicKey::new(local.public_key().key_data().clone(), "alias");
        fs::write(&file, renamed.to_openssh().unwrap()).unwrap();
        assert!(add().is_err());
        assert!(run(Action::RevokeFile(file.clone())).is_err());
        TrustStore::open(&storage)
            .unwrap()
            .revoke(&renamed)
            .unwrap();
        assert!(run(Action::Restore(local.fingerprint())).is_err());
        for selector in [
            Selector::File(file.clone()),
            Selector::Fingerprint(local.fingerprint()),
        ] {
            assert!(
                run(Action::Forget(selector, ForgetPolicy::IncludeRevoked))
                    .unwrap_err()
                    .contains("local identity")
            );
        }
        fs::write(storage.root().join("trusted_keys"), "invalid").unwrap();
        assert!(run(Action::Status(file)).is_err());
        assert!(run(Action::List { revoked: true }).is_err());
    }

    #[test]
    fn forget_help_and_invalid_arguments_skip_storage() {
        let mut output = Vec::new();
        let action = parse(["--help".into()].into_iter()).unwrap();
        run_with(action, || panic!("unexpected storage access"), &mut output).unwrap();
        assert_eq!(output, HELP.as_bytes());
        for text in [
            "forget <fingerprint>",
            "forget --key-file <key-file>",
            "--revoked",
            "Revoke blocks",
        ] {
            assert!(HELP.contains(text));
        }
        assert!(command(&["forget", "--bad"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn forget_trusted_and_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("data")).unwrap();
        let file = dir.path().join("peer");
        let key = PublicKey::new(Ed25519PublicKey([4; 32]).into(), "desk");
        fs::write(&file, key.to_openssh().unwrap()).unwrap();
        let fp = key.fingerprint(HashAlg::Sha256);
        let run = |selector, policy| execute(&storage, Action::Forget(selector, policy));
        use ForgetPolicy::*;
        assert_eq!(
            run(Selector::File(file.clone()), TrustedOnly).unwrap(),
            format!("Peer {fp} is already unknown.")
        );
        assert_eq!(
            run(Selector::Fingerprint(fp), TrustedOnly).unwrap_err(),
            "unknown fingerprint"
        );
        for (selector, policy) in [
            (Selector::Fingerprint(fp), TrustedOnly),
            (Selector::File(file.clone()), TrustedOnly),
            (Selector::Fingerprint(fp), IncludeRevoked),
        ] {
            execute(&storage, Action::Add(file.clone())).unwrap();
            assert_eq!(run(selector, policy).unwrap(), format!("Forgot peer {fp}"));
            assert_eq!(
                TrustStore::open(&storage).unwrap().status(&key).unwrap(),
                clipsync_core::TrustStatus::Unknown
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn forget_revoked_and_overlap() {
        use clipsync_core::TrustStatus;
        for overlap in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let storage = Storage::open(dir.path().join("data")).unwrap();
            let key = PublicKey::new(Ed25519PublicKey([5; 32]).into(), "desk");
            let other = PublicKey::new(Ed25519PublicKey([6; 32]).into(), "other");
            let mut store = TrustStore::open(&storage).unwrap();
            store.trust(&other).unwrap();
            store.revoke(&key).unwrap();
            if overlap {
                let alias = PublicKey::new(key.key_data().clone(), "alias");
                let mut file = File::options()
                    .append(true)
                    .open(storage.root().join("trusted_keys"))
                    .unwrap();
                writeln!(file, "{}", alias.to_openssh().unwrap()).unwrap();
            }
            let fp = key.fingerprint(HashAlg::Sha256);
            let run = |policy| execute(&storage, Action::Forget(Selector::Fingerprint(fp), policy));
            assert!(
                run(ForgetPolicy::TrustedOnly)
                    .unwrap_err()
                    .contains("--revoked")
            );
            assert_eq!(
                TrustStore::open(&storage).unwrap().status(&key).unwrap(),
                TrustStatus::Revoked
            );
            assert_eq!(
                run(ForgetPolicy::IncludeRevoked).unwrap(),
                format!("Forgot peer {fp}")
            );
            let reopened = TrustStore::open(&storage).unwrap();
            assert_eq!(reopened.status(&key).unwrap(), TrustStatus::Unknown);
            assert_eq!(reopened.status(&other).unwrap(), TrustStatus::Trusted);
        }
    }
}
