use clipsync_core::{Identity, Storage};
mod pair;
mod transport;
mod trust;
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    process::ExitCode,
};

const HELP: &str = "Usage: clipsync [identity | trust | transport | pair | --help | -h]

Commands:
  identity    Show the local device identity
  trust       Manage peer trust (see clipsync trust --help)
  transport   Diagnose secure peer connections (see clipsync transport --help)
  pair        Pair two devices (see clipsync pair --help)
  -h, --help  Show this help
";

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Identity,
    Trust(trust::Action),
    Transport(transport::Action),
    Pair(transport::Action),
}

fn parse_command(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let command = match args.next() {
        None => Command::Help,
        Some(arg) if arg == "-h" || arg == "--help" => Command::Help,
        Some(arg) if arg == "identity" => Command::Identity,
        Some(arg) if arg == "trust" => return trust::parse(args).map(Command::Trust),
        Some(arg) if arg == "pair" => return pair::parse(args).map(Command::Pair),
        Some(arg) if arg == "transport" => return transport::parse(args).map(Command::Transport),
        Some(arg) => return Err(format!("unknown command {arg:?}")),
    };
    if let Some(arg) = args.next() {
        return Err(format!("unexpected argument {arg:?}"));
    }
    Ok(command)
}

fn show_identity() -> Result<(), String> {
    let storage = Storage::open_default().map_err(|err| format!("cannot open storage: {err}"))?;
    let identity = Identity::load_or_create(&storage).map_err(|err| err.to_string())?;
    let key = identity.public_key();
    let public_key = key
        .to_openssh()
        .map_err(|err| format!("cannot format public key: {err}"))?;
    write!(
        io::stdout().lock(),
        "Algorithm:      {}
Fingerprint:    {}
Public key:     {}
Data directory: {}
",
        key.algorithm(),
        identity.fingerprint(),
        public_key,
        storage.root().display()
    )
    .map_err(|err| format!("cannot write output: {err}"))
}

fn main() -> ExitCode {
    let result = match parse_command(env::args_os().skip(1)) {
        Ok(Command::Help) => io::stdout()
            .write_all(HELP.as_bytes())
            .map_err(|err| err.to_string()),
        Ok(Command::Identity) => show_identity(),
        Ok(Command::Trust(action)) => trust::run(action),
        Ok(Command::Pair(action)) => pair::run(action),
        Ok(Command::Transport(action)) => transport::run(action),
        Err(err) => Err(format!("{err}\n\n{HELP}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("clipsync: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_command(args.iter().map(OsString::from))
    }

    #[test]
    fn identity() {
        assert_eq!(parse(&["identity"]), Ok(Command::Identity));
    }

    #[test]
    fn help() {
        assert_eq!(parse(&[]), Ok(Command::Help));
        assert_eq!(parse(&["-h"]), Ok(Command::Help));
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
    }

    #[test]
    fn unknown_command() {
        assert_eq!(parse(&["other"]), Err("unknown command \"other\"".into()));
    }

    #[test]
    fn extra_arguments() {
        for command in ["identity", "-h", "--help"] {
            assert_eq!(
                parse(&[command, "extra"]),
                Err("unexpected argument \"extra\"".into())
            );
        }
    }
}
