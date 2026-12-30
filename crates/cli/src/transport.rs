use crate::trust;
use clipsync_core::{
    Identity, Storage,
    transport::{Connection, ControlConnection, ControlMessage, Endpoint},
};
use ssh_key::{HashAlg, PublicKey, public::Ed25519PublicKey};
use std::{
    ffi::OsString,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};
use tokio::sync::mpsc;

const HELP: &str = "Usage:
  clipsync transport listen <address>
  clipsync transport connect <address> [--peer-key <key-file>]
  clipsync transport -h | --help

Use an IPv4 or bracketed IPv6 address with a port. Listen accepts port 0.
";
const COMMANDS: &str = "Commands: ping, quit, help";

#[derive(Debug, PartialEq)]
pub enum Action {
    Help,
    Listen(SocketAddr),
    Connect(SocketAddr, Option<PathBuf>),
}

fn address(arg: &OsString) -> Result<SocketAddr, String> {
    arg.to_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "expected an IPv4 or IPv6 socket address".into())
}

pub fn parse(args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let args: Vec<_> = args.collect();
    match args.as_slice() {
        [cmd] if cmd == "-h" || cmd == "--help" => Ok(Action::Help),
        [cmd, addr] if cmd == "listen" => Ok(Action::Listen(address(addr)?)),
        [cmd, addr] if cmd == "connect" => Ok(Action::Connect(address(addr)?, None)),
        [cmd, addr, option, file] if cmd == "connect" && option == "--peer-key" => {
            Ok(Action::Connect(address(addr)?, Some(trust::path(file)?)))
        }
        _ => Err("invalid transport command or arguments".into()),
    }
}

fn pin(path: &std::path::Path) -> Result<[u8; 32], String> {
    trust::read_key(path)?
        .key_data()
        .ed25519()
        .map(|key| key.0)
        .ok_or_else(|| "expected Ed25519 public key".into())
}

pub fn run(action: Action) -> Result<(), String> {
    if action == Action::Help {
        return io::stdout()
            .write_all(HELP.as_bytes())
            .map_err(|e| e.to_string());
    }
    let (bind, remote) = target(action)?;
    let storage = Storage::open_default().map_err(|e| e.to_string())?;
    let identity = Identity::load_or_create(&storage).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime
        .block_on(async {
            let mut output = io::stdout();
            writeln!(output, "Local identity: {}", identity.fingerprint())?;
            let endpoint = Endpoint::bind(bind, &identity)?;
            let established = tokio::select! {
                signal = tokio::signal::ctrl_c() => signal.map(|_| None),
                result = establish(&endpoint,&storage,remote,&mut output) => result.map(Some),
            };
            let result = match established {
                Ok(Some(mut control)) => {
                    let result = tokio::select! {
                        signal = tokio::signal::ctrl_c() => signal.map(|_| "Interrupted"),
                        result = async { session(&mut control, &mut output, input()?).await } => result,
                    };
                    if result.is_ok() { control.close(); }
                    result
                }
                Ok(None) => Ok("Interrupted"),
                Err(error) => Err(error),
            };
            endpoint.close().await;
            writeln!(output, "{}", result?)
        })
        .map_err(|e| format!("transport failed: {e}"))
}

pub type Remote = Option<(SocketAddr, Option<[u8; 32]>)>;

pub fn target(action: Action) -> Result<(SocketAddr, Remote), String> {
    Ok(match action {
        Action::Help => return Err("expected listen or connect".into()),
        Action::Listen(addr) => (addr, None),
        Action::Connect(addr, file) => {
            if addr.port() == 0 {
                return Err("destination port must be nonzero".into());
            }
            let expected = file.as_deref().map(pin).transpose()?;
            let bind = if addr.is_ipv4() {
                SocketAddr::from(([0; 4], 0))
            } else {
                SocketAddr::from(([0; 8], 0))
            };
            (bind, Some((addr, expected)))
        }
    })
}

pub fn fingerprint(connection: &Connection) -> ssh_key::Fingerprint {
    let key = PublicKey::from(Ed25519PublicKey(connection.peer_key()));
    key.fingerprint(HashAlg::Sha256)
}

pub async fn connect(
    endpoint: &Endpoint,
    remote: Remote,
    output: &mut impl Write,
) -> io::Result<Connection> {
    if let Some((addr, expected)) = remote {
        writeln!(output, "Connecting to {addr}")?;
        output.flush()?;
        tokio::time::timeout(Duration::from_secs(15), endpoint.connect(addr, expected)).await?
    } else {
        writeln!(output, "Listening on {}", endpoint.local_addr()?)?;
        output.flush()?;
        endpoint.accept().await
    }
}

async fn establish(
    endpoint: &Endpoint,
    storage: &Storage,
    remote: Option<(SocketAddr, Option<[u8; 32]>)>,
    output: &mut impl Write,
) -> io::Result<ControlConnection> {
    let connection = connect(endpoint, remote, output).await?;
    writeln!(
        output,
        "TLS authenticated remote identity: {}",
        fingerprint(&connection)
    )?;
    let evaluated = connection.evaluate(storage).await?;
    writeln!(output, "Local trust: {:?}", evaluated.trust())?;
    evaluated.establish_control().await
}

fn input() -> io::Result<mpsc::Receiver<io::Result<String>>> {
    let (tx, rx) = mpsc::channel(1);
    // A terminal read can block indefinitely. Detach outside Tokio so runtime
    // shutdown never waits for it. Process exit ends any outstanding read.
    std::thread::Builder::new().spawn(move || {
        for line in io::stdin().lines() {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    })?;
    Ok(rx)
}

#[derive(Debug, PartialEq)]
enum Command {
    Ping,
    Quit,
    Help,
    Invalid,
}

fn command(line: &str) -> Command {
    match line.trim() {
        "ping" => Command::Ping,
        "quit" => Command::Quit,
        "help" => Command::Help,
        _ => Command::Invalid,
    }
}

fn ping(last: &mut u64) -> io::Result<ControlMessage> {
    *last = last
        .checked_add(1)
        .ok_or_else(|| io::Error::other("request IDs exhausted"))?;
    Ok(ControlMessage::Ping { request_id: *last })
}

fn response(message: ControlMessage) -> Option<ControlMessage> {
    match message {
        ControlMessage::Ping { request_id } => Some(ControlMessage::Pong { request_id }),
        ControlMessage::Pong { .. } => None,
    }
}

async fn session(
    control: &mut ControlConnection,
    output: &mut impl Write,
    mut lines: mpsc::Receiver<io::Result<String>>,
) -> io::Result<&'static str> {
    writeln!(
        output,
        "Control stream established. Diagnostics grant no group admission or synchronization access.\n{COMMANDS}"
    )?;

    let mut last = 0;
    let mut outgoing = Some(ping(&mut last)?);
    loop {
        if let Some(message) = outgoing {
            if control.send(message).await.is_err() {
                // A close can race the initial ping or a reply. Drain the
                // receiver to obtain the supervisor's actual terminal result.
                while let Some(message) = control.recv().await? {
                    writeln!(output, "Received: {message:?}")?;
                }
                return Ok("Session ended (peer disconnected)");
            }
            writeln!(output, "Sent (queued locally): {message:?}")?;
        }
        outgoing = tokio::select! {
            received = control.recv() => {
                let Some(message) = received? else { return Ok("Session ended (peer disconnected)"); };
                writeln!(output,"Received: {message:?}")?;
                response(message)
            }
            line = lines.recv() => {
                let Some(line) = line else { return Ok("Session ended (stdin EOF)"); };
                match command(&line?) {
                    Command::Quit => return Ok("Session ended (quit)"),
                    Command::Ping => Some(ping(&mut last)?),
                    Command::Help => { writeln!(output,"{COMMANDS}")?; None }
                    Command::Invalid => { writeln!(output,"Unknown command. {COMMANDS}")?; None }
                }
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Result<Action, String> {
        parse(values.iter().map(OsString::from))
    }

    #[test]
    fn forms() {
        for flag in ["-h", "--help"] {
            assert_eq!(args(&[flag]), Ok(Action::Help));
        }
        assert_eq!(
            args(&["listen", "[::1]:0"]),
            Ok(Action::Listen("[::1]:0".parse().unwrap()))
        );
        let addr = "127.0.0.1:1234";
        assert_eq!(
            args(&["connect", addr]),
            Ok(Action::Connect(addr.parse().unwrap(), None))
        );
        assert_eq!(
            args(&["connect", addr, "--peer-key", "peer.pub"]),
            Ok(Action::Connect(
                addr.parse().unwrap(),
                Some("peer.pub".into())
            ))
        );
    }

    #[test]
    fn invalid_forms() {
        let addr = "[::1]:1234";
        for values in [
            &[][..],
            &["-h", "extra"],
            &["listen"],
            &["connect"],
            &["listen", "localhost:1"],
            &["connect", "::1:1"],
            &["listen", addr, "--peer-key", "file"],
            &["connect", addr, "extra"],
            &["connect", addr, "--peer-key"],
            &["connect", addr, "--other", "file"],
            &["connect", addr, "--peer-key", "--peer-key"],
            &["connect", addr, "--peer-key", "a", "--peer-key", "b"],
        ] {
            assert!(args(values).is_err(), "{values:?}");
        }
    }

    #[test]
    fn public_key_pin() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("peer.pub");
        let key = PublicKey::from(Ed25519PublicKey([2; 32]))
            .to_openssh()
            .unwrap();
        std::fs::write(&file, &key).unwrap();
        assert_eq!(pin(&file).unwrap(), [2; 32]);
        std::fs::write(&file, format!("{key}\n{key}")).unwrap();
        assert!(pin(&file).is_err());
    }

    #[test]
    fn commands_and_ids() {
        assert_eq!(command(" ping\n"), Command::Ping);
        assert_eq!(command("quit"), Command::Quit);
        assert_eq!(command("help"), Command::Help);
        assert_eq!(command("ping 1"), Command::Invalid);
        let mut last = 0;
        for request_id in 1..=2 {
            assert_eq!(
                ping(&mut last).unwrap(),
                ControlMessage::Ping { request_id }
            );
        }
        last = u64::MAX;
        assert!(ping(&mut last).is_err());
    }

    const PONG: &str = "Received: Pong { request_id: 1 }";

    struct DiagnosticOutput {
        bytes: Vec<u8>,
        commands: mpsc::Sender<io::Result<String>>,
    }

    impl Write for DiagnosticOutput {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            // writeln! can split the diagnostic across multiple writes.
            if self.bytes.ends_with(PONG.as_bytes()) {
                self.commands.try_send(Ok("ping".into())).unwrap();
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    async fn diagnostic_pair() -> (ControlConnection, ControlConnection) {
        let dir = tempfile::tempdir().unwrap();
        let a = Storage::open(dir.path().join("a")).unwrap();
        let b = Storage::open(dir.path().join("b")).unwrap();
        let bind = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::bind(bind, &Identity::load_or_create(&a).unwrap()).unwrap();
        let client = Endpoint::bind(bind, &Identity::load_or_create(&b).unwrap()).unwrap();
        let (left, right) = tokio::join!(
            server.accept(),
            client.connect(server.local_addr().unwrap(), None)
        );
        let (left, right) = tokio::join!(left.unwrap().evaluate(&a), right.unwrap().evaluate(&b));
        let (left, right) = tokio::join!(
            left.unwrap().establish_control(),
            right.unwrap().establish_control()
        );
        let left = left.unwrap();
        let right = right.unwrap();
        (left, right)
    }

    #[tokio::test]
    async fn shutdown_idle_input() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut left, mut right) = diagnostic_pair().await;
            let (tx, rx) = mpsc::channel(1);
            let mut output = Vec::new();
            let peer = async {
                assert_eq!(
                    right.recv().await.unwrap(),
                    Some(ControlMessage::Ping { request_id: 1 })
                );
                right.close();
            };
            let (result, ()) = tokio::join!(session(&mut left, &mut output, rx), peer);
            assert_eq!(result.unwrap(), "Session ended (peer disconnected)");
            drop(tx);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn diagnostics() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut left, mut right) = diagnostic_pair().await;
            let (tx, rx) = mpsc::channel(1);
            let mut output = DiagnosticOutput {
                bytes: Vec::new(),
                commands: tx.clone(),
            };
            let peer = async {
                assert_eq!(
                    right.recv().await.unwrap(),
                    Some(ControlMessage::Ping { request_id: 1 })
                );
                right
                    .send(ControlMessage::Ping { request_id: 42 })
                    .await
                    .unwrap();
                assert_eq!(
                    right.recv().await.unwrap(),
                    Some(ControlMessage::Pong { request_id: 42 })
                );
                right
                    .send(ControlMessage::Pong { request_id: 1 })
                    .await
                    .unwrap();
                assert_eq!(
                    right.recv().await.unwrap(),
                    Some(ControlMessage::Ping { request_id: 2 })
                );
                tx.send(Ok("quit".into())).await.unwrap();
            };
            let (result, ()) = tokio::join!(session(&mut left, &mut output, rx), peer);
            assert_eq!(result.unwrap(), "Session ended (quit)");
            assert!(String::from_utf8(output.bytes).unwrap().contains(PONG));
            let (tx, rx) = mpsc::channel(1);
            tx.send(Err(io::Error::other("input failure")))
                .await
                .unwrap();
            assert_eq!(
                session(&mut left, &mut Vec::new(), rx)
                    .await
                    .unwrap_err()
                    .to_string(),
                "input failure"
            );
            let (tx, rx) = mpsc::channel(1);
            drop(tx);
            assert_eq!(
                session(&mut left, &mut Vec::new(), rx).await.unwrap(),
                "Session ended (stdin EOF)"
            );
            left.close();
            right.close();
        })
        .await
        .unwrap();
    }
}
