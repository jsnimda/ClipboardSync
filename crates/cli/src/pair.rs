use crate::transport::{self, Action, Remote};
use clipsync_core::{
    Identity, Storage,
    transport::{
        Endpoint, PairedConnection, PairingAuthorization, PairingCoordinator, PairingDecision,
        TrustExchange,
    },
};
use std::{
    ffi::OsString,
    fmt,
    future::Future,
    io::{self, BufRead, Write},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

enum Completed {
    Trusted(TrustExchange),
    Paired(PairedConnection),
}

#[derive(Debug)]
struct PersistenceError(io::Error);

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cannot establish persistent trust: {}. Local trust may already have been saved. Pairing failure does not imply rollback. A new manual connection will evaluate trust again.",
            self.0
        )
    }
}

impl std::error::Error for PersistenceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

const HELP: &str = "Usage:
  clipsync pair listen <address>
  clipsync pair connect <address> [--peer-key <key-file>]
  clipsync pair -h | --help

Use an IPv4 or bracketed IPv6 address with a port. Listen accepts port 0.
Approve the intended peer on the listener. Enter the listener's code on the connector.
";

pub fn parse(args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let args: Vec<_> = args.collect();
    if let [command, flag] = args.as_slice()
        && (command == "listen" || command == "connect")
        && (flag == "-h" || flag == "--help")
    {
        return Ok(Action::Help);
    }
    transport::parse(args.into_iter()).map_err(|_| "invalid pairing command or arguments".into())
}

type Line = Zeroizing<String>;
type Reply = oneshot::Sender<io::Result<Line>>;

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "pairing cancelled")
}

fn read_line(input: &mut impl BufRead) -> io::Result<Line> {
    const LIMIT: usize = 256;
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT));
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            return Err(cancelled());
        }
        let end = chunk.iter().position(|&byte| byte == b'\n');
        let count = end.map_or(chunk.len(), |index| index + 1);
        if bytes.len() + count > LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pairing input too long",
            ));
        }
        bytes.extend_from_slice(&chunk[..count]);
        input.consume(count);
        if end.is_some() {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            let value = std::str::from_utf8(&bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid terminal input")
            })?;
            return Ok(Zeroizing::new(value.to_owned()));
        }
    }
}

fn input() -> io::Result<mpsc::Sender<Reply>> {
    let (sender, mut requests) = mpsc::channel::<Reply>(1);
    // Stdin may already contain typeahead for later prompts.
    // One-shot CLI: a cancelled terminal read may remain blocked until process exit.
    std::thread::Builder::new().spawn(move || {
        while let Some(reply) = requests.blocking_recv() {
            if reply.send(read_line(&mut io::stdin().lock())).is_err() {
                break;
            }
        }
    })?;
    Ok(sender)
}

struct Terminal<W> {
    output: W,
    requests: mpsc::Sender<Reply>,
    error: Option<io::Error>,
}

impl<W: Write> Terminal<W> {
    fn progress(&mut self, message: &str) -> io::Result<()> {
        writeln!(self.output, "{message}")?;
        self.output.flush()
    }

    async fn prompt(&mut self, prompt: &str) -> io::Result<Line> {
        write!(self.output, "{prompt}")?;
        self.output.flush()?;
        let (reply, response) = oneshot::channel();
        self.requests.send(reply).await.map_err(|_| cancelled())?;
        response.await.map_err(|_| cancelled())?
    }

    async fn approve(&mut self, prompt: &str) -> io::Result<bool> {
        let line = self.prompt(prompt).await?;
        let answer = line.trim_ascii();
        Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
    }
}

pub fn run(action: Action) -> Result<(), String> {
    if action == Action::Help {
        return io::stdout()
            .write_all(HELP.as_bytes())
            .map_err(|e| e.to_string());
    }
    let (bind, remote) = transport::target(action)?;
    let storage = Storage::open_default().map_err(|e| e.to_string())?;
    let identity = Identity::load_or_create(&storage).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    // Runtime shutdown may wait for a core blocking trust mutation to finish.
    runtime
        .block_on(async {
            let terminal = Terminal {
                output: io::stdout(),
                requests: input()?,
                error: None,
            };
            let endpoint = Endpoint::bind(bind, &identity)?;
            let result = session(
                &endpoint,
                &storage,
                remote,
                terminal,
                tokio::signal::ctrl_c(),
            )
            .await;
            endpoint.close().await;
            result
        })
        .map_err(|e| format!("pairing failed: {e}"))
}

async fn session(
    endpoint: &Endpoint,
    storage: &Storage,
    remote: Remote,
    mut terminal: Terminal<impl Write>,
    interrupt: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let coordinator = PairingCoordinator::new();
    tokio::pin!(interrupt);
    let completed = tokio::select! {
        biased;
        signal = &mut interrupt => {
            signal?;
            Err(cancelled())
        }
        result = workflow(endpoint, storage, remote, &coordinator, &mut terminal) => result,
    }?;
    // A local write can finish before the peer receives our trust report or
    // completes final validation. Closing immediately can interrupt either.
    // This best-effort grace period cannot guarantee remote completion.
    tokio::select! {
        _ = interrupt => {},
        _ = tokio::time::sleep(SHUTDOWN_GRACE) => {},
    }
    match completed {
        Completed::Trusted(exchange) => drop(exchange),
        Completed::Paired(paired) => drop(paired),
    }
    Ok(())
}

async fn workflow(
    endpoint: &Endpoint,
    storage: &Storage,
    remote: Remote,
    coordinator: &PairingCoordinator,
    terminal: &mut Terminal<impl Write>,
) -> io::Result<Completed> {
    let connection = transport::connect(endpoint, remote, &mut terminal.output).await?;
    let fingerprint = transport::fingerprint(&connection);
    let exchange = connection
        .evaluate(storage)
        .await?
        .establish_control()
        .await?
        .exchange_trust()
        .await?;
    writeln!(
        terminal.output,
        "Peer authenticated.\nFingerprint: {fingerprint}\nLocal trust: {:?}\nRemote trust: {:?}\n",
        exchange.local_trust(),
        exchange.remote_trust()
    )?;
    if !exchange.pairing_required() {
        terminal.progress("Devices are already mutually trusted. Pairing is unnecessary.")?;
        return Ok(Completed::Trusted(exchange));
    }
    let authorized = exchange
        .authorize_pairing(coordinator, async {
            let approved = if remote.is_some() {
                Ok(true)
            } else {
                terminal
                    .approve("Allow pairing with this peer? [y/N]: ")
                    .await
            };
            match approved {
                Ok(true) => {
                    if let Err(error) = terminal.progress("Waiting for peer authorization...") {
                        terminal.error = Some(error);
                        return PairingAuthorization::Reject;
                    }
                    PairingAuthorization::Authorize
                }
                Ok(false) => PairingAuthorization::Reject,
                Err(error) => {
                    terminal.error = Some(error);
                    PairingAuthorization::Reject
                }
            }
        })
        .await;
    if let Some(error) = terminal.error.take() {
        return Err(error);
    }
    let verification = authorized?
        .exchange_pairing_nonces()
        .await?
        .derive_verification()?;
    let code = if remote.is_none() {
        Some(Zeroizing::new(verification.display_code().ok_or_else(
            || io::Error::other("verification code unavailable"),
        )?))
    } else {
        None
    };
    let confirmed = verification
        .confirm(async {
            let decision = async {
                if let Some(code) = code {
                    writeln!(
                        terminal.output,
                        "Verification code: {}\n\nEnter this code on the connecting device.\n",
                        *code
                    )?;
                    drop(code);
                    terminal.progress("Waiting for peer confirmation...")?;
                    Ok(PairingDecision::Approve)
                } else {
                    let code = terminal.prompt("Enter verification code: ").await?;
                    terminal.progress("Waiting for peer confirmation...")?;
                    Ok(PairingDecision::SubmitCode(code))
                }
            }
            .await;
            decision.unwrap_or_else(|error| {
                terminal.error = Some(error);
                PairingDecision::Reject
            })
        })
        .await;
    if let Some(error) = terminal.error.take() {
        return Err(error);
    }
    let confirmed = confirmed?;
    terminal.progress("Establishing persistent trust...")?;
    let paired = confirmed
        .persist_trust()
        .await
        .map_err(|error| io::Error::new(error.kind(), PersistenceError(error)))?;
    terminal.progress("Pairing successful.\nPeer is now trusted.")?;
    Ok(Completed::Paired(paired))
}

#[cfg(test)]
mod tests;
