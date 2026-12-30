use super::{
    EvaluatedConnection, PeerTrust, framing,
    protocol::{
        self, ControlMessage as WireMessage, MAX_CONTROL_PAYLOAD, PROTOCOL_VERSION,
        PersistenceResult,
    },
};
use super::{PairingCoordinator, pairing::PairingPermit};
use std::{io, time::Duration};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{CONTROL_FAILED, SHUTDOWN};
const ESTABLISHMENT_TIMEOUT: Duration = Duration::from_secs(10);

use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const OUTGOING_CAPACITY: usize = 32;
const INCOMING_CAPACITY: usize = 32;
const REJECTION_TIMEOUT: Duration = Duration::from_secs(1);
const VERIFICATION_TIMEOUT: Duration = Duration::from_secs(120);
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMessage {
    Ping { request_id: u64 },
    Pong { request_id: u64 },
}

impl From<ControlMessage> for WireMessage {
    fn from(message: ControlMessage) -> Self {
        match message {
            ControlMessage::Ping { request_id } => Self::Ping { request_id },
            ControlMessage::Pong { request_id } => Self::Pong { request_id },
        }
    }
}

struct WriteRequest {
    message: WireMessage,
    written: Option<oneshot::Sender<()>>,
}

/// Diagnostic messages are available to both trust levels without group admission.
pub struct ControlConnection {
    owner: ControlOwner,
    outgoing: mpsc::Sender<WriteRequest>,
    incoming: mpsc::Receiver<WireMessage>,
    task: Option<JoinHandle<io::Result<()>>>,
    // Only confirmation can defer a persistence result. Preserve FIFO order.
    pending: Option<PersistenceResult>,
}

impl Drop for ControlConnection {
    fn drop(&mut self) {
        self.owner.close(CONTROL_FAILED, b"control closed");
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

// Close on every exit, including cancellation during a partial frame.
struct ControlOwner(EvaluatedConnection);

impl ControlOwner {
    fn close(&self, code: u32, reason: &[u8]) {
        if self.0.connection.connection().close_reason().is_none() {
            self.0.connection.close(code, reason);
        }
    }
}

impl Drop for ControlOwner {
    fn drop(&mut self) {
        self.close(CONTROL_FAILED, b"control closed");
    }
}

impl ControlConnection {
    /// Wait for local queue capacity. Success means queued, with delivery and
    /// remote processing still pending. Cancelling a wait leaves queued writes intact.
    pub async fn send(&self, message: ControlMessage) -> io::Result<()> {
        self.enqueue(WriteRequest {
            message: message.into(),
            written: None,
        })
        .await
    }

    async fn enqueue(&self, request: WriteRequest) -> io::Result<()> {
        let closed = || io::Error::new(io::ErrorKind::BrokenPipe, "control connection closed");
        let permit = tokio::select! {
            biased;
            _ = self.owner.0.connection.connection().closed() => return Err(closed()),
            permit = self.outgoing.reserve() => permit.map_err(|_| closed())?,
        };
        permit.send(request);
        Ok(())
    }

    /// Drain buffered messages in order, then return a terminal failure once
    /// or None on normal closure. Subsequent calls return None. Cancelling a
    /// receive leaves the next message available.
    pub async fn recv(&mut self) -> io::Result<Option<ControlMessage>> {
        match self.recv_wire().await? {
            None => Ok(None),
            Some(WireMessage::Ping { request_id }) => Ok(Some(ControlMessage::Ping { request_id })),
            Some(WireMessage::Pong { request_id }) => Ok(Some(ControlMessage::Pong { request_id })),
            Some(_) => {
                self.owner
                    .close(CONTROL_FAILED, b"unexpected control message");
                // This error is terminal even if the supervisor queued more
                // frames or already finished with a separate error.
                self.incoming.close();
                while self.incoming.try_recv().is_ok() {}
                if let Some(task) = self.task.take() {
                    task.abort();
                }
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected control message",
                ))
            }
        }
    }

    async fn recv_wire(&mut self) -> io::Result<Option<WireMessage>> {
        if let Some(message) = self.pending.take() {
            return Ok(Some(WireMessage::PairingPersistence(message)));
        }
        if let Some(message) = self.incoming.recv().await {
            return Ok(Some(message));
        }
        if let Some(task) = &mut self.task {
            let result = task.await;
            self.task = None;
            result.map_err(io::Error::other)??;
        }
        Ok(None)
    }

    /// Close immediately, abandoning outstanding writes. Safe to repeat.
    pub fn close(&self) {
        self.owner.close(SHUTDOWN, b"shutdown");
    }

    pub fn peer_key(&self) -> [u8; 32] {
        self.owner.0.peer_key()
    }

    pub fn trust(&self) -> PeerTrust {
        self.owner.0.trust()
    }
}

/// A completed exchange of the local trust decision and the authenticated
/// peer's reported decision about this device. Completion does not prove
/// that the connection is still live or that group admission succeeded.
pub struct TrustExchange {
    control: ControlConnection,
    remote: PeerTrust,
}

// All pairing states declare the connection before the permit. Field drop
// order initiates local closure before cooldown, independently of when the
// peer observes closure. Async locals holding these values use reverse order.

/// Owns the connection and verified pairing material until dropped.
/// Dropping the context closes the connection and clears the retained secrets.
///
/// The peer's commitment was verified on this authenticated TLS connection.
/// This does not establish intended-device authentication, mutual user
/// confirmation, persistent trust, or group admission.
pub struct PairingContext {
    _exchange: TrustExchange,
    permit: PairingPermit,
    _keys: [u8; 64],
    _binding: Zeroizing<[u8; 32]>,
    _nonces: [Zeroizing<[u8; 32]>; 2],
}

const SAS_LABEL: &[u8] = b"ClipboardSync pairing sas v1";

/// Owns the connection and its verification code until dropped.
/// Dropping this state closes the connection and clears the retained code.
pub struct PairingVerification {
    control: ControlConnection,
    code: Zeroizing<[u8; 6]>,
    deadline: Instant,
    permit: PairingPermit,
}

impl PairingContext {
    fn sas_context(&self) -> Zeroizing<[u8; 128]> {
        let mut context = Zeroizing::new([0; 128]);
        context[..64].copy_from_slice(&self._keys);
        context[64..96].copy_from_slice(&*self._nonces[0]);
        context[96..].copy_from_slice(&*self._nonces[1]);
        context
    }

    /// Derives a connection-bound code locally. Failure closes the connection.
    /// Derivation alone does not authenticate the intended device or grant trust.
    pub fn derive_verification(self) -> io::Result<PairingVerification> {
        let control = &self._exchange.control;
        let mut output = Zeroizing::new([0; 32]);
        control
            .owner
            .0
            .connection
            .connection()
            .export_keying_material(&mut *output, SAS_LABEL, &*self.sas_context())
            .map_err(|_| io::Error::other("pairing verification exporter failed"))?;
        let code = verification_code(&output)?;
        Ok(PairingVerification {
            control: self._exchange.control,
            permit: self.permit,
            code,
            deadline: Instant::now() + VERIFICATION_TIMEOUT,
        })
    }
}

fn verification_code(output: &[u8; 32]) -> io::Result<Zeroizing<[u8; 6]>> {
    for bytes in output.as_chunks::<4>().0 {
        let candidate = u32::from_be_bytes(*bytes);
        if candidate >= 4_294_000_000 {
            continue;
        }
        let mut value = candidate % 1_000_000;
        let mut code = Zeroizing::new([0; 6]);
        for digit in code.iter_mut().rev() {
            *digit = b'0' + (value % 10) as u8;
            value /= 10;
        }
        return Ok(code);
    }
    Err(io::Error::other(
        "pairing verification candidates exhausted",
    ))
}

/// Single local decision. Only the connector may submit a code.
pub enum PairingDecision {
    Approve,
    SubmitCode(Zeroizing<String>),
    Reject,
}

/// Local evidence of mutual confirmation. Peer approval is a claim and cannot
/// establish that the peer enforced its UI or completed simultaneously.
/// The permit stays occupied pending future persistent trust establishment.
/// Dropping this state closes the connection and starts failure cooldown.
pub struct ConfirmedPairing {
    _control: ControlConnection,
    _permit: PairingPermit,
}

/// Local persistence, mutual result exchange and point-in-time local validation
/// succeeded. The peer's claim gives no guarantee of durability, remote final
/// validation or completion. The connection can close at any time. Group
/// admission requires separate authorization and validation of later traffic.
pub struct PairedConnection {
    _control: ControlConnection,
}

// The caller and blocking worker each hold an Arc to this single permit and
// connection handle. The caller owns the control session and closes it on
// cancellation. The worker keeps the slot occupied through the mutation,
// indefinitely if filesystem work stalls. On failure the last owner closes
// before permit release, including panic, discarded results and unstarted work.
// Only a successful join and exclusive ownership allow the caller to extract
// the permit, disarming guard cleanup for the handoff.
struct PersistenceGuard {
    connection: quinn::Connection,
    permit: Option<PairingPermit>,
}

impl Drop for PersistenceGuard {
    fn drop(&mut self) {
        if self.permit.is_some() {
            self.connection
                .close(CONTROL_FAILED.into(), b"control closed");
        }
    }
}

const PERSISTENCE_TIMEOUT: Duration = Duration::from_secs(10);
const PAIRING_COMPLETION_TIMEOUT: Duration = Duration::from_secs(20);

async fn queue_write(
    outgoing: &mpsc::Sender<WriteRequest>,
    message: WireMessage,
) -> io::Result<oneshot::Receiver<()>> {
    let (written, completion) = oneshot::channel();
    outgoing
        .send(WriteRequest {
            message,
            written: Some(written),
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
    Ok(completion)
}

async fn wait_written(completion: &mut Option<oneshot::Receiver<()>>) -> io::Result<()> {
    let receiver = completion
        .as_mut()
        .ok_or_else(|| io::Error::other("missing write completion"))?;
    receiver
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
}

async fn write_result(
    outgoing: &mpsc::Sender<WriteRequest>,
    message: WireMessage,
) -> io::Result<()> {
    queue_write(outgoing, message)
        .await?
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
}

fn check_boundary(connection: &quinn::Connection, deadline: Instant) -> io::Result<()> {
    if let Some(reason) = connection.close_reason() {
        return Err(reason.into());
    }
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

impl ConfirmedPairing {
    /// Persist trust and exchange results. Deadlines bound asynchronous waits,
    /// including scheduling, but cannot stop a running filesystem operation.
    /// Even errors can leave uncertain durable outcomes. Successful writes are
    /// retained without rollback or automatic retry. Asymmetric trust requires
    /// a new manual pairing attempt. Existing trust is idempotent.
    pub async fn persist_trust(self) -> io::Result<PairedConnection> {
        let started = Instant::now();
        let (persist, validate) = self.workers();
        self.coordinate(
            started + PERSISTENCE_TIMEOUT,
            started + PAIRING_COMPLETION_TIMEOUT,
            persist,
            validate,
        )
        .await
    }

    fn workers(
        &self,
    ) -> (
        impl FnOnce() -> io::Result<()> + Send + 'static,
        impl FnOnce() -> io::Result<()> + Send + 'static,
    ) {
        let evaluated = &self._control.owner.0;
        let storage = evaluated.storage.clone();
        let local = evaluated.connection.local;
        let peer = evaluated.connection.peer_public_key();
        let validation_storage = storage.clone();
        let validation_peer = peer.clone();
        (
            move || {
                crate::Identity::validate_existing(&storage, local)?;
                crate::TrustStore::open(&storage)
                    .and_then(|mut store| store.trust(&peer))
                    .map(|_| ())
                    .map_err(io::Error::other)
            },
            move || {
                crate::Identity::validate_existing(&validation_storage, local)?;
                let store =
                    crate::TrustStore::open(&validation_storage).map_err(io::Error::other)?;
                if store.status(&validation_peer).map_err(io::Error::other)?
                    != crate::TrustStatus::Trusted
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "peer no longer trusted",
                    ));
                }
                Ok(())
            },
        )
    }

    async fn coordinate(
        self,
        local_deadline: Instant,
        deadline: Instant,
        operation: impl FnOnce() -> io::Result<()> + Send + 'static,
        validate: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<PairedConnection> {
        let Self {
            _control: mut control,
            _permit: permit,
        } = self;
        let guard = std::sync::Arc::new(PersistenceGuard {
            connection: control.owner.0.connection.connection().clone(),
            permit: Some(permit),
        });
        let worker = guard.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            let result = operation();
            drop(worker);
            result
        });
        let connection = &guard.connection;
        let mut persisted = false;
        let mut written = false;
        let mut remote = false;
        let outgoing = control.outgoing.clone();
        let mut queued = None;
        let write = queue_write(
            &outgoing,
            WireMessage::PairingPersistence(PersistenceResult::Success),
        );
        tokio::pin!(write);
        let overall = tokio::time::sleep_until(deadline);
        tokio::pin!(overall);
        let local = tokio::time::sleep_until(local_deadline);
        tokio::pin!(local);
        while !(written && remote) {
            tokio::select! {
                biased;
                reason = connection.closed() => return Err(reason.into()),
                _ = &mut overall => return Err(io::ErrorKind::TimedOut.into()),
                _ = &mut local, if !persisted => return Err(io::ErrorKind::TimedOut.into()),
                result = &mut task, if !persisted => {
                    check_boundary(connection, local_deadline.min(deadline))?;
                    if let Err(error) = result.map_err(io::Error::other).and_then(|result| result) {
                        // Keep the guard armed through reporting. A failed or
                        // stalled write preserves the original storage error.
                        // The local failure is terminal. Bound the write rather
                        // than consuming peer traffic or waiting for a reply.
                        let until = deadline.min(Instant::now() + REJECTION_TIMEOUT);
                        let failure = write_result(&control.outgoing, WireMessage::PairingPersistence(PersistenceResult::Failure));
                        tokio::select! {
                            biased;
                            _ = connection.closed() => {},
                            _ = tokio::time::sleep_until(until) => {},
                            _ = failure => {},
                        }
                        return Err(error);
                    }
                    persisted = true;
                }
                result = &mut write, if persisted && queued.is_none() => {
                    queued = Some(result?);
                }
                result = wait_written(&mut queued), if queued.is_some() && !written => {
                    result?;
                    written = true;
                }
                message = async {
                    match control.pending.take() {
                        Some(result) => Some(WireMessage::PairingPersistence(result)),
                        None => control.incoming.recv().await,
                    }
                } => {
                    match message {
                        Some(WireMessage::PairingPersistence(PersistenceResult::Success)) if !remote => remote = true,
                        Some(WireMessage::PairingPersistence(PersistenceResult::Failure)) if !remote =>
                            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "peer persistence failed")),
                        Some(WireMessage::PairingPersistence(_)) =>
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "duplicate persistence result")),
                        None => return Err(io::ErrorKind::UnexpectedEof.into()),
                        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected persistence message")),
                    }
                }
            }
        }
        check_boundary(connection, deadline)?;
        // Read-only, point-in-time validation. Subsequent replacement or
        // revocation can invalidate it. Detached reads need no permit and
        // cannot complete pairing without this caller.
        // No admission frames exist yet. When defined, explicitly recognize
        // them and preserve their order for the next stage. Check one receive
        // before accepting validation, without draining the queue. Later
        // arrivals belong to the next stage's validation.
        let validation = tokio::task::spawn_blocking(validate);
        tokio::select! {
            biased;
            reason = connection.closed() => return Err(reason.into()),
            _ = &mut overall => return Err(io::ErrorKind::TimedOut.into()),
            message = control.incoming.recv() => {
                return Err(match message {
                    None => io::ErrorKind::UnexpectedEof.into(),
                    Some(WireMessage::PairingPersistence(_)) =>
                        io::Error::new(io::ErrorKind::InvalidData, "duplicate persistence result"),
                    Some(_) => io::Error::new(io::ErrorKind::InvalidData, "unexpected message during final validation"),
                });
            }
            result = validation => result.map_err(io::Error::other)??,
        }
        let mut guard = std::sync::Arc::try_unwrap(guard)
            .map_err(|_| io::Error::other("persistence worker still active"))?;
        check_boundary(&guard.connection, deadline)?;
        let permit = guard
            .permit
            .take()
            .ok_or_else(|| io::Error::other("missing persistence permit"))?;
        if let Err(error) = permit.complete() {
            control.owner.close(CONTROL_FAILED, b"control closed");
            return Err(error);
        }
        Ok(PairedConnection { _control: control })
    }
}

fn normalize_verification_code(input: &str) -> Option<Zeroizing<[u8; 6]>> {
    let mut digits = Zeroizing::new([0; 6]);
    match input.as_bytes() {
        bytes if bytes.len() == 6 => digits.copy_from_slice(bytes),
        bytes if bytes.len() == 7 && bytes[3] == b' ' => {
            digits[..3].copy_from_slice(&bytes[..3]);
            digits[3..].copy_from_slice(&bytes[4..]);
        }
        _ => return None,
    }
    digits.iter().all(u8::is_ascii_digit).then_some(digits)
}

impl PairingVerification {
    /// Confirm within 120 seconds of derivation. Failure or cancellation closes
    /// the connection. Promptly confirm or drop abandoned states, since no timer
    /// closes an idle state. Callers must clear display strings and external copies.
    /// Zeroization cannot guarantee removal of compiler or library copies.
    pub async fn confirm<F>(self, decision: F) -> io::Result<ConfirmedPairing>
    where
        F: Future<Output = PairingDecision>,
    {
        use subtle::ConstantTimeEq;
        // Reverse local drop order closes control before releasing the permit.
        let permit = self.permit;
        let mut control = self.control;
        let code = self.code;
        let deadline = self.deadline;
        let side = control.owner.0.connection.connection().side();
        let validate = async move {
            let approved = match (side, decision.await) {
                (quinn::Side::Server, PairingDecision::Approve) => true,
                (quinn::Side::Client, PairingDecision::SubmitCode(input)) => {
                    normalize_verification_code(&input)
                        .is_some_and(|digits| bool::from(digits.ct_eq(&*code)))
                }
                _ => false,
            };
            drop(code);
            approved.then_some(()).ok_or_else(local_rejection)
        };
        control
            .mutual_decision(validate, deadline, DecisionStage::Confirmation)
            .await?;
        Ok(ConfirmedPairing {
            _control: control,
            _permit: permit,
        })
    }

    /// Returns the listener's code as `XXX XXX`. Connectors and expired
    /// verification states return `None`.
    /// The caller is responsible for handling the verification material and
    /// limiting the lifetime of the returned string.
    pub fn display_code(&self) -> Option<String> {
        if Instant::now() >= self.deadline
            || self.control.owner.0.connection.connection().side() != quinn::Side::Server
        {
            return None;
        }
        let mut formatted = String::with_capacity(7);
        for (index, digit) in self.code.iter().enumerate() {
            if index == 3 {
                formatted.push(' ');
            }
            formatted.push(char::from(*digit));
        }
        Some(formatted)
    }
}

fn commitment(role: u8, keys: &[u8; 64], binding: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"ClipboardSync pairing commitment v1");
    hash.update([role]);
    hash.update(keys);
    hash.update(binding);
    hash.update(nonce);
    hash.finalize().into()
}

/// Explicit user decision for this connection.
pub enum PairingAuthorization {
    Authorize,
    Reject,
}

/// Single-use permission to exchange nonces on this owned connection.
/// The user approved, the local frame was written and the peer reported approval.
/// A completed write does not guarantee peer processing. This establishes neither
/// intended-device authentication nor SAS verification, final mutual confirmation,
/// persistent trust or group admission. Dropping this state closes the connection.
pub struct AuthorizedPairing(TrustExchange, PairingPermit);

fn local_rejection() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "local rejection")
}

impl TrustExchange {
    /// Supply a genuine user decision for this attempt. The caller handles UI.
    /// Only explicit local approval attempts immediate acquisition. A busy
    /// slot or active cooldown returns [io::ErrorKind::WouldBlock] without
    /// affecting the current attempt or extending cooldown.
    ///
    /// Both approvals and the local write must complete within 60 seconds.
    /// Best-effort rejection has up to one second within that deadline. A
    /// transport error or timeout during delivery can supersede the local
    /// refusal. Failure or cancellation closes the connection.
    pub async fn authorize_pairing<F>(
        self,
        coordinator: &PairingCoordinator,
        decision: F,
    ) -> io::Result<AuthorizedPairing>
    where
        F: Future<Output = PairingAuthorization>,
    {
        self.authorize_with_timeout(coordinator, decision, Duration::from_secs(60))
            .await
    }

    async fn authorize_with_timeout(
        self,
        coordinator: &PairingCoordinator,
        decision: impl Future<Output = PairingAuthorization>,
        timeout: Duration,
    ) -> io::Result<AuthorizedPairing> {
        if !self.pairing_required() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pairing unnecessary",
            ));
        }
        // Reverse local drop order closes the exchange before releasing the permit.
        let mut permit = None;
        let mut exchange = self;
        exchange
            .control
            .mutual_decision(
                async {
                    if !matches!(decision.await, PairingAuthorization::Authorize) {
                        return Err(local_rejection());
                    }
                    permit = Some(coordinator.acquire()?);
                    Ok(())
                },
                Instant::now() + timeout,
                DecisionStage::Authorization,
            )
            .await?;
        Ok(AuthorizedPairing(
            exchange,
            permit.expect("approval requires a permit"),
        ))
    }
}

#[derive(Clone, Copy)]
enum DecisionStage {
    Authorization,
    Confirmation,
}

impl ControlConnection {
    /// Stop reading once both approvals and the local write are complete.
    /// The next stage must validate remaining frames and reject unexpected
    /// messages, including duplicate decisions from earlier stages.
    async fn mutual_decision(
        &mut self,
        decision: impl Future<Output = io::Result<()>>,
        expires: Instant,
        stage: DecisionStage,
    ) -> io::Result<()> {
        if Instant::now() >= expires {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let control = self;
        let outgoing = &control.outgoing;
        let write = async {
            let decision = decision.await;
            let approved = decision.is_ok();
            let message = match stage {
                DecisionStage::Authorization => WireMessage::PairingAuthorization(approved),
                DecisionStage::Confirmation => WireMessage::PairingConfirmation(approved),
            };
            let Err(rejection) = decision else {
                return queue_write(outgoing, message).await;
            };
            tokio::time::timeout(REJECTION_TIMEOUT, write_result(outgoing, message))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            Err(rejection)
        };
        let mut queued = None;
        tokio::pin!(write);
        let mut local = false;
        let mut remote = false;
        let deadline = tokio::time::sleep_until(expires);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = &mut deadline => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                // The peer can advance as soon as it receives our approval.
                // Observe a completed write before reading its next frame.
                result = &mut write, if queued.is_none() => {
                    queued = Some(result?);
                }
                result = wait_written(&mut queued), if queued.is_some() && !local => {
                    result?;
                    local = true;
                }
                message = control.incoming.recv(), if control.pending.is_none() => {
                    let approved = match (stage, message) {
                        (DecisionStage::Authorization, Some(WireMessage::PairingAuthorization(value))) |
                        (DecisionStage::Confirmation, Some(WireMessage::PairingConfirmation(value))) => value,
                        (DecisionStage::Confirmation, Some(WireMessage::PairingPersistence(result))) if remote && queued.is_some() => {
                            // The peer may have received our approval before
                            // the writer's completion notification reaches us.
                            control.pending = Some(result);
                            continue;
                        }
                        (_,None) => return Err(io::ErrorKind::UnexpectedEof.into()),
                        _ => return Err(io::Error::new(io::ErrorKind::InvalidData,match stage {
                            DecisionStage::Authorization => "unexpected authorization message",
                            DecisionStage::Confirmation => "unexpected confirmation message",
                        })),
                    };
                    if !approved {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied,"peer rejection"));
                    }
                    if remote {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, match stage {
                            DecisionStage::Authorization => "unexpected authorization message",
                            DecisionStage::Confirmation => "duplicate confirmation",
                        }));
                    }
                    remote = true;
                }
            }
            if local && remote {
                if Instant::now() >= expires {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if control
                    .owner
                    .0
                    .connection
                    .connection()
                    .close_reason()
                    .is_some()
                {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                return Ok(());
            }
        }
    }
}

impl AuthorizedPairing {
    /// Consumes this exchange when either endpoint requires pairing.
    /// Verifies the peer's nonce commitment on the authenticated TLS connection
    /// within ten seconds. Failure or cancellation closes the connection.
    ///
    /// Success transfers ownership to [PairingContext] without authenticating
    /// the intended device, confirming users, changing trust, or admitting a group member.
    pub async fn exchange_pairing_nonces(self) -> io::Result<PairingContext> {
        tokio::time::timeout(Duration::from_secs(10), self.pair())
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?
    }

    async fn pair(mut self) -> io::Result<PairingContext> {
        let connection = &self.0.control.owner.0.connection;
        let local = connection.local;
        let peer = connection.peer_key();
        let (role, listener, connector) = match connection.connection().side() {
            quinn::Side::Server => (0, local, peer),
            quinn::Side::Client => (1, peer, local),
        };
        let mut keys = [0; 64];
        keys[..32].copy_from_slice(&listener);
        keys[32..].copy_from_slice(&connector);
        let mut binding = Zeroizing::new([0; 32]);
        connection
            .connection()
            .export_keying_material(&mut *binding, b"ClipboardSync pairing session v1", &keys)
            .map_err(|_| io::Error::other("pairing exporter failed"))?;
        let mut nonce = Zeroizing::new([0; 32]);
        ssh_key::getrandom::fill(&mut *nonce).map_err(io::Error::other)?;
        let digest = commitment(role, &keys, &binding, &nonce);
        let WireMessage::PairingCommitment(remote) = self
            .0
            .control
            .exchange_frame(WireMessage::PairingCommitment(digest))
            .await?
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected pairing commitment",
            ));
        };
        let WireMessage::PairingReveal(revealed) = self
            .0
            .control
            .exchange_frame(WireMessage::PairingReveal(nonce.clone()))
            .await?
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected pairing reveal",
            ));
        };
        if commitment(1 - role, &keys, &binding, &revealed) != remote {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pairing commitment mismatch",
            ));
        }
        if self
            .0
            .control
            .owner
            .0
            .connection
            .connection()
            .close_reason()
            .is_some()
        {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let nonces = if role == 0 {
            [nonce, revealed]
        } else {
            [revealed, nonce]
        };
        Ok(PairingContext {
            _exchange: self.0,
            permit: self.1,
            _keys: keys,
            _binding: binding,
            _nonces: nonces,
        })
    }
}

impl TrustExchange {
    pub fn local_trust(&self) -> PeerTrust {
        self.control.trust()
    }

    pub fn remote_trust(&self) -> PeerTrust {
        self.remote
    }

    pub fn pairing_required(&self) -> bool {
        self.local_trust() == PeerTrust::Unknown || self.remote == PeerTrust::Unknown
    }
}

impl ControlConnection {
    async fn exchange_frame(&mut self, message: WireMessage) -> io::Result<WireMessage> {
        let (written, completion) = oneshot::channel();
        self.enqueue(WriteRequest {
            message,
            written: Some(written),
        })
        .await?;
        let response = self
            .recv_wire()
            .await?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        completion
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(response)
    }

    /// Consume the control session. Dropping this future or the result closes it.
    pub async fn exchange_trust(self) -> io::Result<TrustExchange> {
        self.exchange_trust_with_timeout(FRAME_TIMEOUT).await
    }

    async fn exchange_trust_with_timeout(mut self, timeout: Duration) -> io::Result<TrustExchange> {
        let message = WireMessage::TrustStatus(self.trust());
        let response = tokio::time::timeout(timeout, self.exchange_frame(message))
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))??;
        let WireMessage::TrustStatus(remote) = response else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected trust status",
            ));
        };
        Ok(TrustExchange {
            control: self,
            remote,
        })
    }
}

impl EvaluatedConnection {
    pub async fn establish_control(self) -> io::Result<ControlConnection> {
        self.establish_with_timeout(ESTABLISHMENT_TIMEOUT).await
    }

    async fn establish_with_timeout(self, timeout: Duration) -> io::Result<ControlConnection> {
        let owner = ControlOwner(self);
        let (send, recv) = tokio::time::timeout(timeout, exchange(owner.0.connection.connection()))
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))??;
        Ok(ControlConnection::start(owner, send, recv))
    }
}

impl ControlConnection {
    fn start(
        owner: ControlOwner,
        mut send: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
        mut recv: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        let (outgoing, writes) = mpsc::channel(OUTGOING_CAPACITY);
        let (reads, incoming) = mpsc::channel(INCOMING_CAPACITY);
        let connection = owner.0.connection.connection().clone();
        let task = tokio::spawn(async move {
            // Poll streams first so a ready protocol error, reset or EOF
            // wins over a concurrent close. Only connection loss inherits
            // Quinn's termination reason.
            let result = tokio::select! {
                biased;
                result = reader(&mut recv, reads) => result,
                result = writer(&mut send, writes) => result,
                reason = connection.closed() => return termination(reason),
            };
            if let Err(error) = &result
                && let Some(reason) = connection_loss(error)
            {
                return termination(reason);
            }
            connection.close(CONTROL_FAILED.into(), b"control closed");
            result
        });
        Self {
            owner,
            outgoing,
            incoming,
            task: Some(task),
            pending: None,
        }
    }
}

fn connection_loss(error: &io::Error) -> Option<quinn::ConnectionError> {
    let source = error.get_ref()?;
    if let Some(quinn::ReadError::ConnectionLost(reason)) = source.downcast_ref() {
        return Some(reason.clone());
    }
    match source.downcast_ref::<quinn::WriteError>() {
        Some(quinn::WriteError::ConnectionLost(reason)) => Some(reason.clone()),
        _ => None,
    }
}

fn termination(reason: quinn::ConnectionError) -> io::Result<()> {
    match reason {
        quinn::ConnectionError::LocallyClosed => Ok(()),
        quinn::ConnectionError::ApplicationClosed(close) if close.error_code == SHUTDOWN.into() => {
            Ok(())
        }
        error => Err(error.into()),
    }
}

async fn reader(
    mut recv: impl tokio::io::AsyncRead + Unpin,
    incoming: mpsc::Sender<WireMessage>,
) -> io::Result<()> {
    loop {
        let payload =
            framing::read_frame_with_deadline(&mut recv, MAX_CONTROL_PAYLOAD, Some(FRAME_TIMEOUT))
                .await?
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "control stream ended")
                })?;
        let wire = protocol::decode(&payload)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if matches!(wire, WireMessage::Hello { .. }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected Hello after establishment",
            ));
        }
        incoming.try_send(wire).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => io::Error::other("incoming control queue full"),
            mpsc::error::TrySendError::Closed(_) => io::Error::from(io::ErrorKind::BrokenPipe),
        })?;
    }
}

async fn writer(
    mut send: impl tokio::io::AsyncWrite + Unpin,
    mut outgoing: mpsc::Receiver<WriteRequest>,
) -> io::Result<()> {
    while let Some(WriteRequest { message, written }) = outgoing.recv().await {
        let payload = protocol::encode(&message).map_err(io::Error::other)?;
        let reveal;
        let payload = if matches!(message, WireMessage::PairingReveal(_)) {
            reveal = Zeroizing::new(payload);
            &*reveal
        } else {
            &payload
        };
        tokio::time::timeout(
            FRAME_TIMEOUT,
            framing::write_frame(&mut send, payload, MAX_CONTROL_PAYLOAD),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control frame write timed out"))??;
        if let Some(written) = written {
            let _ = written.send(());
        }
    }
    Ok(())
}

async fn exchange(
    connection: &quinn::Connection,
) -> io::Result<(quinn::SendStream, quinn::RecvStream)> {
    let streams = match connection.side() {
        quinn::Side::Client => {
            let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
            // Opening alone does not make the stream visible to the acceptor.
            send_hello(&mut send).await?;
            receive_hello(&mut recv).await?;
            (send, recv)
        }
        quinn::Side::Server => {
            let (mut send, mut recv) = connection.accept_bi().await.map_err(io::Error::other)?;
            receive_hello(&mut recv).await?;
            send_hello(&mut send).await?;
            (send, recv)
        }
    };
    Ok(streams)
}

async fn send_hello(send: &mut quinn::SendStream) -> io::Result<()> {
    let payload = protocol::encode(&WireMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
    })
    .map_err(io::Error::other)?;
    framing::write_frame(send, &payload, MAX_CONTROL_PAYLOAD).await
}

async fn receive_hello(recv: &mut quinn::RecvStream) -> io::Result<()> {
    let payload = framing::read_frame(recv, MAX_CONTROL_PAYLOAD)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing Hello"))?;
    match protocol::decode(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
    {
        WireMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        } => Ok(()),
        WireMessage::Hello { protocol_version } => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported protocol version {protocol_version}"),
        )),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "expected Hello")),
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[path = "lifecycle.rs"]
    mod lifecycle;
    use super::*;
    use crate::transport::{PEER_REVOKED, TRUST_FAILED};
    use crate::{
        Identity, Storage, TrustStore,
        transport::endpoint::authorization_tests::{pair, setup},
    };
    use tokio::{io::AsyncWriteExt, time::timeout};

    impl ConfirmedPairing {
        async fn persist(
            self,
            wait_limit: Duration,
            operation: impl FnOnce() -> io::Result<()> + Send + 'static,
        ) -> io::Result<PairedConnection> {
            let started = Instant::now();
            let (_, validate) = self.workers();
            self.coordinate(
                started + wait_limit,
                started + PAIRING_COMPLETION_TIMEOUT,
                operation,
                validate,
            )
            .await
        }
    }

    const LIMIT: Duration = Duration::from_secs(5);
    const BLOCKED: Duration = Duration::from_millis(100);

    async fn peers(trust: (PeerTrust, PeerTrust)) -> (EvaluatedConnection, EvaluatedConnection) {
        let fixture = setup();
        evaluate_peers(trust, &fixture).await
    }

    async fn evaluate_peers(
        trust: (PeerTrust, PeerTrust),
        fixture: &(
            tempfile::TempDir,
            Storage,
            Identity,
            super::super::Endpoint,
            super::super::Endpoint,
        ),
    ) -> (EvaluatedConnection, EvaluatedConnection) {
        let (dir, storage, server, client, listener) = fixture;
        let other = Storage::open(dir.path().join("server")).unwrap();
        let identity = Identity::load_or_create(storage).unwrap();
        if trust.0 == PeerTrust::Trusted {
            TrustStore::open(storage)
                .unwrap()
                .trust(server.public_key())
                .unwrap();
        }
        if trust.1 == PeerTrust::Trusted {
            TrustStore::open(&other)
                .unwrap()
                .trust(identity.public_key())
                .unwrap();
        }
        let (out, incoming) = pair(client, listener).await;
        let a = out.evaluate(storage).await.unwrap();
        let b = incoming.evaluate(&other).await.unwrap();
        assert_eq!(a.peer_key(), server.ed25519().unwrap().public.0);
        assert_eq!(b.peer_key(), identity.ed25519().unwrap().public.0);
        (a, b)
    }

    async fn established() -> (ControlConnection, ControlConnection) {
        let (a, b) = peers((PeerTrust::Trusted, PeerTrust::Unknown)).await;
        let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
        (a.unwrap(), b.unwrap())
    }

    async fn raw_peer() -> (
        ControlConnection,
        quinn::SendStream,
        quinn::RecvStream,
        EvaluatedConnection,
    ) {
        let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
        let (local, streams) =
            tokio::join!(a.establish_control(), exchange(b.connection.connection()));
        let (send, recv) = streams.unwrap();
        (local.unwrap(), send, recv, b)
    }

    #[test]
    fn verification_vectors() {
        for (candidate, expected) in [
            (0u32, b"000000"),
            (42, b"000042"),
            (999_999, b"999999"),
            (4_293_999_999, b"999999"),
            (0x01020304, b"909060"),
        ] {
            let mut output = [0; 32];
            output[..4].copy_from_slice(&candidate.to_be_bytes());
            assert_eq!(&*verification_code(&output).unwrap(), expected);
        }
    }

    #[test]
    fn verification_rejection_sampling() {
        let mut output = [255; 32];
        output[..4].copy_from_slice(&4_294_000_000u32.to_be_bytes());
        assert!(verification_code(&output).is_err());
        output[28..].copy_from_slice(&7u32.to_be_bytes());
        assert_eq!(&*verification_code(&output).unwrap(), b"000007");
        output[8..12].copy_from_slice(&123u32.to_be_bytes());
        assert_eq!(&*verification_code(&output).unwrap(), b"000123");
    }

    #[test]
    fn commitment_vector() {
        let keys = std::array::from_fn(|i| i as u8);
        let binding = std::array::from_fn(|i| 64 + i as u8);
        let nonce = std::array::from_fn(|i| 96 + i as u8);
        let digest = commitment(0, &keys, &binding, &nonce);
        assert_eq!(
            digest,
            [
                0x92, 0x96, 0xda, 0x1c, 0x6e, 0xbf, 0x44, 0x87, 0x8d, 0x70, 0x4d, 0x3d, 0x44, 0xa9,
                0xba, 0x55, 0xbc, 0x21, 0xc4, 0x0f, 0x6c, 0xd4, 0xe3, 0x26, 0xbe, 0x4f, 0x68, 0x4b,
                0x51, 0x16, 0x5f, 0x6c
            ]
        );
        assert_ne!(digest, commitment(1, &keys, &binding, &nonce));
        for index in [0, 32] {
            let mut changed = keys;
            changed[index] ^= 1;
            assert_ne!(digest, commitment(0, &changed, &binding, &nonce));
        }
        assert_ne!(digest, commitment(0, &keys, &[0; 32], &nonce));
        assert_ne!(digest, commitment(0, &keys, &binding, &[0; 32]));
    }

    #[tokio::test]
    async fn pairing_sessions() {
        timeout(LIMIT, async {
            let fixture = setup();
            let mut previous = None;
            for trust in [
                (PeerTrust::Unknown, PeerTrust::Unknown),
                (PeerTrust::Trusted, PeerTrust::Unknown),
                (PeerTrust::Trusted, PeerTrust::Trusted),
            ] {
                let (a, b) = evaluate_peers(trust, &fixture).await;
                let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
                let (a, b) = tokio::join!(a.unwrap().exchange_trust(), b.unwrap().exchange_trust());
                let (a, b) = (a.unwrap(), b.unwrap());
                let remote = b.control.owner.0.connection.connection().clone();
                if !a.pairing_required() {
                    let coordinator = PairingCoordinator::new();
                    assert_eq!(
                        a.authorize_pairing(&coordinator, approve())
                            .await
                            .err()
                            .unwrap()
                            .kind(),
                        io::ErrorKind::InvalidInput
                    );
                    assert!(coordinator.acquire().is_ok());
                    closed(&remote).await;
                    continue;
                }
                let local = PairingCoordinator::new();
                let peer = PairingCoordinator::new();
                let (a, b) = tokio::join!(
                    a.authorize_pairing(&local, approve()),
                    b.authorize_pairing(&peer, approve())
                );
                let (a, b) = (a.unwrap(), b.unwrap());
                let (a, b) = tokio::join!(a.exchange_pairing_nonces(), b.exchange_pairing_nonces());
                let (a, b) = (a.unwrap(), b.unwrap());
                assert!(a._binding == b._binding && a._nonces == b._nonces);
                assert!(previous != Some(a._binding.clone()));
                previous = Some(a._binding.clone());
                if trust.0 == PeerTrust::Unknown {
                    drop(a);
                    closed(&remote).await;
                } else {
                    assert_eq!(SAS_LABEL, b"ClipboardSync pairing sas v1");
                    let mut expected = Zeroizing::new([0; 128]);
                    expected[..32].copy_from_slice(&b._exchange.control.owner.0.connection.local);
                    expected[32..64].copy_from_slice(&a._exchange.control.owner.0.connection.local);
                    expected[64..96].copy_from_slice(&*a._nonces[0]);
                    expected[96..].copy_from_slice(&*a._nonces[1]);
                    assert!(a.sas_context() == expected && b.sas_context() == expected);
                    let mut output = Zeroizing::new([0; 32]);
                    remote
                        .export_keying_material(
                            &mut *output,
                            b"ClipboardSync pairing sas v1",
                            &*expected,
                        )
                        .unwrap();
                    let a = a.derive_verification().unwrap();
                    let b = b.derive_verification().unwrap();
                    assert!(a.code == b.code && b.code == verification_code(&output).unwrap());
                    assert!(a.display_code().is_none());
                    let display = b.display_code().unwrap();
                    assert!(display.len() == 7 && display.as_bytes()[3] == b' ');
                    assert!(
                        display.as_bytes()[..3] == b.code[..3]
                            && display.as_bytes()[4..] == b.code[3..]
                    );
                    let (a, b) = tokio::join!(
                        a.confirm(submit(display)),
                        b.confirm(async { PairingDecision::Approve })
                    );
                    let b = b.unwrap();
                    drop(a.unwrap());
                    closed(&remote).await;
                    drop(b);
                }
                closed(&remote).await;
                let other = Storage::open(fixture.0.path().join("server")).unwrap();
                let identity = Identity::load_or_create(&fixture.1).unwrap();
                assert_eq!(
                    TrustStore::open(&other)
                        .unwrap()
                        .status(identity.public_key())
                        .unwrap(),
                    crate::TrustStatus::Unknown
                );
                assert_eq!(
                    TrustStore::open(&fixture.1)
                        .unwrap()
                        .status(fixture.2.public_key())
                        .unwrap()
                        == crate::TrustStatus::Trusted,
                    trust.0 == PeerTrust::Trusted
                );
            }
        })
        .await
        .unwrap();
    }

    async fn approve() -> PairingAuthorization {
        PairingAuthorization::Authorize
    }

    async fn exchanges() -> (TrustExchange, TrustExchange) {
        let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
        let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
        let (a, b) = tokio::join!(a.unwrap().exchange_trust(), b.unwrap().exchange_trust());
        (a.unwrap(), b.unwrap())
    }

    async fn verifications() -> (PairingVerification, PairingVerification) {
        verify_exchanges(exchanges().await).await
    }

    async fn verify_exchanges(
        exchanges: (TrustExchange, TrustExchange),
    ) -> (PairingVerification, PairingVerification) {
        verify_with(
            exchanges,
            &PairingCoordinator::new(),
            &PairingCoordinator::new(),
        )
        .await
    }

    async fn verify_with(
        (a, b): (TrustExchange, TrustExchange),
        local: &PairingCoordinator,
        peer: &PairingCoordinator,
    ) -> (PairingVerification, PairingVerification) {
        let (a, b) = tokio::join!(
            a.authorize_pairing(local, approve()),
            b.authorize_pairing(peer, approve())
        );
        let (a, b) = tokio::join!(
            a.unwrap().exchange_pairing_nonces(),
            b.unwrap().exchange_pairing_nonces()
        );
        (
            a.unwrap().derive_verification().unwrap(),
            b.unwrap().derive_verification().unwrap(),
        )
    }

    async fn submit(input: String) -> PairingDecision {
        PairingDecision::SubmitCode(Zeroizing::new(input))
    }

    async fn persistence_pair(
        fixture: &(
            tempfile::TempDir,
            Storage,
            Identity,
            super::super::Endpoint,
            super::super::Endpoint,
        ),
    ) -> (ConfirmedPairing, ConfirmedPairing) {
        let (a, b) = evaluate_peers((PeerTrust::Unknown, PeerTrust::Unknown), fixture).await;
        let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
        let (a, b) = tokio::join!(a.unwrap().exchange_trust(), b.unwrap().exchange_trust());
        let (a, b) = verify_exchanges((a.unwrap(), b.unwrap())).await;
        let display = b.display_code().unwrap();
        let (a, b) = tokio::join!(
            a.confirm(submit(display)),
            b.confirm(async { PairingDecision::Approve })
        );
        (a.unwrap(), b.unwrap())
    }

    #[tokio::test]
    async fn persistence_mutual_and_idempotent() {
        for trusted in [false, true] {
            let fixture = setup();
            let local = Identity::load_or_create(&fixture.1).unwrap();
            let remote = Storage::open(fixture.0.path().join("server")).unwrap();
            let (a, b) = timeout(LIMIT, persistence_pair(&fixture)).await.unwrap();
            if trusted {
                TrustStore::open(&fixture.1)
                    .unwrap()
                    .trust(fixture.2.public_key())
                    .unwrap();
                TrustStore::open(&remote)
                    .unwrap()
                    .trust(local.public_key())
                    .unwrap();
            }
            let coordinator = a._permit.coordinator();
            let other = b._permit.coordinator();
            let (persisted, peer) = tokio::join!(a.persist_trust(), b.persist_trust());
            let mut persisted = persisted.unwrap();
            let peer = peer.unwrap();
            let next = coordinator.acquire().unwrap();
            let other_next = other.acquire().unwrap();
            peer._control
                .send(ControlMessage::Ping { request_id: 7 })
                .await
                .unwrap();
            assert!(matches!(
                timeout(LIMIT, persisted._control.incoming.recv())
                    .await
                    .unwrap(),
                Some(WireMessage::Ping { request_id: 7 })
            ));
            assert!(coordinator.occupied());
            let store = TrustStore::open(&fixture.1).unwrap();
            assert_eq!(
                store.status(fixture.2.public_key()).unwrap(),
                crate::TrustStatus::Trusted
            );
            assert_eq!(
                store.status(local.public_key()).unwrap(),
                crate::TrustStatus::Unknown
            );
            assert_eq!(
                TrustStore::open(&remote)
                    .unwrap()
                    .status(local.public_key())
                    .unwrap(),
                crate::TrustStatus::Trusted
            );
            drop(persisted);
            assert!(coordinator.occupied());
            assert!(other.occupied());
            drop((next, other_next));
            timeout(LIMIT, closed(peer._control.owner.0.connection.connection()))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn persistence_either_endpoint_can_finish_first() {
        timeout(LIMIT, async {
            for server_first in [false, true] {
                let fixture = setup();
                let (a, b) = persistence_pair(&fixture).await;
                let (first, mut second) = if server_first { (b, a) } else { (a, b) };
                let coordinator = first._permit.coordinator();
                let task = tokio::spawn(first.persist_trust());
                let result = second._control.recv_wire().await.unwrap();
                assert_eq!(
                    result,
                    Some(WireMessage::PairingPersistence(PersistenceResult::Success))
                );
                assert!(coordinator.occupied());
                second._control.pending = Some(PersistenceResult::Success);
                let paired = second.persist_trust().await.unwrap();
                let other = task.await.unwrap().unwrap();
                assert!(coordinator.acquire().is_ok());
                drop((paired, other));
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_rejects_changes() {
        for change in 0..4 {
            let fixture = setup();
            let (a, b) = timeout(LIMIT, persistence_pair(&fixture)).await.unwrap();
            let coordinator = a._permit.coordinator();
            let root = fixture.1.root();
            match change {
                0 => {
                    TrustStore::open(&fixture.1)
                        .unwrap()
                        .revoke(fixture.2.public_key())
                        .unwrap();
                }
                1 => std::fs::write(root.join("trusted_keys"), "invalid").unwrap(),
                2 => std::fs::remove_file(root.join("identity")).unwrap(),
                _ => {
                    std::fs::rename(
                        fixture.0.path().join("server/identity"),
                        root.join("identity"),
                    )
                    .unwrap();
                }
            }
            let mut b = b;
            let error = a.persist_trust().await.err().unwrap();
            assert_eq!(
                b._control.recv_wire().await.unwrap(),
                Some(WireMessage::PairingPersistence(PersistenceResult::Failure))
            );
            assert!(coordinator.cooling_down());
            timeout(LIMIT, closed(b._control.owner.0.connection.connection()))
                .await
                .unwrap();
            if change == 3 {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(
                    TrustStore::open(&fixture.1)
                        .unwrap()
                        .status(fixture.2.public_key())
                        .unwrap(),
                    crate::TrustStatus::Unknown
                );
            }
            if change == 0 {
                assert!(matches!(
                    error.get_ref().unwrap().downcast_ref::<crate::TrustError>(),
                    Some(crate::TrustError::Revoked)
                ));
                assert_eq!(
                    TrustStore::open(&fixture.1)
                        .unwrap()
                        .status(fixture.2.public_key())
                        .unwrap(),
                    crate::TrustStatus::Revoked
                );
            }
        }
    }

    async fn send_persistence(peer: &ConfirmedPairing, result: PersistenceResult) {
        write_result(
            &peer._control.outgoing,
            WireMessage::PairingPersistence(result),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_remote_failure_holds_mutation_permit() {
        timeout(LIMIT, async {
            let fixture = setup();
            let (a, b) = persistence_pair(&fixture).await;
            let coordinator = a._permit.coordinator();
            let (persist, _) = a.workers();
            let (started, ready) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let task = tokio::spawn(a.persist(LIMIT, move || {
                started.send(()).unwrap();
                wait.blocking_recv().unwrap();
                persist()
            }));
            ready.await.unwrap();
            send_persistence(&b, PersistenceResult::Failure).await;
            assert_eq!(
                task.await.unwrap().err().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
            closed(b._control.owner.0.connection.connection()).await;
            assert!(coordinator.occupied());
            assert!(coordinator.acquire().is_err());
            release.send(()).unwrap();
            while coordinator.occupied() {
                tokio::task::yield_now().await;
            }
            assert!(coordinator.cooling_down());
            assert_eq!(
                TrustStore::open(&fixture.1)
                    .unwrap()
                    .status(fixture.2.public_key())
                    .unwrap(),
                crate::TrustStatus::Trusted
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_rejects_unexpected_and_duplicate_results() {
        timeout(LIMIT, async {
            for duplicate in [false, true] {
                let fixture = setup();
                let (a, b) = persistence_pair(&fixture).await;
                let coordinator = a._permit.coordinator();
                let (release, wait) = oneshot::channel::<()>();
                let task = tokio::spawn(a.persist(LIMIT, move || {
                    let _ = wait.blocking_recv();
                    Ok(())
                }));
                if duplicate {
                    send_persistence(&b, PersistenceResult::Success).await;
                    send_persistence(&b, PersistenceResult::Success).await;
                } else {
                    b._control
                        .send(ControlMessage::Ping { request_id: 1 })
                        .await
                        .unwrap();
                }
                assert_eq!(
                    task.await.unwrap().err().unwrap().kind(),
                    io::ErrorKind::InvalidData
                );
                drop(release);
                while coordinator.occupied() {
                    tokio::task::yield_now().await;
                }
                assert!(coordinator.cooling_down());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_waits_for_write_and_preserves_next_frame() {
        timeout(LIMIT, async {
            let fixture = setup();
            let (mut a, _b) = persistence_pair(&fixture).await;
            let coordinator = a._permit.coordinator();
            let (outgoing, mut writes) = mpsc::channel(1);
            let _keep_writer = std::mem::replace(&mut a._control.outgoing, outgoing);
            let (reads, incoming) = mpsc::channel(1);
            let _keep_reader = std::mem::replace(&mut a._control.incoming, incoming);
            let (persist, _) = a.workers();
            let (release, wait) = oneshot::channel();
            let mut task = Box::pin(a.persist(LIMIT, move || {
                wait.blocking_recv().unwrap();
                persist()
            }));
            reads
                .try_send(WireMessage::PairingPersistence(PersistenceResult::Success))
                .unwrap();
            tokio::select! {
                biased;
                _ = &mut task => panic!("completed before persistence"),
                _ = std::future::ready(()) => {}
            }
            assert!(writes.try_recv().is_err());
            release.send(()).unwrap();
            let request = tokio::select! {
                _ = &mut task => panic!("completed before writing"),
                request = writes.recv() => request.unwrap(),
            };
            assert_eq!(
                request.message,
                WireMessage::PairingPersistence(PersistenceResult::Success)
            );
            tokio::select! {
                biased;
                _ = &mut task => panic!("completed before write acknowledgement"),
                _ = std::future::ready(()) => {}
            }
            assert!(coordinator.occupied());
            request.written.unwrap().send(()).unwrap();
            let mut paired = task.await.unwrap();
            reads.try_send(WireMessage::Ping { request_id: 7 }).unwrap();
            assert_eq!(
                paired._control.recv_wire().await.unwrap(),
                Some(WireMessage::Ping { request_id: 7 })
            );
            assert!(coordinator.acquire().is_ok());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_rejects_traffic_while_write_or_validation_pending() {
        timeout(LIMIT, async {
            for validating in [false, true] {
                for message in [
                    WireMessage::PairingPersistence(PersistenceResult::Success),
                    WireMessage::PairingPersistence(PersistenceResult::Failure),
                    WireMessage::PairingConfirmation(true),
                    WireMessage::PairingAuthorization(true),
                    WireMessage::Ping { request_id: 7 },
                ] {
                    let fixture = setup();
                    let (mut a, _b) = persistence_pair(&fixture).await;
                    let coordinator = a._permit.coordinator();
                    let connection = a._control.owner.0.connection.connection().clone();
                    let (outgoing, mut writes) = mpsc::channel(1);
                    let _keep_writer = std::mem::replace(&mut a._control.outgoing, outgoing);
                    let (reads, incoming) = mpsc::channel(2);
                    let _keep_reader = std::mem::replace(&mut a._control.incoming, incoming);
                    let (persist, validate) = a.workers();
                    let (started, ready) = oneshot::channel();
                    let (release, wait) = oneshot::channel();
                    let (finished, done) = oneshot::channel();
                    let now = Instant::now();
                    let task =
                        tokio::spawn(a.coordinate(now + LIMIT, now + LIMIT, persist, move || {
                            started.send(()).unwrap();
                            wait.blocking_recv().unwrap();
                            let result = validate();
                            finished.send(()).unwrap();
                            result
                        }));
                    let request = writes.recv().await.unwrap();
                    assert_eq!(
                        request.message,
                        WireMessage::PairingPersistence(PersistenceResult::Success)
                    );
                    reads
                        .try_send(WireMessage::PairingPersistence(PersistenceResult::Success))
                        .unwrap();
                    if validating {
                        request.written.unwrap().send(()).unwrap();
                        ready.await.unwrap();
                    }
                    assert!(coordinator.occupied());
                    reads.try_send(message).unwrap();
                    assert_eq!(
                        task.await.unwrap().err().unwrap().kind(),
                        io::ErrorKind::InvalidData
                    );
                    assert!(connection.close_reason().is_some());
                    assert!(coordinator.cooling_down());
                    if validating {
                        release.send(()).unwrap();
                        done.await.unwrap();
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_failed_reporting_preserves_storage_error() {
        timeout(LIMIT, async {
            let fixture = setup();
            let (mut a, _b) = persistence_pair(&fixture).await;
            let coordinator = a._permit.coordinator();
            let (outgoing, mut writes) = mpsc::channel(1);
            let _keep_writer = std::mem::replace(&mut a._control.outgoing, outgoing);
            TrustStore::open(&fixture.1)
                .unwrap()
                .revoke(fixture.2.public_key())
                .unwrap();
            let task = tokio::spawn(a.persist_trust());
            let request = writes.recv().await.unwrap();
            assert_eq!(
                request.message,
                WireMessage::PairingPersistence(PersistenceResult::Failure)
            );
            assert!(coordinator.occupied());
            drop(request);
            let error = task.await.unwrap().err().unwrap();
            assert!(matches!(
                error.get_ref().unwrap().downcast_ref::<crate::TrustError>(),
                Some(crate::TrustError::Revoked)
            ));
            assert!(coordinator.cooling_down());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_final_validation_rejects_changes() {
        timeout(LIMIT, async {
            for change in 0..5 {
                let fixture = setup();
                let (a, mut b) = persistence_pair(&fixture).await;
                let coordinator = a._permit.coordinator();
                let task = tokio::spawn(a.persist_trust());
                assert_eq!(
                    b._control.recv_wire().await.unwrap(),
                    Some(WireMessage::PairingPersistence(PersistenceResult::Success))
                );
                assert!(coordinator.occupied());
                let root = fixture.1.root();
                match change {
                    0 => {
                        TrustStore::open(&fixture.1)
                            .unwrap()
                            .revoke(fixture.2.public_key())
                            .unwrap();
                    }
                    1 => std::fs::remove_file(root.join("trusted_keys")).unwrap(),
                    2 => std::fs::rename(
                        fixture.0.path().join("server/identity"),
                        root.join("identity"),
                    )
                    .unwrap(),
                    3 => std::fs::write(root.join("trusted_keys"), "invalid").unwrap(),
                    _ => std::fs::remove_file(root.join("identity")).unwrap(),
                }
                send_persistence(&b, PersistenceResult::Success).await;
                assert!(task.await.unwrap().is_err());
                assert!(coordinator.cooling_down());
                closed(b._control.owner.0.connection.connection()).await;
                assert!(b._control.incoming.try_recv().is_err());
                if change == 1 {
                    assert!(!root.join("trusted_keys").exists());
                }
                if change == 0 {
                    assert_eq!(
                        TrustStore::open(&fixture.1)
                            .unwrap()
                            .status(fixture.2.public_key())
                            .unwrap(),
                        crate::TrustStatus::Revoked
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_exchange_and_validation_interruption() {
        timeout(LIMIT, async {
            for validating in [false, true] {
                for action in 0..3 {
                    let fixture = setup();
                    let (a, mut b) = persistence_pair(&fixture).await;
                    let coordinator = a._permit.coordinator();
                    let connection = a._control.owner.0.connection.connection().clone();
                    let (persist, validate) = a.workers();
                    let (started, ready) = oneshot::channel();
                    let (release, wait) = oneshot::channel();
                    let now = Instant::now();
                    let deadline = now
                        + if action == 0 {
                            Duration::from_millis(250)
                        } else {
                            LIMIT
                        };
                    let task =
                        tokio::spawn(a.coordinate(now + LIMIT, deadline, persist, move || {
                            started.send(()).unwrap();
                            wait.blocking_recv().unwrap();
                            validate()
                        }));
                    assert_eq!(
                        b._control.recv_wire().await.unwrap(),
                        Some(WireMessage::PairingPersistence(PersistenceResult::Success))
                    );
                    if validating {
                        send_persistence(&b, PersistenceResult::Success).await;
                        ready.await.unwrap();
                    }
                    assert!(coordinator.occupied());
                    match action {
                        0 => assert_eq!(
                            task.await.unwrap().err().unwrap().kind(),
                            io::ErrorKind::TimedOut
                        ),
                        1 => {
                            task.abort();
                            assert!(task.await.err().unwrap().is_cancelled());
                        }
                        _ => {
                            drop(b);
                            assert!(task.await.unwrap().is_err());
                        }
                    }
                    assert!(connection.close_reason().is_some());
                    assert!(coordinator.cooling_down());
                    if validating {
                        release.send(()).unwrap();
                    }
                    assert_eq!(
                        TrustStore::open(&fixture.1)
                            .unwrap()
                            .status(fixture.2.public_key())
                            .unwrap(),
                        crate::TrustStatus::Trusted
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_stalled_writes_are_bounded() {
        timeout(LIMIT, async {
            for failure in [false, true] {
                let fixture = setup();
                let (mut a, b) = persistence_pair(&fixture).await;
                let coordinator = a._permit.coordinator();
                let (outgoing, mut writes) = mpsc::channel(1);
                let _keep_writer = std::mem::replace(&mut a._control.outgoing, outgoing);
                let (persist, validate) = a.workers();
                let start = Instant::now();
                let deadline = start
                    + if failure {
                        LIMIT
                    } else {
                        Duration::from_millis(250)
                    };
                let task = tokio::spawn(a.coordinate(
                    start + LIMIT,
                    deadline,
                    move || {
                        if failure {
                            Err(io::Error::other("local error"))
                        } else {
                            persist()
                        }
                    },
                    validate,
                ));
                let request = writes.recv().await.unwrap();
                assert_eq!(
                    request.message,
                    WireMessage::PairingPersistence(if failure {
                        PersistenceResult::Failure
                    } else {
                        PersistenceResult::Success
                    })
                );
                if !failure {
                    send_persistence(&b, PersistenceResult::Success).await;
                }
                assert!(coordinator.occupied());
                let error = task.await.unwrap().err().unwrap();
                if failure {
                    assert_eq!(error.to_string(), "local error");
                    assert!(start.elapsed() < Duration::from_secs(2));
                } else {
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                }
                assert!(coordinator.cooling_down());
                assert!(request.written.unwrap().send(()).is_err());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn persistence_expired_success_retains_trust() {
        let fixture = setup();
        let (a, b) = timeout(LIMIT, persistence_pair(&fixture)).await.unwrap();
        let coordinator = a._permit.coordinator();
        let storage = fixture.1.clone();
        let key = fixture.2.public_key().clone();
        let (done, finished) = oneshot::channel();
        let error = a
            .persist(Duration::ZERO, move || {
                TrustStore::open(&storage).unwrap().trust(&key).unwrap();
                done.send(()).unwrap();
                Ok(())
            })
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        timeout(LIMIT, finished).await.unwrap().unwrap();
        timeout(LIMIT, closed(b._control.owner.0.connection.connection()))
            .await
            .unwrap();
        assert_eq!(
            TrustStore::open(&fixture.1)
                .unwrap()
                .status(fixture.2.public_key())
                .unwrap(),
            crate::TrustStatus::Trusted
        );
        timeout(LIMIT, async {
            while coordinator.occupied() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(coordinator.cooling_down());
    }

    #[tokio::test]
    async fn persistence_timeout_and_disconnect_hold_slot() {
        for disconnect in [false, true] {
            let fixture = setup();
            let (a, b) = timeout(LIMIT, persistence_pair(&fixture)).await.unwrap();
            let coordinator = a._permit.coordinator();
            let connection = a._control.owner.0.connection.connection().clone();
            let (started, ready) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let deadline = if disconnect {
                LIMIT
            } else {
                Duration::from_millis(100)
            };
            let task = tokio::spawn(a.persist(deadline, move || {
                started.send(()).unwrap();
                if wait.blocking_recv().is_err() {
                    return Ok(());
                }
                Ok(())
            }));
            timeout(LIMIT, ready).await.unwrap().unwrap();
            if disconnect {
                drop(b);
            }
            let error = timeout(LIMIT, task).await.unwrap().unwrap().err().unwrap();
            if !disconnect {
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            }
            assert!(connection.close_reason().is_some());
            assert!(coordinator.occupied());
            release.send(()).unwrap();
            timeout(LIMIT, async {
                while coordinator.occupied() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            assert!(coordinator.cooling_down());
        }
    }

    #[tokio::test]
    async fn persistence_cancel_and_panic() {
        for panic in [true, false] {
            let fixture = setup();
            let (a, b) = timeout(LIMIT, persistence_pair(&fixture)).await.unwrap();
            let coordinator = a._permit.coordinator();
            let connection = a._control.owner.0.connection.connection().clone();
            let (started, ready) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let storage = fixture.1.clone();
            let key = fixture.2.public_key().clone();
            let task = tokio::spawn(a.persist(PERSISTENCE_TIMEOUT, move || {
                started.send(()).unwrap();
                if wait.blocking_recv().is_err() {
                    return Ok(());
                }
                assert!(!panic, "worker panic");
                TrustStore::open(&storage).unwrap().trust(&key).unwrap();
                Ok(())
            }));
            timeout(LIMIT, ready).await.unwrap().unwrap();
            assert!(coordinator.occupied());
            if !panic {
                task.abort();
                assert!(task.await.err().unwrap().is_cancelled());
                assert!(connection.close_reason().is_some());
                assert!(coordinator.occupied());
                assert_eq!(
                    coordinator.acquire().err().unwrap().kind(),
                    io::ErrorKind::WouldBlock
                );
                // Finish transport cleanup before controlling the coordinator clock.
                timeout(LIMIT, closed(b._control.owner.0.connection.connection()))
                    .await
                    .unwrap();
                drop(b);
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(30)).await;
                assert!(coordinator.occupied());
                assert!(coordinator.acquire().is_err());
                release.send(()).unwrap();
                // Keep virtual time fixed while the real blocking worker exits.
                let limit = std::time::Instant::now() + LIMIT;
                while coordinator.occupied() {
                    assert!(std::time::Instant::now() < limit);
                    tokio::task::yield_now().await;
                }
                assert!(coordinator.cooling_down());
                tokio::time::advance(Duration::from_secs(10) - Duration::from_millis(1)).await;
                assert!(coordinator.acquire().is_err());
                tokio::time::advance(Duration::from_millis(1)).await;
                assert!(coordinator.acquire().is_ok());
                assert_eq!(
                    TrustStore::open(&fixture.1)
                        .unwrap()
                        .status(fixture.2.public_key())
                        .unwrap(),
                    crate::TrustStatus::Trusted
                );
            } else {
                release.send(()).unwrap();
                let error = timeout(LIMIT, task).await.unwrap().unwrap().err().unwrap();
                assert!(
                    error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<tokio::task::JoinError>()
                        .unwrap()
                        .is_panic()
                );
                assert!(coordinator.cooling_down());
                timeout(LIMIT, closed(b._control.owner.0.connection.connection()))
                    .await
                    .unwrap();
            }
        }
    }

    #[test]
    fn confirmation_formats() {
        for input in ["001234", "001 234"] {
            assert!(*normalize_verification_code(input).unwrap() == *b"001234");
        }
        for input in [
            " 001234",
            "001234 ",
            "001-234",
            "001  234",
            "001\t234",
            "１２３４５６",
            "١٢٣",
            "12345",
            "1234567",
            "12 3456",
            "123abc",
        ] {
            assert!(normalize_verification_code(input).is_none());
        }
    }

    #[tokio::test]
    async fn confirmation_preserves_queued_frames_at_stage_boundary() {
        timeout(LIMIT, async {
            let (client, listener) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (outgoing, mut writes) = mpsc::channel(OUTGOING_CAPACITY);
            let (reads, incoming) = mpsc::channel(INCOMING_CAPACITY);
            let verification = PairingVerification {
                control: ControlConnection {
                    owner: ControlOwner(listener),
                    outgoing,
                    incoming,
                    task: None,
                    pending: None,
                },
                code: Zeroizing::new(*b"001234"),
                deadline: Instant::now() + Duration::from_secs(120),
                permit: PairingCoordinator::new().acquire().unwrap(),
            };
            let approval = WireMessage::PairingConfirmation(true);
            reads
                .try_send(WireMessage::PairingConfirmation(true))
                .unwrap();
            let mut pending = Box::pin(verification.confirm(async { PairingDecision::Approve }));
            tokio::select! {
                biased;
                _ = &mut pending => panic!("completed before write acknowledgement"),
                _ = std::future::ready(()) => {}
            }
            // The first poll consumed peer approval and stalled on the write.
            let request = writes.try_recv().unwrap();
            assert_eq!(request.message, approval);
            reads
                .try_send(WireMessage::PairingPersistence(PersistenceResult::Success))
                .unwrap();
            tokio::select! {
                biased;
                _ = &mut pending => panic!("completed before confirmation write"),
                _ = std::future::ready(()) => {}
            }
            let next = WireMessage::Ping { request_id: 1 };
            reads.try_send(WireMessage::Ping { request_id: 1 }).unwrap();
            reads
                .try_send(WireMessage::PairingConfirmation(true))
                .unwrap();
            request.written.unwrap().send(()).unwrap();

            let mut confirmed = pending.await.unwrap();
            assert_eq!(
                confirmed._control.recv_wire().await.unwrap(),
                Some(WireMessage::PairingPersistence(PersistenceResult::Success))
            );
            let incoming = &mut confirmed._control.incoming;
            assert_eq!(incoming.try_recv().unwrap(), next);
            assert_eq!(incoming.try_recv().unwrap(), approval);
            drop(confirmed);
            closed(client.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmation_early_persistence_requires_approval_and_written_frame() {
        timeout(LIMIT, async {
            for remote_approved in [false, true] {
                let (mut local, peer) = verifications().await;
                let coordinator = local.permit.coordinator();
                let (outgoing, mut writes) = mpsc::channel(1);
                let _keep_writer = std::mem::replace(&mut local.control.outgoing, outgoing);
                let (reads, incoming) = mpsc::channel(2);
                let _keep_reader = std::mem::replace(&mut local.control.incoming, incoming);
                if remote_approved {
                    reads
                        .try_send(WireMessage::PairingConfirmation(true))
                        .unwrap();
                }
                reads
                    .try_send(WireMessage::PairingPersistence(PersistenceResult::Success))
                    .unwrap();
                let mut task = Box::pin(local.confirm(submit(peer.display_code().unwrap())));
                tokio::select! {
                    biased;
                    result = &mut task => {
                        assert!(!remote_approved);
                        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
                    }
                    _ = std::future::ready(()) => {
                        assert!(remote_approved);
                        let request = writes.try_recv().unwrap();
                        assert_eq!(request.message, WireMessage::PairingConfirmation(true));
                        assert!(coordinator.occupied());
                        drop(request);
                        assert_eq!(task.await.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
                    }
                }
                assert!(coordinator.cooling_down());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmation_order_and_drop() {
        timeout(LIMIT, async {
            for listener_first in [true, false] {
                let (a, b) = verifications().await;
                let code = b.display_code().unwrap();
                let (first, second, initial, final_decision) = if listener_first {
                    (
                        b,
                        a,
                        PairingDecision::Approve,
                        submit(code.replace(' ', "")).await,
                    )
                } else {
                    (a, b, submit(code).await, PairingDecision::Approve)
                };
                let remote = first.control.owner.0.connection.connection().clone();
                let coordinator = second.permit.coordinator();
                let connection = second.control.owner.0.connection.connection().clone();
                let mut first = tokio::spawn(first.confirm(async { initial }));
                while second.control.incoming.is_empty() {
                    tokio::task::yield_now().await;
                }
                let (grant, decision) = oneshot::channel();
                let mut pending = Box::pin(second.confirm(async { decision.await.unwrap() }));
                tokio::select! {
                    biased;
                    _ = &mut pending => panic!("approval bypassed"),
                    _ = &mut first => panic!("premature frame"),
                    _ = std::future::ready(()) => {}
                }
                grant.send(final_decision).ok().unwrap();
                let second = pending.await.unwrap();
                let first = first.await.unwrap().unwrap();
                assert!(coordinator.occupied());
                drop(second);
                assert!(connection.close_reason().is_some());
                assert!(coordinator.cooling_down());
                closed(&remote).await;
                drop(first);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmation_rejections() {
        timeout(LIMIT, async {
            for case in 0..5 {
                let (a, b) = verifications().await;
                let mut code = b.display_code().unwrap();
                let (local, mut peer, decision) = match case {
                    0 => (a, b, PairingDecision::Approve),
                    1 => (b, a, submit(code).await),
                    2 => (a, b, submit("123-456".into()).await),
                    3 => {
                        let digit = if code.starts_with('0') { "1" } else { "0" };
                        code.replace_range(..1, digit);
                        (a, b, submit(code).await)
                    }
                    _ => (b, a, PairingDecision::Reject),
                };
                let coordinator = local.permit.coordinator();
                let (result, received) =
                    tokio::join!(local.confirm(async { decision }), peer.control.recv_wire());
                assert_eq!(
                    result.err().unwrap().kind(),
                    io::ErrorKind::PermissionDenied
                );
                assert_eq!(
                    received.unwrap(),
                    Some(WireMessage::PairingConfirmation(false))
                );
                assert!(coordinator.cooling_down());
                closed(peer.control.owner.0.connection.connection()).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmation_remote_failures() {
        timeout(LIMIT, async {
            for messages in [
                vec![WireMessage::PairingConfirmation(false)],
                vec![WireMessage::PairingPersistence(PersistenceResult::Success)],
                vec![
                    WireMessage::PairingConfirmation(true),
                    WireMessage::PairingPersistence(PersistenceResult::Success),
                ],
                vec![WireMessage::PairingAuthorization(true)],
                vec![WireMessage::Ping { request_id: 1 }],
                vec![
                    WireMessage::PairingConfirmation(true),
                    WireMessage::PairingConfirmation(true),
                ],
            ] {
                let (local, peer) = verifications().await;
                let rejected = messages[0] == WireMessage::PairingConfirmation(false);
                for message in messages {
                    peer.control
                        .enqueue(WriteRequest {
                            message,
                            written: None,
                        })
                        .await
                        .unwrap();
                }
                let coordinator = local.permit.coordinator();
                let error = local.confirm(std::future::pending()).await.err().unwrap();
                assert_eq!(
                    error.kind(),
                    if rejected {
                        io::ErrorKind::PermissionDenied
                    } else {
                        io::ErrorKind::InvalidData
                    }
                );
                assert!(coordinator.cooling_down());
                closed(peer.control.owner.0.connection.connection()).await;
            }
            let (local, peer) = verifications().await;
            drop(peer);
            assert!(local.confirm(std::future::pending()).await.is_err());
            let (local, peer) = verifications().await;
            let coordinator = local.permit.coordinator();
            let connection = local.control.owner.0.connection.connection().clone();
            let mut pending = Box::pin(local.confirm(std::future::pending()));
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(
                    pending.as_mut().poll(cx).is_pending()
                ))
                .await
            );
            drop(pending);
            assert!(connection.close_reason().is_some());
            assert!(coordinator.cooling_down());
            closed(peer.control.owner.0.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmation_deadline() {
        timeout(LIMIT, async {
            let (a, mut b) = verifications().await;
            b.deadline = Instant::now();
            assert!(b.display_code().is_none());
            assert_eq!(
                b.confirm(async { panic!("expired decision polled") })
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            closed(a.control.owner.0.connection.connection()).await;
            let (a, mut b) = verifications().await;
            tokio::time::pause();
            let remaining = Duration::from_millis(50);
            b.deadline = Instant::now() + remaining;
            let coordinator = b.permit.coordinator();
            let mut pending = Box::pin(b.confirm(std::future::pending()));
            tokio::select! {
                biased;
                _ = &mut pending => panic!("premature completion"),
                _ = std::future::ready(()) => {}
            }
            tokio::time::advance(remaining).await;
            let result = timeout(Duration::from_secs(1), pending).await;
            tokio::time::resume();
            let error = result.unwrap().err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(coordinator.cooling_down());
            closed(a.control.owner.0.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmation_interrupted_write() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, mut sink) = tokio::io::duplex(1);
            let (mut source, recv) = tokio::io::duplex(64);
            let local = PairingVerification {
                control: ControlConnection::start(ControlOwner(a), send, recv),
                code: Zeroizing::new(*b"001234"),
                deadline: Instant::now() + Duration::from_secs(120),
                permit: PairingCoordinator::new().acquire().unwrap(),
            };
            let coordinator = local.permit.coordinator();
            let task = tokio::spawn(local.confirm(submit("001 234".into())));
            tokio::io::AsyncReadExt::read_exact(&mut sink, &mut [0])
                .await
                .unwrap();
            framing::write_frame(&mut source, &[0x92, 8, 0x91, 0], MAX_CONTROL_PAYLOAD)
                .await
                .unwrap();
            assert_eq!(
                task.await.unwrap().err().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(coordinator.cooling_down());
            closed(b.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_exclusive_and_cancelled() {
        timeout(LIMIT, async {
            let coordinator = PairingCoordinator::new();
            let (local, mut peer) = exchanges().await;
            let connection = local.control.owner.0.connection.connection().clone();
            let mut pending = Box::pin(local.authorize_pairing(&coordinator, approve()));
            tokio::select! {
                biased;
                _ = &mut pending => panic!("missing peer approval"),
                frame = peer.control.recv_wire() => assert_eq!(frame.unwrap(), Some(WireMessage::PairingAuthorization(true))),
            }
            let mut pending = Some(pending);
            for occupied in [true, false] {
                if !occupied {
                    drop(pending.take());
                    assert!(connection.close_reason().is_some());
                    assert!(coordinator.cooling_down());
                    closed(peer.control.owner.0.connection.connection()).await;
                }
                let (other, mut remote) = exchanges().await;
                let (result, frame) = tokio::join!(
                    other.authorize_pairing(&coordinator, approve()),
                    remote.control.recv_wire()
                );
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::WouldBlock);
                assert_eq!(frame.unwrap(), Some(WireMessage::PairingAuthorization(false)));
                assert_eq!(coordinator.occupied(), occupied);
                assert_eq!(coordinator.cooling_down(), !occupied);
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn coordinator_lifecycle_abandonment() {
        timeout(LIMIT, async {
            for stage in 0..3 {
                let coordinator = PairingCoordinator::new();
                let remote = PairingCoordinator::new();
                let (a, b) = exchanges().await;
                let (a, b) = tokio::join!(
                    a.authorize_pairing(&coordinator, approve()),
                    b.authorize_pairing(&remote, approve())
                );
                let a = a.unwrap();
                let connection = a.0.control.owner.0.connection.connection().clone();
                assert!(coordinator.occupied());
                if stage == 0 {
                    drop(a);
                } else {
                    let (a, b) = tokio::join!(
                        a.exchange_pairing_nonces(),
                        b.unwrap().exchange_pairing_nonces()
                    );
                    let context = a.unwrap();
                    let _peer = b.unwrap();
                    assert!(coordinator.occupied());
                    if stage == 1 {
                        drop(context);
                    } else {
                        let verification = context.derive_verification().unwrap();
                        assert!(coordinator.occupied());
                        drop(verification);
                    }
                }
                assert!(coordinator.cooling_down());
                assert!(connection.close_reason().is_some());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_order_and_drop() {
        timeout(LIMIT, async {
            for listener_first in [true, false] {
                let (a, b) = exchanges().await;
                let (first, second) = if listener_first { (b, a) } else { (a, b) };
                let remote = first.control.owner.0.connection.connection().clone();
                let mut first = tokio::spawn(async move {
                    first
                        .authorize_pairing(&PairingCoordinator::new(), approve())
                        .await
                });
                // Wait for the real reader to queue the first approval, leaving
                // the frame for the authorization operation to consume.
                while second.control.incoming.is_empty() {
                    tokio::task::yield_now().await;
                }
                let (grant, decision) = oneshot::channel();
                let coordinator = PairingCoordinator::new();
                let mut pending = Box::pin(
                    second.authorize_pairing(&coordinator, async { decision.await.unwrap() }),
                );
                tokio::select! {
                    biased;
                    _ = &mut pending => panic!("approval bypassed"),
                    _ = &mut first => panic!("premature frame"),
                    _ = std::future::ready(()) => {}
                }
                grant.send(PairingAuthorization::Authorize).ok().unwrap();
                let second = pending.await.unwrap();
                let first = first.await.unwrap().unwrap();
                drop(second);
                closed(&remote).await;
                drop(first);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_rejection() {
        timeout(LIMIT, async {
            let (a, b) = exchanges().await;
            let (tx, rx) = oneshot::channel::<PairingAuthorization>();
            let local = PairingCoordinator::new();
            let peer = PairingCoordinator::new();
            let (a, b) = tokio::join!(
                a.authorize_pairing(&local, async { PairingAuthorization::Reject }),
                b.authorize_pairing(&peer, async { rx.await.unwrap() })
            );
            assert_eq!(a.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
            assert!(b.is_err());
            assert!(tx.is_closed());
            assert!(local.acquire().is_ok());
            assert!(peer.acquire().is_ok());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_stalled_rejection() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, mut sink) = tokio::io::duplex(1);
            let (_source, recv) = tokio::io::duplex(64);
            let exchange = TrustExchange {
                control: ControlConnection::start(ControlOwner(a), send, recv),
                remote: PeerTrust::Unknown,
            };
            // Keep Quinn on real time while the one-byte buffer stalls the writer.
            let coordinator = PairingCoordinator::new();
            let start = tokio::time::Instant::now();
            let mut pending = Box::pin(
                exchange.authorize_pairing(&coordinator, async { PairingAuthorization::Reject }),
            );
            let mut byte = [0];
            tokio::select! {
                result = &mut pending => panic!("unexpected completion: {:?}", result.err()),
                result = tokio::io::AsyncReadExt::read_exact(&mut sink, &mut byte) => {
                    result.unwrap();
                }
            }
            let error = timeout(Duration::from_secs(2), pending)
                .await
                .unwrap()
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed() >= Duration::from_secs(1));
            closed(b.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_waits_for_decision_before_sending() {
        timeout(LIMIT, async {
            let (local, mut peer) = exchanges().await;
            peer.control
                .enqueue(WriteRequest {
                    message: WireMessage::PairingAuthorization(true),
                    written: None,
                })
                .await
                .unwrap();
            while local.control.incoming.is_empty() {
                tokio::task::yield_now().await;
            }
            let (grant, decision) = oneshot::channel();
            let coordinator = PairingCoordinator::new();
            let mut pending =
                Box::pin(local.authorize_pairing(&coordinator, async { decision.await.unwrap() }));
            tokio::select! {
                biased;
                _ = &mut pending => panic!("approval bypassed"),
                _ = peer.control.recv_wire() => panic!("premature frame"),
                _ = std::future::ready(()) => {}
            }
            assert!(!coordinator.occupied() && !coordinator.cooling_down());
            grant.send(PairingAuthorization::Authorize).ok().unwrap();
            let authorized = pending.await.unwrap();
            assert_eq!(
                peer.control.recv_wire().await.unwrap(),
                Some(WireMessage::PairingAuthorization(true))
            );
            drop(authorized);
            assert!(coordinator.cooling_down());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_interrupted_write() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, mut sink) = tokio::io::duplex(1);
            let (mut source, recv) = tokio::io::duplex(64);
            let exchange = TrustExchange {
                control: ControlConnection::start(ControlOwner(a), send, recv),
                remote: PeerTrust::Unknown,
            };
            let coordinator = PairingCoordinator::new();
            let shared = coordinator.clone();
            let task =
                tokio::spawn(async move { exchange.authorize_pairing(&shared, approve()).await });
            let mut byte = [0];
            tokio::io::AsyncReadExt::read_exact(&mut sink, &mut byte)
                .await
                .unwrap();
            framing::write_frame(&mut source, &[0x92, 7, 0x91, 0], MAX_CONTROL_PAYLOAD)
                .await
                .unwrap();
            assert_eq!(
                task.await.unwrap().err().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(coordinator.cooling_down());
            closed(b.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_invalid_messages() {
        timeout(LIMIT, async {
            for messages in [
                vec![WireMessage::PairingPersistence(PersistenceResult::Success)],
                vec![WireMessage::Ping { request_id: 0 }],
                vec![WireMessage::PairingCommitment([0; 32])],
                vec![WireMessage::PairingReveal(Zeroizing::new([0; 32]))],
                vec![
                    WireMessage::PairingAuthorization(true),
                    WireMessage::PairingAuthorization(true),
                ],
                vec![WireMessage::PairingAuthorization(false)],
            ] {
                let (a, b) = exchanges().await;
                let rejected = messages[0] == WireMessage::PairingAuthorization(false);
                for message in messages {
                    b.control
                        .enqueue(WriteRequest {
                            message,
                            written: None,
                        })
                        .await
                        .unwrap();
                }
                let coordinator = PairingCoordinator::new();
                let error = a
                    .authorize_pairing(&coordinator, std::future::pending())
                    .await
                    .err()
                    .unwrap();
                assert_eq!(
                    error.kind(),
                    if rejected {
                        io::ErrorKind::PermissionDenied
                    } else {
                        io::ErrorKind::InvalidData
                    }
                );
                assert!(coordinator.acquire().is_ok());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authorization_disconnect_cancel_and_timeout() {
        timeout(LIMIT, async {
            for mode in 0..3 {
                let (a, b) = exchanges().await;
                let remote = b.control.owner.0.connection.connection().clone();
                let (tx, rx) = oneshot::channel::<PairingAuthorization>();
                let decision = async { rx.await.unwrap() };
                let coordinator = PairingCoordinator::new();
                match mode {
                    0 => {
                        b.control.close();
                        assert!(a.authorize_pairing(&coordinator, decision).await.is_err());
                    }
                    1 => {
                        let mut pending = Box::pin(a.authorize_pairing(&coordinator, decision));
                        assert!(
                            std::future::poll_fn(|cx| std::task::Poll::Ready(
                                pending.as_mut().poll(cx).is_pending()
                            ))
                            .await
                        );
                        drop(pending);
                        closed(&remote).await;
                    }
                    _ => {
                        // Keep the peer connected so only the decision deadline expires.
                        tokio::time::pause();
                        let error = a
                            .authorize_with_timeout(&coordinator, decision, Duration::from_secs(1))
                            .await
                            .err()
                            .unwrap();
                        tokio::time::resume();
                        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                        closed(&remote).await;
                    }
                }
                assert!(tx.is_closed());
                assert!(coordinator.acquire().is_ok());
            }
        })
        .await
        .unwrap();
    }

    async fn pending_pairing() -> (
        tokio::task::JoinHandle<io::Result<PairingContext>>,
        ControlConnection,
        PairingCoordinator,
    ) {
        let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
        let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
        let (a, b) = tokio::join!(a.unwrap().exchange_trust(), b.unwrap().exchange_trust());
        let local = PairingCoordinator::new();
        let peer = PairingCoordinator::new();
        let (a, b) = tokio::join!(
            a.unwrap().authorize_pairing(&local, approve()),
            b.unwrap().authorize_pairing(&peer, approve())
        );
        let mut peer = b.unwrap().0.control;
        let task = tokio::spawn(a.unwrap().exchange_pairing_nonces());
        assert!(matches!(
            peer.recv_wire().await.unwrap(),
            Some(WireMessage::PairingCommitment(_))
        ));
        (task, peer, local)
    }

    #[tokio::test]
    async fn pairing_rejects_invalid_sequences() {
        timeout(LIMIT, async {
            for sequence in [
                vec![6],
                vec![5, 5],
                vec![5, 6],
                vec![2],
                vec![9],
                vec![5, 9],
            ] {
                let (task, mut peer, coordinator) = pending_pairing().await;
                for (index, tag) in sequence.into_iter().enumerate() {
                    let message = match tag {
                        5 => WireMessage::PairingCommitment([0; 32]),
                        6 => WireMessage::PairingReveal(Zeroizing::new([0; 32])),
                        9 => WireMessage::PairingPersistence(PersistenceResult::Success),
                        _ => WireMessage::Ping { request_id: 0 },
                    };
                    peer.enqueue(WriteRequest {
                        message,
                        written: None,
                    })
                    .await
                    .unwrap();
                    if index == 0 && tag == 5 {
                        assert!(matches!(
                            peer.recv_wire().await.unwrap(),
                            Some(WireMessage::PairingReveal(_))
                        ));
                    }
                }
                assert_eq!(
                    task.await.unwrap().err().unwrap().kind(),
                    io::ErrorKind::InvalidData
                );
                assert!(coordinator.cooling_down());
                closed(peer.owner.0.connection.connection()).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pairing_cancellation_before_remote_commitment() {
        timeout(LIMIT, async {
            let (task, mut peer, coordinator) = pending_pairing().await;
            task.abort();
            assert!(task.await.err().unwrap().is_cancelled());
            assert!(coordinator.cooling_down());
            closed(peer.owner.0.connection.connection()).await;
            assert!(peer.recv_wire().await.is_err());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pairing_deadline() {
        let (a, _b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
        let (send, mut sink) = tokio::io::duplex(64);
        let (mut source, recv) = tokio::io::duplex(64);
        let exchange = TrustExchange {
            control: ControlConnection::start(ControlOwner(a), send, recv),
            remote: PeerTrust::Unknown,
        };
        let connection = exchange.control.owner.0.connection.connection().clone();
        framing::write_frame(&mut source, &[0x92, 7, 0x91, 1], MAX_CONTROL_PAYLOAD)
            .await
            .unwrap();
        let coordinator = PairingCoordinator::new();
        let exchange = exchange
            .authorize_pairing(&coordinator, approve())
            .await
            .unwrap();
        framing::read_frame(&mut sink, MAX_CONTROL_PAYLOAD)
            .await
            .unwrap()
            .unwrap();
        tokio::time::pause();
        let task = tokio::spawn(exchange.exchange_pairing_nonces());
        framing::read_frame(&mut sink, MAX_CONTROL_PAYLOAD)
            .await
            .unwrap()
            .unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(
            task.await.unwrap().err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        tokio::time::resume();
        assert!(coordinator.cooling_down());
        assert!(connection.close_reason().is_some());
    }

    #[tokio::test]
    async fn pairing_frames_end_diagnostic_receive() {
        timeout(LIMIT, async {
            for message in [
                WireMessage::PairingAuthorization(true),
                WireMessage::PairingConfirmation(true),
                WireMessage::PairingPersistence(PersistenceResult::Success),
                WireMessage::PairingCommitment([0; 32]),
                WireMessage::PairingReveal(Zeroizing::new([0; 32])),
            ] {
                let (mut local, mut send, _, remote) = raw_peer().await;
                framing::write_frame(
                    &mut send,
                    &protocol::encode(&message).unwrap(),
                    MAX_CONTROL_PAYLOAD,
                )
                .await
                .unwrap();
                assert_eq!(
                    local.recv().await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(local.recv().await.unwrap(), None);
                closed(remote.connection.connection()).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn trust_exchange_is_directional_and_preserves_stores() {
        use PeerTrust::*;
        timeout(LIMIT, async {
            for (local, remote) in [
                (Unknown, Unknown),
                (Unknown, Trusted),
                (Trusted, Unknown),
                (Trusted, Trusted),
            ] {
                let fixture = setup();
                let (a, b) = evaluate_peers((local, remote), &fixture).await;
                let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
                let (a, b) = tokio::join!(a.unwrap().exchange_trust(), b.unwrap().exchange_trust());
                let (a, b) = (a.unwrap(), b.unwrap());
                assert_eq!((a.local_trust(), a.remote_trust()), (local, remote));
                assert_eq!((b.local_trust(), b.remote_trust()), (remote, local));
                let required = local == Unknown || remote == Unknown;
                assert_eq!(a.pairing_required(), required);
                assert_eq!(b.pairing_required(), required);
                let other = Storage::open(fixture.0.path().join("server")).unwrap();
                let identity = Identity::load_or_create(&fixture.1).unwrap();
                for (storage, key, expected) in [
                    (&fixture.1, fixture.2.public_key(), local),
                    (&other, identity.public_key(), remote),
                ] {
                    let status = TrustStore::open(storage).unwrap().status(key).unwrap();
                    assert_eq!(
                        status,
                        match expected {
                            Trusted => crate::TrustStatus::Trusted,
                            Unknown => crate::TrustStatus::Unknown,
                        }
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn trust_exchange_rejects_unexpected_and_malformed_frames() {
        timeout(LIMIT, async {
            for tag in [1, 2, 3, 4, 9] {
                let (local, mut send, _recv, remote) = raw_peer().await;
                let value = if tag == 9 { 1 } else { 2 };
                framing::write_frame(&mut send, &[0x92, tag, 0x91, value], MAX_CONTROL_PAYLOAD)
                    .await
                    .unwrap();
                assert_eq!(
                    local.exchange_trust().await.err().unwrap().kind(),
                    io::ErrorKind::InvalidData
                );
                closed(remote.connection.connection()).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn trust_exchange_fails_on_peer_shutdown() {
        timeout(LIMIT, async {
            let (local, mut remote) = established().await;
            let (result, ()) = tokio::join!(local.exchange_trust(), async {
                assert_eq!(
                    remote.recv_wire().await.unwrap(),
                    Some(WireMessage::TrustStatus(PeerTrust::Trusted))
                );
                remote.close();
            });
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::UnexpectedEof);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn trust_exchange_waits_for_local_frame_write() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, mut sink) = tokio::io::duplex(1);
            let (mut source, recv) = tokio::io::duplex(8);
            let local = ControlConnection::start(ControlOwner(a), send, recv);
            framing::write_frame(&mut source, &[0x92, 4, 0x91, 1], MAX_CONTROL_PAYLOAD)
                .await
                .unwrap();
            let error = local
                .exchange_trust_with_timeout(BLOCKED)
                .await
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                tokio::io::AsyncReadExt::read_u8(&mut sink).await.unwrap(),
                0
            );
            closed(b.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn trust_exchange_timeout_closes_connection() {
        timeout(LIMIT, async {
            let (local, remote) = established().await;
            assert_eq!(
                local
                    .exchange_trust_with_timeout(BLOCKED)
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            closed(remote.owner.0.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_trust_exchange_after_write_closes_connection() {
        timeout(LIMIT, async {
            let (local, _send, mut recv, remote) = raw_peer().await;
            let mut pending = Box::pin(local.exchange_trust());
            tokio::select! {
                _ = &mut pending => panic!("premature exchange"),
                frame = framing::read_frame(&mut recv,MAX_CONTROL_PAYLOAD) => {
                    assert_eq!(frame.unwrap().unwrap().as_slice(),[0x92,4,0x91,0]);
                }
            }
            drop(pending);
            closed(remote.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn diagnostic_receive_rejects_trust_status() {
        timeout(LIMIT, async {
            let (mut local, mut send, _recv, remote) = raw_peer().await;
            framing::write_frame(&mut send, &[0x92, 4, 0x91, 1], MAX_CONTROL_PAYLOAD)
                .await
                .unwrap();
            assert_eq!(
                local.recv().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            closed(remote.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unexpected_trust_status_ends_diagnostic_receive() {
        timeout(LIMIT, async {
            for end_stream in [false, true] {
                let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
                let (send, _sink) = tokio::io::duplex(1);
                let (mut source, recv) = tokio::io::duplex(1);
                let mut local = ControlConnection::start(ControlOwner(a), send, recv);
                for tag in [4, 2, 3] {
                    framing::write_frame(&mut source, &[0x92, tag, 0x91, 1], MAX_CONTROL_PAYLOAD)
                        .await
                        .unwrap();
                }
                // With one byte of capacity, writing two more bytes requires
                // the reader to have queued all three complete frames.
                source.write_all(&[0, 0]).await.unwrap();
                assert_eq!(local.incoming.len(), 3);
                if end_stream {
                    drop(source);
                    closed(b.connection.connection()).await;
                }
                assert_eq!(
                    local.recv().await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                closed(b.connection.connection()).await;
                for _ in 0..4 {
                    assert_eq!(local.recv().await.unwrap(), None);
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn native_keep_alive_preserves_idle_control_connection() {
        use crate::transport::endpoint::IDLE_TIMEOUT;

        let (mut client, mut server) = timeout(LIMIT, established()).await.unwrap();
        tokio::time::sleep(IDLE_TIMEOUT * 2).await;

        async fn exchange_ping(sender: &mut ControlConnection, receiver: &mut ControlConnection) {
            let ping = ControlMessage::Ping { request_id: 1 };
            let pong = ControlMessage::Pong { request_id: 1 };
            sender.send(ping).await.unwrap();
            assert_eq!(receiver.recv().await.unwrap(), Some(ping));
            receiver.send(pong).await.unwrap();
            assert_eq!(sender.recv().await.unwrap(), Some(pong));
        }

        timeout(LIMIT, async {
            exchange_ping(&mut client, &mut server).await;
            exchange_ping(&mut server, &mut client).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bidirectional_fifo_and_cancelled_receive() {
        timeout(LIMIT, async {
            let (mut a, mut b) = established().await;
            assert_eq!(
                (a.trust(), b.trust()),
                (PeerTrust::Trusted, PeerTrust::Unknown)
            );
            tokio::select! {
                biased;
                _ = a.recv() => panic!("unexpected message"),
                _ = std::future::ready(()) => {}
            }
            for request_id in 0..16 {
                let ping = ControlMessage::Ping { request_id };
                let pong = ControlMessage::Pong { request_id };
                let (x, y) = tokio::join!(a.send(ping), b.send(pong));
                x.unwrap();
                y.unwrap();
            }
            for request_id in 0..16 {
                assert_eq!(
                    a.recv().await.unwrap(),
                    Some(ControlMessage::Pong { request_id })
                );
                assert_eq!(
                    b.recv().await.unwrap(),
                    Some(ControlMessage::Ping { request_id })
                );
            }
            let pending = b.recv();
            tokio::pin!(pending);
            tokio::select! {
                biased;
                _ = &mut pending => panic!("unexpected response"),
                _ = async { a.close(); a.close(); } => {}
            }
            assert_eq!(pending.await.unwrap(), None);
            assert_eq!(a.recv().await.unwrap(), None);
            assert!(
                a.send(ControlMessage::Ping { request_id: 0 })
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_either_endpoint() {
        timeout(LIMIT, async {
            for reverse in [false, true] {
                let (a, b) = established().await;
                let (sender, mut receiver) = if reverse { (b, a) } else { (a, b) };
                sender.close();
                drop(sender);

                assert_eq!(receiver.recv().await.unwrap(), None);
                assert_eq!(receiver.recv().await.unwrap(), None);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_drains_buffered_messages() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, _sink) = tokio::io::duplex(1);
            let (mut source, recv) = tokio::io::duplex(1);
            let mut local = ControlConnection::start(ControlOwner(a), send, recv);
            let ping = ControlMessage::Ping { request_id: 9 };
            let payload = protocol::encode(&ping.into()).unwrap();
            framing::write_frame(&mut source, &payload, MAX_CONTROL_PAYLOAD)
                .await
                .unwrap();
            // Reading the next header requires the reader to have queued the ping.
            source.write_all(&[0, 0]).await.unwrap();
            b.connection.close(SHUTDOWN, b"shutdown");
            local.owner.0.connection.connection().closed().await;
            assert_eq!(local.recv().await.unwrap(), Some(ping));
            assert_eq!(local.recv().await.unwrap(), None);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_drop_and_rejection_are_errors() {
        timeout(LIMIT, async {
            for code in [PEER_REVOKED, TRUST_FAILED, CONTROL_FAILED] {
                let (mut local, remote) = established().await;
                if code != CONTROL_FAILED {
                    remote.owner.0.connection.close(code, b"rejected");
                }
                drop(remote);
                let error = local.recv().await.unwrap_err();
                let Some(quinn::ConnectionError::ApplicationClosed(close)) =
                    error.get_ref().and_then(|e| e.downcast_ref())
                else {
                    panic!("unexpected error: {error}");
                };
                assert_eq!(close.error_code, code.into());
                assert_eq!(local.recv().await.unwrap(), None);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_ready_stream_failure_survives_close() {
        timeout(LIMIT, async {
            for malformed in [false, true] {
                let (a, _b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
                let (send, _sink) = tokio::io::duplex(1);
                let (mut source, recv) = tokio::io::duplex(8);
                if malformed {
                    source.write_all(&[0, 0, 0, 1, 0xc1]).await.unwrap();
                }
                drop(source);
                let mut local = ControlConnection::start(ControlOwner(a), send, recv);
                local.close();
                let expected = if malformed {
                    io::ErrorKind::InvalidData
                } else {
                    io::ErrorKind::UnexpectedEof
                };
                assert_eq!(local.recv().await.unwrap_err().kind(), expected);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn invalid_frames_and_stream_end_close_connection() {
        timeout(LIMIT, async {
            for (bytes, kind) in [
                (
                    &[0, 0, 0, 4, 0x92, 1, 0x91, 1][..],
                    io::ErrorKind::InvalidData,
                ),
                (&[0, 0, 0, 0], io::ErrorKind::InvalidData),
                (&[0, 1, 0, 1], io::ErrorKind::InvalidData),
                (&[0, 0, 0, 1, 0xc1], io::ErrorKind::InvalidData),
                (&[0, 0, 0, 4, 0x92], io::ErrorKind::UnexpectedEof),
                (&[], io::ErrorKind::UnexpectedEof),
            ] {
                let (mut local, mut send, _recv, remote) = raw_peer().await;
                send.write_all(bytes).await.unwrap();
                send.finish().unwrap();
                assert_eq!(local.recv().await.unwrap_err().kind(), kind);
                assert_eq!(local.recv().await.unwrap(), None);
                closed(remote.connection.connection()).await;
                assert!(remote.connection.connection().open_bi().await.is_err());
            }
            let (mut local, mut send, _recv, remote) = raw_peer().await;
            send.reset(7u32.into()).unwrap();
            assert_eq!(
                local.recv().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
            closed(remote.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn saturation_drains_before_error() {
        timeout(LIMIT, async {
            let (mut local, mut send, _recv, remote) = raw_peer().await;
            for request_id in 0..=INCOMING_CAPACITY as u64 {
                let payload = protocol::encode(&WireMessage::Ping { request_id }).unwrap();
                framing::write_frame(&mut send, &payload, MAX_CONTROL_PAYLOAD)
                    .await
                    .unwrap();
            }
            closed(remote.connection.connection()).await;
            for request_id in 0..INCOMING_CAPACITY as u64 {
                assert_eq!(
                    local.recv().await.unwrap(),
                    Some(ControlMessage::Ping { request_id })
                );
            }
            assert_eq!(
                local.recv().await.unwrap_err().to_string(),
                "incoming control queue full"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn blocked_writer_and_cancelled_submission() {
        timeout(LIMIT, async {
            let (a, _b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, mut sink) = tokio::io::duplex(1);
            let (mut source, recv) = tokio::io::duplex(32);
            let mut local = ControlConnection::start(ControlOwner(a), send, recv);
            let ping = ControlMessage::Ping { request_id: 1 };
            local.send(ping).await.unwrap();
            let mut first = [0];
            tokio::io::AsyncReadExt::read_exact(&mut sink, &mut first)
                .await
                .unwrap();
            for _ in 0..OUTGOING_CAPACITY {
                local.send(ping).await.unwrap();
            }
            let payload = protocol::encode(&ping.into()).unwrap();
            framing::write_frame(&mut source, &payload, MAX_CONTROL_PAYLOAD)
                .await
                .unwrap();
            assert_eq!(local.recv().await.unwrap(), Some(ping));
            let extra = ControlMessage::Pong { request_id: 2 };
            tokio::select! {
                biased;
                _ = local.send(extra) => panic!("queue should be full"),
                _ = std::future::ready(()) => {}
            }
            let mut rest = [0; 7];
            tokio::io::AsyncReadExt::read_exact(&mut sink, &mut rest)
                .await
                .unwrap();
            assert_eq!(rest, [0, 0, 4, 0x92, 2, 0x91, 1]);
            for _ in 0..OUTGOING_CAPACITY {
                assert_eq!(
                    framing::read_frame(&mut sink, 32)
                        .await
                        .unwrap()
                        .unwrap()
                        .as_slice(),
                    payload
                );
            }
            assert_eq!(local.outgoing.capacity(), OUTGOING_CAPACITY);
            for _ in 0..=OUTGOING_CAPACITY {
                local.send(ping).await.unwrap();
            }
            {
                let pending = local.send(extra);
                tokio::pin!(pending);
                tokio::select! {
                    biased;
                    _ = &mut pending => panic!("queue should be full"),
                    _ = async { local.close(); } => {}
                }
                assert!(pending.await.is_err());
            }
            assert_eq!(local.recv().await.unwrap(), None);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn owner_drop_releases_both_streams() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let (send, mut sink) = tokio::io::duplex(1);
            let (mut source, recv) = tokio::io::duplex(1);
            let local = ControlConnection::start(ControlOwner(a), send, recv);
            local
                .send(ControlMessage::Ping { request_id: 1 })
                .await
                .unwrap();
            let mut byte = [0];
            tokio::io::AsyncReadExt::read_exact(&mut sink, &mut byte)
                .await
                .unwrap();
            drop(local);
            assert_eq!(
                tokio::io::AsyncReadExt::read(&mut sink, &mut byte)
                    .await
                    .unwrap(),
                0
            );
            assert!(
                tokio::io::AsyncWriteExt::write_all(&mut source, &byte)
                    .await
                    .is_err()
            );
            closed(b.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    async fn closed(remote: &quinn::Connection) {
        let quinn::ConnectionError::ApplicationClosed(close) = remote.closed().await else {
            panic!(
                "expected application close, got {:?}",
                remote.close_reason()
            );
        };
        assert_eq!(close.error_code, CONTROL_FAILED.into());
    }

    #[tokio::test]
    async fn preserves_local_decisions_and_identity() {
        timeout(LIMIT, async {
            use PeerTrust::*;
            for trust in [(Unknown, Unknown), (Trusted, Unknown), (Trusted, Trusted)] {
                let (a, b) = peers(trust).await;
                let keys = (a.peer_key(), b.peer_key());
                let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
                let (a, b) = (a.unwrap(), b.unwrap());
                assert_eq!((a.peer_key(), b.peer_key()), keys);
                assert_eq!((a.trust(), b.trust()), trust);
                drop(a);
                closed(b.owner.0.connection.connection()).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_credit_only_allows_one_client_bidi() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let client = a.connection.connection().clone();
            let server = b.connection.connection().clone();
            let (a, b) = tokio::join!(a.establish_control(), b.establish_control());
            let (_a, _b) = (a.unwrap(), b.unwrap());
            let (extra, reverse, uni, other) = tokio::join!(
                timeout(BLOCKED, client.open_bi()),
                timeout(BLOCKED, server.open_bi()),
                timeout(BLOCKED, client.open_uni()),
                timeout(BLOCKED, server.open_uni())
            );
            assert!(extra.is_err() && reverse.is_err() && uni.is_err() && other.is_err());
            assert!(client.close_reason().is_none() && server.close_reason().is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejects_invalid_greetings_in_both_directions() {
        timeout(LIMIT, async {
            for initiator in [true, false] {
                use io::ErrorKind::{InvalidData, UnexpectedEof};
                for (bytes, expected) in [
                    (&[0, 0, 0, 4, 0x92, 1, 0x91, 2][..], InvalidData),
                    (&[0, 0, 0, 4, 0x92, 2, 0x91, 1], InvalidData),
                    (&[0, 0, 0, 4, 0x92, 3, 0x91, 1], InvalidData),
                    (&[0, 0, 0, 0], InvalidData),
                    (&[0, 1, 0, 1], InvalidData),
                    (&[0, 0, 0, 1, 0xc1], InvalidData),
                    (&[0, 0, 0, 4, 0x92], UnexpectedEof),
                    (&[], UnexpectedEof),
                ] {
                    let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
                    let (local, remote) = if initiator { (a, b) } else { (b, a) };
                    let remote = remote.connection.connection();
                    let (result, ()) = tokio::join!(local.establish_control(), async {
                        let (mut send, mut recv) = if initiator {
                            let (send, mut recv) = remote.accept_bi().await.unwrap();
                            receive_hello(&mut recv).await.unwrap();
                            (send, recv)
                        } else {
                            remote.open_bi().await.unwrap()
                        };
                        send.write_all(bytes).await.unwrap();
                        send.finish().unwrap();
                        closed(remote).await;
                        assert!(recv.read_to_end(16).await.is_err());
                    });
                    assert_eq!(result.err().unwrap().kind(), expected);
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn times_out_waiting_for_stream() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let error = b.establish_with_timeout(BLOCKED).await.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            closed(a.connection.connection()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_after_hello_closes_connection() {
        timeout(LIMIT, async {
            let (a, b) = peers((PeerTrust::Unknown, PeerTrust::Unknown)).await;
            let remote = b.connection.connection();
            let mut pending = Box::pin(a.establish_control());
            tokio::select! {
                _ = &mut pending => panic!("premature establishment"),
                () = async {
                    let (mut send,mut recv) = remote.accept_bi().await.unwrap();
                    receive_hello(&mut recv).await.unwrap();
                    send.write_all(&[0,0]).await.unwrap();
                } => {}
            }
            drop(pending);
            closed(remote).await;
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test(start_paused = true)]
    async fn idle_and_partial_frame_deadlines() {
        let (mut source, recv) = tokio::io::duplex(32);
        let (tx, mut rx) = mpsc::channel(1);
        let task = tokio::spawn(reader(recv, tx));
        tokio::task::yield_now().await;
        tokio::time::advance(FRAME_TIMEOUT * 2).await;
        source
            .write_all(&[0, 0, 0, 4, 0x92, 2, 0x91, 1])
            .await
            .unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            WireMessage::Ping { request_id: 1 }
        );
        source.write_all(&[0]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(FRAME_TIMEOUT / 2).await;
        source.write_all(&[0, 0, 4, 0x92]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(FRAME_TIMEOUT / 2 + Duration::from_millis(1)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn partial_write_times_out() {
        let (send, _sink) = tokio::io::duplex(1);
        let (tx, rx) = mpsc::channel(1);
        tx.send(WriteRequest {
            message: WireMessage::Ping { request_id: 1 },
            written: None,
        })
        .await
        .unwrap();
        assert_eq!(
            writer(send, rx).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
