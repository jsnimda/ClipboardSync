use super::{
    EvaluatedConnection, PeerTrust, framing,
    protocol::{self, ControlMessage as WireMessage, MAX_CONTROL_PAYLOAD, PROTOCOL_VERSION},
};
use std::{io, time::Duration};

use super::{CONTROL_FAILED, SHUTDOWN};
const ESTABLISHMENT_TIMEOUT: Duration = Duration::from_secs(10);

use tokio::{sync::mpsc, task::JoinHandle};

const OUTGOING_CAPACITY: usize = 32;
const INCOMING_CAPACITY: usize = 32;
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

impl TryFrom<WireMessage> for ControlMessage {
    type Error = io::Error;

    fn try_from(message: WireMessage) -> io::Result<Self> {
        match message {
            WireMessage::Ping { request_id } => Ok(Self::Ping { request_id }),
            WireMessage::Pong { request_id } => Ok(Self::Pong { request_id }),
            WireMessage::Hello { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected Hello after establishment",
            )),
        }
    }
}

/// Diagnostic messages are available to both trust levels without group admission.
pub struct ControlConnection {
    owner: ControlOwner,
    outgoing: mpsc::Sender<ControlMessage>,
    incoming: mpsc::Receiver<ControlMessage>,
    task: Option<JoinHandle<io::Result<()>>>,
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
        let closed = || io::Error::new(io::ErrorKind::BrokenPipe, "control connection closed");
        let permit = tokio::select! {
            biased;
            _ = self.owner.0.connection.connection().closed() => return Err(closed()),
            permit = self.outgoing.reserve() => permit.map_err(|_| closed())?,
        };
        permit.send(message);
        Ok(())
    }

    /// Drain buffered messages in order, then return a terminal failure once
    /// or None on normal closure. Subsequent calls return None. Cancelling a
    /// receive leaves the next message available.
    pub async fn recv(&mut self) -> io::Result<Option<ControlMessage>> {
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
    incoming: mpsc::Sender<ControlMessage>,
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
        incoming
            .try_send(wire.try_into()?)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    io::Error::other("incoming control queue full")
                }
                mpsc::error::TrySendError::Closed(_) => io::Error::from(io::ErrorKind::BrokenPipe),
            })?;
    }
}

async fn writer(
    mut send: impl tokio::io::AsyncWrite + Unpin,
    mut outgoing: mpsc::Receiver<ControlMessage>,
) -> io::Result<()> {
    while let Some(message) = outgoing.recv().await {
        let payload = protocol::encode(&message.into()).map_err(io::Error::other)?;
        tokio::time::timeout(
            FRAME_TIMEOUT,
            framing::write_frame(&mut send, &payload, MAX_CONTROL_PAYLOAD),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control frame write timed out"))??;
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
    use super::*;
    use crate::transport::{PEER_REVOKED, TRUST_FAILED};
    use crate::{
        Identity, Storage, TrustStore,
        transport::endpoint::authorization_tests::{pair, setup},
    };
    use tokio::{io::AsyncWriteExt, time::timeout};

    const LIMIT: Duration = Duration::from_secs(5);
    const BLOCKED: Duration = Duration::from_millis(100);

    async fn peers(trust: (PeerTrust, PeerTrust)) -> (EvaluatedConnection, EvaluatedConnection) {
        let (dir, storage, server, client, listener) = setup();
        let other = Storage::open(dir.path().join("server")).unwrap();
        let identity = Identity::load_or_create(&storage).unwrap();
        if trust.0 == PeerTrust::Trusted {
            TrustStore::open(&storage)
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
        let (out, incoming) = pair(&client, &listener).await;
        let a = out.evaluate(&storage).await.unwrap();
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
                    framing::read_frame(&mut sink, 32).await.unwrap().unwrap(),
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
            ControlMessage::Ping { request_id: 1 }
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
        tx.send(ControlMessage::Ping { request_id: 1 })
            .await
            .unwrap();
        assert_eq!(
            writer(send, rx).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
