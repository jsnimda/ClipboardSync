mod control;
pub use control::{
    AuthorizedPairing, ConfirmedPairing, ControlConnection, ControlMessage,
    LocallyPersistedPairing, PairingAuthorization, PairingContext, PairingDecision,
    PairingVerification, TrustExchange,
};
mod authorization;
mod endpoint;
pub(crate) mod framing;
mod pairing;
pub(crate) mod protocol;
mod tls;
pub use authorization::{EvaluatedConnection, PeerTrust};
pub use endpoint::{Connection, Endpoint};
pub use pairing::PairingCoordinator;

const SHUTDOWN: u32 = 0;
const INVALID_IDENTITY: u32 = 1;
const PEER_REVOKED: u32 = 2;
const TRUST_FAILED: u32 = 3;
const CONTROL_FAILED: u32 = 4;
