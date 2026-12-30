mod control;
pub use control::{
    AuthorizedPairing, ControlConnection, ControlMessage, PairingAuthorization, PairingContext,
    PairingVerification, TrustExchange,
};
mod authorization;
mod endpoint;
pub(crate) mod framing;
pub(crate) mod protocol;
mod tls;
pub use authorization::{EvaluatedConnection, PeerTrust};
pub use endpoint::{Connection, Endpoint};

const SHUTDOWN: u32 = 0;
const INVALID_IDENTITY: u32 = 1;
const PEER_REVOKED: u32 = 2;
const TRUST_FAILED: u32 = 3;
const CONTROL_FAILED: u32 = 4;
