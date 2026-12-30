use super::PeerTrust;
use serde::{
    Deserialize, Deserializer,
    de::{Error, SeqAccess, Visitor},
};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const PROTOCOL_VERSION: u16 = 1;
pub(crate) const MAX_CONTROL_PAYLOAD: usize = 64 * 1024;

const HELLO: u8 = 1;
const PING: u8 = 2;
const PONG: u8 = 3;
const TRUST_STATUS: u8 = 4;

const COMMITMENT: u8 = 5;
const REVEAL: u8 = 6;
const PAIRING_AUTHORIZATION: u8 = 7;
const PAIRING_CONFIRMATION: u8 = 8;
const PAIRING_PERSISTENCE: u8 = 9;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersistenceResult {
    Failure = 0,
    Success = 1,
}

#[derive(PartialEq, Eq)]
pub(crate) enum ControlMessage {
    Hello { protocol_version: u16 },
    Ping { request_id: u64 },
    Pong { request_id: u64 },
    TrustStatus(PeerTrust),
    PairingAuthorization(bool),
    PairingConfirmation(bool),
    PairingPersistence(PersistenceResult),
    PairingCommitment([u8; 32]),
    PairingReveal(Zeroizing<[u8; 32]>),
}

impl fmt::Debug for ControlMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { protocol_version } => {
                f.debug_tuple("Hello").field(protocol_version).finish()
            }
            Self::Ping { request_id } => f.debug_tuple("Ping").field(request_id).finish(),
            Self::Pong { request_id } => f.debug_tuple("Pong").field(request_id).finish(),
            Self::TrustStatus(status) => f.debug_tuple("TrustStatus").field(status).finish(),
            Self::PairingAuthorization(_) => f.write_str("PairingAuthorization"),
            Self::PairingPersistence(_) => f.write_str("PairingPersistence"),
            Self::PairingConfirmation(_) => f.write_str("PairingConfirmation"),
            Self::PairingCommitment(_) => f.write_str("PairingCommitment"),
            Self::PairingReveal(_) => f.write_str("PairingReveal"),
        }
    }
}

#[derive(Debug)]
pub(crate) enum ProtocolError {
    InvalidSize,
    Encode(rmp_serde::encode::Error),
    Decode(rmp_serde::decode::Error),
    TrailingBytes,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => f.write_str("invalid control payload size"),
            Self::Encode(error) => write!(f, "control message encoding failed: {error}"),
            Self::Decode(error) => write!(f, "control message decoding failed: {error}"),
            Self::TrailingBytes => f.write_str("trailing control payload bytes"),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

pub(crate) fn encode(message: &ControlMessage) -> Result<Vec<u8>, ProtocolError> {
    let wire = match message {
        ControlMessage::Hello { protocol_version } => (HELLO, (u64::from(*protocol_version),)),
        ControlMessage::Ping { request_id } => (PING, (*request_id,)),
        ControlMessage::Pong { request_id } => (PONG, (*request_id,)),
        ControlMessage::PairingAuthorization(value) => {
            (PAIRING_AUTHORIZATION, (u64::from(*value),))
        }
        ControlMessage::PairingPersistence(value) => (PAIRING_PERSISTENCE, (*value as u64,)),
        ControlMessage::PairingConfirmation(value) => (PAIRING_CONFIRMATION, (u64::from(*value),)),
        ControlMessage::PairingCommitment(bytes) => return Ok(binary_payload(COMMITMENT, bytes)),
        ControlMessage::PairingReveal(bytes) => return Ok(binary_payload(REVEAL, bytes)),
        ControlMessage::TrustStatus(trust) => (
            TRUST_STATUS,
            (match trust {
                PeerTrust::Unknown => 0,
                PeerTrust::Trusted => 1,
            },),
        ),
    };
    let payload = rmp_serde::to_vec(&wire).map_err(ProtocolError::Encode)?;
    if payload.len() > MAX_CONTROL_PAYLOAD {
        return Err(ProtocolError::InvalidSize);
    }
    Ok(payload)
}

fn binary_payload(tag: u8, bytes: &[u8; 32]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(37);
    payload.extend_from_slice(&[0x92, tag, 0x91, 0xc4, 32]);
    payload.extend_from_slice(bytes);
    payload
}

pub(crate) fn decode(payload: &[u8]) -> Result<ControlMessage, ProtocolError> {
    if payload.is_empty() || payload.len() > MAX_CONTROL_PAYLOAD {
        return Err(ProtocolError::InvalidSize);
    }
    let mut decoder = rmp_serde::Deserializer::new(std::io::Cursor::new(payload));
    decoder.set_max_depth(3);
    let message = ControlMessage::deserialize(&mut decoder).map_err(ProtocolError::Decode)?;
    if decoder.position() != payload.len() as u64 {
        return Err(ProtocolError::TrailingBytes);
    }
    Ok(message)
}

// deserialize_any keeps binary blobs distinct from arrays in rmp-serde.
impl<'de> Deserialize<'de> for ControlMessage {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct MessageVisitor;
        impl<'de> Visitor<'de> for MessageVisitor {
            type Value = ControlMessage;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a two-element control message array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.size_hint() != Some(2) {
                    return Err(Error::custom("expected two message elements"));
                }
                let tag: u8 = seq
                    .next_element()?
                    .ok_or_else(|| Error::missing_field("message type"))?;
                if matches!(tag, COMMITMENT | REVEAL) {
                    let Body(Binary(bytes)) = seq
                        .next_element()?
                        .ok_or_else(|| Error::missing_field("body"))?;
                    return Ok(if tag == COMMITMENT {
                        ControlMessage::PairingCommitment(bytes)
                    } else {
                        ControlMessage::PairingReveal(Zeroizing::new(bytes))
                    });
                }
                let Body(value) = seq
                    .next_element()?
                    .ok_or_else(|| Error::missing_field("body"))?;
                match tag {
                    HELLO => Ok(ControlMessage::Hello {
                        protocol_version: u16::try_from(value).map_err(Error::custom)?,
                    }),
                    PING => Ok(ControlMessage::Ping { request_id: value }),
                    PONG => Ok(ControlMessage::Pong { request_id: value }),
                    PAIRING_AUTHORIZATION => match value {
                        0 | 1 => Ok(ControlMessage::PairingAuthorization(value == 1)),
                        _ => Err(Error::custom("invalid authorization")),
                    },
                    PAIRING_PERSISTENCE => match value {
                        0 => Ok(ControlMessage::PairingPersistence(
                            PersistenceResult::Failure,
                        )),
                        1 => Ok(ControlMessage::PairingPersistence(
                            PersistenceResult::Success,
                        )),
                        _ => Err(Error::custom("invalid persistence result")),
                    },
                    PAIRING_CONFIRMATION => match value {
                        0 | 1 => Ok(ControlMessage::PairingConfirmation(value == 1)),
                        _ => Err(Error::custom("invalid confirmation")),
                    },
                    TRUST_STATUS => match value {
                        0 => Ok(ControlMessage::TrustStatus(PeerTrust::Unknown)),
                        1 => Ok(ControlMessage::TrustStatus(PeerTrust::Trusted)),
                        _ => Err(Error::custom("unsupported trust status")),
                    },
                    _ => Err(Error::custom("unknown control message type")),
                }
            }
        }
        decoder.deserialize_any(MessageVisitor)
    }
}

struct Binary([u8; 32]);
impl<'de> Deserialize<'de> for Binary {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct BinaryVisitor;
        impl Visitor<'_> for BinaryVisitor {
            type Value = Binary;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("32 binary bytes")
            }
            fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Binary, E> {
                bytes
                    .try_into()
                    .map(Binary)
                    .map_err(|_| E::invalid_length(bytes.len(), &self))
            }
        }
        decoder.deserialize_any(BinaryVisitor)
    }
}

struct Body<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Body<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct BodyVisitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for BodyVisitor<T> {
            type Value = Body<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a single-element body array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Body<T>, A::Error> {
                if seq.size_hint() != Some(1) {
                    return Err(Error::custom("expected one body field"));
                }
                seq.next_element()?
                    .map(Body)
                    .ok_or_else(|| Error::missing_field("value"))
            }
        }
        decoder.deserialize_any(BodyVisitor(std::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::super::framing::{read_frame, write_frame};
    use super::{ControlMessage::*, *};

    const PING_BYTES: [u8; 4] = [0x92, 2, 0x91, 42];

    #[test]
    fn stable_wire_bytes() {
        assert_eq!(PROTOCOL_VERSION, 1);
        for (message, bytes) in [
            (
                Hello {
                    protocol_version: 1,
                },
                [0x92, 1, 0x91, 1],
            ),
            (Ping { request_id: 42 }, PING_BYTES),
            (Pong { request_id: 42 }, [0x92, 3, 0x91, 42]),
        ] {
            assert_eq!(encode(&message).unwrap(), bytes);
            assert_eq!(decode(&bytes).unwrap(), message);
        }
    }

    #[test]
    fn integer_boundaries() {
        for message in [
            Hello {
                protocol_version: 0,
            },
            Hello {
                protocol_version: u16::MAX,
            },
            Ping { request_id: 0 },
            Ping {
                request_id: u64::MAX,
            },
            Pong { request_id: 0 },
            Pong {
                request_id: u64::MAX,
            },
        ] {
            assert_eq!(decode(&encode(&message).unwrap()).unwrap(), message);
        }
    }

    #[test]
    fn alternative_integer_widths() {
        assert_eq!(
            decode(&[0xdc, 0, 2, 0xcd, 0, 2, 0xdc, 0, 1, 0xd1, 0, 42]).unwrap(),
            Ping { request_id: 42 }
        );
        assert_eq!(
            decode(&[0x92, 0xd0, 1, 0x91, 0xce, 0, 0, 0, 2]).unwrap(),
            Hello {
                protocol_version: 2
            }
        );
    }

    fn reject(inputs: &[&[u8]]) {
        for input in inputs {
            assert!(decode(input).is_err(), "accepted {input:02x?}");
        }
    }

    #[test]
    fn trust_status_bytes() {
        for (trust, bytes) in [
            (PeerTrust::Unknown, [0x92, 4, 0x91, 0]),
            (PeerTrust::Trusted, [0x92, 4, 0x91, 1]),
        ] {
            assert_eq!(encode(&TrustStatus(trust)).unwrap(), bytes);
            assert_eq!(decode(&bytes).unwrap(), TrustStatus(trust));
        }
    }

    #[test]
    fn invalid_trust_status() {
        reject(&[
            &[0x92, 4, 0x91, 2],
            &[0x92, 4, 0x91, 0xff],
            &[0x92, 4, 0x91, 0xcd, 1, 0],
            &[0x92, 4, 0x91, 0xc3],
            &[0x92, 4, 0x91, 0xc0],
            &[0x92, 4, 0x91, 0xca, 0, 0, 0, 0],
            &[0x92, 4, 0x90],
            &[0x92, 4, 0x92, 1, 0],
            &[0x92, 4, 1],
            &[0x92, 4, 0xc4, 1, 1],
            &[0x92, 4, 0x91],
            &[0x92, 4, 0x91, 1, 0],
        ]);
    }

    #[test]
    fn invalid_identifiers_and_fields() {
        reject(&[
            &[0x92, 0, 0x91, 1],
            &[0x92, 5, 0x91, 1],
            &[0x92, 0xcd, 1, 2, 0x91, 1],
            &[0x92, 0xff, 0x91, 1],
            &[0x92, 1, 0x91, 0xce, 0, 1, 0, 0],
            &[0x92, 2, 0x91, 0xff],
            &[0x92, 3, 0x91, 0xd0, 0xff],
            &[0x92, 0xc3, 0x91, 1],
            &[0x92, 2, 0x91, 0xc0],
            &[0x92, 2, 0x91, 0xa1, 1],
            &[0x92, 2, 0x91, 0xca, 0, 0, 0, 0],
        ]);
    }

    #[test]
    fn invalid_shapes() {
        reject(&[
            &[0x90],
            &[0x91, 2],
            &[0x93, 2, 0x91, 42, 0],
            &[0x92, 2, 0x90],
            &[0x92, 2, 0x92, 42, 0],
            &[0x92, 2, 42],
            &[0x81, 2, 0x91, 42],
            &[0x92, 2, 0x81, 0, 42],
            &[0xc4, 2, 2, 42],
            &[0x92, 2, 0xc4, 1, 42],
            &[0x92, 2, 0xd4, 0, 42],
        ]);
    }

    #[test]
    fn malformed_and_truncated() {
        reject(&[&[], &[0xc1], &[0x92, 2, 0x91, 0xcf, 0]]);
        for i in 0..PING_BYTES.len() {
            assert!(decode(&PING_BYTES[..i]).is_err());
        }
    }

    #[test]
    fn trailing_data() {
        for suffix in [&[0][..], &PING_BYTES] {
            assert!(matches!(
                decode(&[&PING_BYTES[..], suffix].concat()),
                Err(ProtocolError::TrailingBytes)
            ));
        }
    }

    #[test]
    fn oversized_payload() {
        assert!(matches!(
            decode(&vec![0; MAX_CONTROL_PAYLOAD + 1]),
            Err(ProtocolError::InvalidSize)
        ));
    }

    #[test]
    fn hostile_collection_lengths_and_depth() {
        for marker in [0xdd, 0xdf, 0xc6, 0xdb] {
            let header = [marker, 255, 255, 255, 255];
            reject(&[&header, &[&[0x92, 2][..], &header].concat()]);
        }
        let mut nested = vec![0x91; MAX_CONTROL_PAYLOAD];
        nested[..2].copy_from_slice(&[0x92, 2]);
        nested[MAX_CONTROL_PAYLOAD - 1] = 42;
        assert!(decode(&nested).is_err());
    }

    #[tokio::test]
    async fn framed_ping() {
        let message = Ping { request_id: 42 };
        let mut wire = Vec::new();
        write_frame(&mut wire, &encode(&message).unwrap(), MAX_CONTROL_PAYLOAD)
            .await
            .unwrap();
        assert_eq!(wire, [0, 0, 0, 4, 0x92, 2, 0x91, 42]);
        let payload = read_frame(&mut wire.as_slice(), MAX_CONTROL_PAYLOAD)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decode(&payload).unwrap(), message);
    }
}

#[test]
fn pairing_binary_wire_format() {
    use ControlMessage::*;
    for (tag, message) in [
        (5, PairingCommitment([42; 32])),
        (6, PairingReveal(Zeroizing::new([42; 32]))),
    ] {
        let mut bytes = vec![0x92, tag, 0x91, 0xc4, 32];
        bytes.extend([42; 32]);
        assert_eq!(encode(&message).unwrap(), bytes);
        assert_eq!(decode(&bytes).unwrap(), message);
        bytes.push(0);
        assert!(decode(&bytes).is_err());
        for header in [
            &[0xc4, 31][..],
            &[0xc4, 33],
            &[0xd9, 32],
            &[0xdc, 0, 32],
            &[0xc6, 255, 255, 255, 255],
        ] {
            let mut bad = vec![0x92, tag, 0x91];
            bad.extend_from_slice(header);
            bad.extend(vec![
                42;
                if header[1] == 33 {
                    33
                } else if header[1] == 31 {
                    31
                } else {
                    32
                }
            ]);
            assert!(decode(&bad).is_err());
        }
    }
}

#[test]
fn authorization_wire_format() {
    for decision in [false, true] {
        let bytes = [0x92, 7, 0x91, u8::from(decision)];
        let message = ControlMessage::PairingAuthorization(decision);
        assert_eq!(encode(&message).unwrap(), bytes);
        assert_eq!(decode(&bytes).unwrap(), message);
    }
    for body in [
        &[0x91, 2][..],
        &[0x91, 0xc3],
        &[0x90],
        &[0x92, 1, 0],
        &[0x91, 1, 0],
        &[1],
        &[0x91, 0xff],
    ] {
        assert!(decode(&[&[0x92, 7][..], body].concat()).is_err());
    }
}

#[test]
fn confirmation_wire_format() {
    for decision in [false, true] {
        let bytes = [0x92, 8, 0x91, u8::from(decision)];
        let message = ControlMessage::PairingConfirmation(decision);
        assert_eq!(encode(&message).unwrap(), bytes);
        assert_eq!(decode(&bytes).unwrap(), message);
    }
    for body in [
        &[0x91, 2][..],
        &[0x91, 0xc3],
        &[0x90],
        &[0x92, 1, 0],
        &[0x91, 1, 0],
        &[1],
        &[0x91, 0xff],
    ] {
        assert!(decode(&[&[0x92, 8][..], body].concat()).is_err());
    }
}

#[test]
fn persistence_wire_format() {
    for (value, result) in [
        (0, PersistenceResult::Failure),
        (1, PersistenceResult::Success),
    ] {
        let bytes = [0x92, 9, 0x91, value];
        let message = ControlMessage::PairingPersistence(result);
        assert_eq!(encode(&message).unwrap(), bytes);
        assert_eq!(decode(&bytes).unwrap(), message);
    }
    for body in [
        &[0x91, 2][..],
        &[0x91, 0xc3],
        &[0x90],
        &[0x92, 1, 0],
        &[0x91, 1, 0],
        &[1],
        &[0x91, 0xff],
        &[0x91],
        &[0x91, 0xc0],
    ] {
        assert!(decode(&[&[0x92, 9][..], body].concat()).is_err());
    }
}
