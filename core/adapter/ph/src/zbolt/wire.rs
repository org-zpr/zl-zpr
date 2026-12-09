//! The ZBOLT wire format (docs/ZBOLT.md, "Wire format").
//!
//! ```text
//! +-------------+--------+------------------+
//! | ZBOLT mark  | Type   | body (per type)  |
//! | 1 B = 0x5A  | 1 B    |                  |
//! +-------------+--------+------------------+
//! ```
//!
//! The type's high bit is always set: the Linux `SO_REUSEPORT` steering
//! program (`packet_steering.rs`) reads byte 1 as a ZDP packet type, and a set
//! high bit sends the datagram to hash-based steering. The type also versions
//! the protocol: a type this Zode does not know is reported as
//! [WireError::UnknownType].
//!
//! These are pure functions: no I/O and no `ph` types.

use zpr::packet_info::ZPI_ZBOLT;

/// The high bit every ZBOLT type byte carries.
const TYPE_HIGH_BIT: u8 = 0x80;

/// The type byte of a [Message::Punch].
const TYPE_PUNCH: u8 = 0x80;

/// The type byte of a [Message::Probe].
const TYPE_PROBE: u8 = 0x81;

/// The type byte of a [Message::ProbeReply].
const TYPE_PROBE_REPLY: u8 = 0x82;

/// The length of a [Message::Punch] datagram: the mark and the type, no body.
pub const PUNCH_LEN: usize = 2;

/// The length of a probe's key id.
pub const KEY_ID_LEN: usize = 8;

/// The length of a probe's nonce.
pub const NONCE_LEN: usize = 16;

/// The length of a probe's tag.
pub const TAG_LEN: usize = 16;

/// The length of a [Message::Probe] or [Message::ProbeReply] datagram: the
/// mark, the type, the key id, the nonce and the tag (42 bytes).
pub const PROBE_LEN: usize = 2 + KEY_ID_LEN + NONCE_LEN + TAG_LEN;

/// The body shared by a Probe and its ProbeReply:
///
/// ```text
/// +----------+----------+----------+
/// | key_id   | nonce    | tag      |
/// | 8 B      | 16 B     | 16 B     |
/// +----------+----------+----------+
/// ```
///
/// All three fields are public on the wire; none is secret. What they mean
/// and how the tag is computed is `zbolt::probe`'s business, not the wire's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeFields {
    /// Names the pair key, so a receiver finds it without trying every key.
    pub key_id: [u8; KEY_ID_LEN],
    /// Random per probe; a reply carries its probe's nonce.
    pub nonce: [u8; NONCE_LEN],
    /// A MAC over the nonce under the pair key.
    pub tag: [u8; TAG_LEN],
}

/// A ZBOLT message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    /// Opens the sender's NAT toward the destination. Carries nothing: no
    /// identity, no address. A received punch is counted and dropped.
    Punch,
    /// Asks a peer's LAN candidate to prove it holds the pair key.
    Probe(ProbeFields),
    /// The answer to a Probe: the probe's nonce, tagged under the pair key.
    ProbeReply(ProbeFields),
}

/// Why a datagram is not a ZBOLT message this Zode understands. The two
/// cases are counted apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Not a well-formed ZBOLT datagram: the wrong mark, a type byte with the
    /// high bit clear, or the wrong length for its type.
    Malformed,
    /// A well-formed type byte that this Zode does not know.
    UnknownType,
}

/// Encode a message as the datagram that carries it. The types differ in
/// length, so the result is a `Vec`.
pub fn encode(message: Message) -> Vec<u8> {
    match message {
        Message::Punch => vec![ZPI_ZBOLT, TYPE_PUNCH],
        Message::Probe(fields) => encode_probe(TYPE_PROBE, &fields),
        Message::ProbeReply(fields) => encode_probe(TYPE_PROBE_REPLY, &fields),
    }
}

/// Encode the 42-byte datagram of a Probe or ProbeReply: the mark,
/// `msg_type`, then the key id, the nonce and the tag.
fn encode_probe(msg_type: u8, fields: &ProbeFields) -> Vec<u8> {
    let mut datagram = Vec::with_capacity(PROBE_LEN);
    datagram.extend_from_slice(&[ZPI_ZBOLT, msg_type]);
    datagram.extend_from_slice(&fields.key_id);
    datagram.extend_from_slice(&fields.nonce);
    datagram.extend_from_slice(&fields.tag);
    datagram
}

/// Decode a datagram as a ZBOLT message. Any length other than exactly what
/// the type requires is [WireError::Malformed].
pub fn decode(datagram: &[u8]) -> Result<Message, WireError> {
    let [mark, msg_type, ..] = *datagram else {
        return Err(WireError::Malformed);
    };
    if mark != ZPI_ZBOLT || msg_type & TYPE_HIGH_BIT == 0 {
        return Err(WireError::Malformed);
    }
    match msg_type {
        TYPE_PUNCH if datagram.len() == PUNCH_LEN => Ok(Message::Punch),
        TYPE_PROBE => decode_probe_fields(datagram).map(Message::Probe),
        TYPE_PROBE_REPLY => decode_probe_fields(datagram).map(Message::ProbeReply),
        TYPE_PUNCH => Err(WireError::Malformed),
        _ => Err(WireError::UnknownType),
    }
}

/// Split the body of a Probe or ProbeReply datagram into its fields. The
/// datagram must be exactly [PROBE_LEN] bytes, else it is
/// [WireError::Malformed].
fn decode_probe_fields(datagram: &[u8]) -> Result<ProbeFields, WireError> {
    let body: &[u8; PROBE_LEN - 2] = datagram
        .get(2..)
        .and_then(|body| body.try_into().ok())
        .ok_or(WireError::Malformed)?;
    let (key_id, rest) = body.split_at(KEY_ID_LEN);
    let (nonce, tag) = rest.split_at(NONCE_LEN);
    // The three lengths add up to the body's, so these conversions cannot
    // fail; mapping the error keeps this path free of panics regardless.
    Ok(ProbeFields {
        key_id: key_id.try_into().map_err(|_| WireError::Malformed)?,
        nonce: nonce.try_into().map_err(|_| WireError::Malformed)?,
        tag: tag.try_into().map_err(|_| WireError::Malformed)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A punch encodes as exactly the mark and the punch type, and decodes
    /// back to a punch.
    #[test]
    fn test_punch_round_trip() {
        let bytes = encode(Message::Punch);
        assert_eq!(bytes, [0x5A, 0x80]);
        assert_eq!(bytes.len(), PUNCH_LEN);
        assert_eq!(decode(&bytes), Ok(Message::Punch));
    }

    /// A punch is exactly 2 bytes; every other length is malformed.
    #[test]
    fn test_punch_of_any_other_length_is_malformed() {
        let long = [0x5Au8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for datagram in [&[][..], &[0x5A], &[0x5A, 0x80, 0], &long[..]] {
            assert_eq!(decode(datagram), Err(WireError::Malformed), "{datagram:?}");
        }
    }

    /// A Probe with every field set to a distinct byte, so a misplaced field
    /// shows in the encoding.
    fn sample_fields() -> ProbeFields {
        ProbeFields {
            key_id: [0x11; KEY_ID_LEN],
            nonce: [0x22; NONCE_LEN],
            tag: [0x33; TAG_LEN],
        }
    }

    /// The datagram `sample_fields` encodes to under `msg_type`: the mark,
    /// the type, then key id, nonce and tag in that order.
    fn sample_datagram(msg_type: u8) -> Vec<u8> {
        let mut bytes = vec![0x5A, msg_type];
        bytes.extend_from_slice(&[0x11; KEY_ID_LEN]);
        bytes.extend_from_slice(&[0x22; NONCE_LEN]);
        bytes.extend_from_slice(&[0x33; TAG_LEN]);
        bytes
    }

    /// A Probe encodes as 42 bytes, `[0x5A, 0x81, key_id, nonce, tag]`, and
    /// decodes back to the same Probe.
    #[test]
    fn test_probe_round_trip() {
        let bytes = encode(Message::Probe(sample_fields()));
        assert_eq!(bytes.len(), PROBE_LEN);
        assert_eq!(PROBE_LEN, 42);
        assert_eq!(bytes, sample_datagram(0x81));
        assert_eq!(decode(&bytes), Ok(Message::Probe(sample_fields())));
    }

    /// A ProbeReply encodes as 42 bytes, `[0x5A, 0x82, key_id, nonce, tag]`,
    /// and decodes back to the same ProbeReply.
    #[test]
    fn test_probe_reply_round_trip() {
        let bytes = encode(Message::ProbeReply(sample_fields()));
        assert_eq!(bytes.len(), PROBE_LEN);
        assert_eq!(bytes, sample_datagram(0x82));
        assert_eq!(decode(&bytes), Ok(Message::ProbeReply(sample_fields())));
    }

    /// A Probe or ProbeReply is exactly 42 bytes; every other length is
    /// malformed.
    #[test]
    fn test_probe_of_any_other_length_is_malformed() {
        for msg_type in [0x81, 0x82] {
            let full = sample_datagram(msg_type);
            let mut long = full.clone();
            long.extend_from_slice(&[0u8; 200]);
            for len in [2, PROBE_LEN - 1] {
                let datagram = &full[..len];
                assert_eq!(decode(datagram), Err(WireError::Malformed), "{datagram:?}");
            }
            let mut one_more = full.clone();
            one_more.push(0);
            for datagram in [&one_more[..], &long[..]] {
                assert_eq!(decode(datagram), Err(WireError::Malformed), "{datagram:?}");
            }
        }
    }

    /// A type with the high bit set that this Zode does not know is an
    /// unknown type, whatever its length.
    #[test]
    fn test_unknown_high_bit_type_is_unknown_type() {
        for datagram in [&[0x5A, 0x83][..], &[0x5A, 0xFF, 1, 2, 3]] {
            assert_eq!(
                decode(datagram),
                Err(WireError::UnknownType),
                "{datagram:?}"
            );
        }
    }

    /// A type byte with the high bit clear is malformed: it could be steered
    /// as a ZDP packet type.
    #[test]
    fn test_type_with_high_bit_clear_is_malformed() {
        for datagram in [[0x5A, 0x00], [0x5A, 0x7F]] {
            assert_eq!(decode(&datagram), Err(WireError::Malformed), "{datagram:?}");
        }
    }

    /// A datagram without the ZBOLT mark is malformed.
    #[test]
    fn test_wrong_mark_is_malformed() {
        assert_eq!(decode(&[0x00, 0x80]), Err(WireError::Malformed));
    }
}
