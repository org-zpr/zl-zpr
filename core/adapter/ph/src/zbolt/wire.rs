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

/// The length of a [Message::Punch] datagram: the mark and the type, no body.
pub const PUNCH_LEN: usize = 2;

/// A ZBOLT message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    /// Opens the sender's NAT toward the destination. Carries nothing: no
    /// identity, no address. A received punch is counted and dropped.
    Punch,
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

/// Encode a message as the datagram that carries it.
// Nothing in the `ph` binary sends a ZBOLT message until the Puncher
// (zl-zipline#331); the tests and the fuzz target use it now.
#[allow(dead_code)]
pub fn encode(message: Message) -> [u8; PUNCH_LEN] {
    match message {
        Message::Punch => [ZPI_ZBOLT, TYPE_PUNCH],
    }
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
        TYPE_PUNCH => Err(WireError::Malformed),
        _ => Err(WireError::UnknownType),
    }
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

    /// A type with the high bit set that is not a punch is an unknown type,
    /// whatever its length.
    #[test]
    fn test_unknown_high_bit_type_is_unknown_type() {
        for datagram in [&[0x5A, 0x81][..], &[0x5A, 0xFF, 1, 2, 3]] {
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
