//! ZBOLT (ZPR Bootstrap and Overlay Link Traversal): the substrate-level
//! protocol that opens a NAT's return path so two Zodes behind NATs can bring
//! up the direct link policy says they should have (docs/ZBOLT.md).
//!
//! ZBOLT shares the ZDP socket. Every ZBOLT datagram starts with the reserved
//! ZPI [ZPI_ZBOLT](zpr::packet_info::ZPI_ZBOLT), so substrate ingress can
//! tell it from ZDP by its first byte alone, before any ZDP processing.
//!
//! The module keeps its concerns apart:
//!
//! - [wire]: encoding and decoding ZBOLT datagrams. Pure functions, no I/O.
//! - Receiving: classifying, counting and dropping a received datagram.
//!
//! Whether a path should be opened is the link layer's decision, not
//! ZBOLT's.

pub mod wire;
