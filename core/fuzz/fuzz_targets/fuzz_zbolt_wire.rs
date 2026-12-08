//! Fuzz ZBOLT's handling of a received datagram (docs/ZBOLT.md, "Wire
//! format" and "Receiving").
//!
//! 1. The wire decoder: any input must decode without panicking, and
//!    anything that decodes must encode back to exactly the input: the
//!    decoder accepts nothing but canonical datagrams.
//! 2. Receiving: with an answering window open under a fixed pair key and
//!    a probe run started toward the fixed source, `zbolt::receive` must
//!    not panic, and any reply it returns must be a
//!    ProbeReply of exactly the input's length carrying the input's nonce
//!    (H3: no amplification, an answer only to that probe). The `probe`
//!    seed is valid under the fixed key, so the fuzzer starts inside the
//!    answering path; the `probe_reply` seed is well formed under it and
//!    reaches reply verification (run nonces are random, so it is
//!    rejected).
#![no_main]
use libfuzzer_sys::fuzz_target;
use ph::counters::FastpathCounters;
use ph::zbolt::{self, probe::PairKey, wire};
use std::net::SocketAddr;

/// The pair key the answering window is open under. The `probe` seed is a
/// Probe under it with nonce `[2; 16]`.
const FUZZ_KEY: [u8; 32] = [1; 32];

fuzz_target!(|data: &[u8]| {
    let decoded = wire::decode(data);
    if let Ok(message) = decoded {
        assert_eq!(&wire::encode(message)[..], data);
    }

    let probes = zbolt::Probes::default();
    probes
        .answering
        .open("peer", PairKey::from_bytes(&FUZZ_KEY));
    let src = SocketAddr::from(([10, 0, 0, 2], 5000));
    let mut run = probes
        .runs
        .start("peer", PairKey::from_bytes(&FUZZ_KEY), src);
    while run.next_probe().is_some() {}
    let counters = FastpathCounters::default();
    if let Some(reply) = zbolt::receive(data, src, &probes, &counters) {
        assert_eq!(wire::encode(reply).len(), data.len());
        let (wire::Message::ProbeReply(reply), Ok(wire::Message::Probe(probe))) = (reply, decoded)
        else {
            panic!("a reply that is not a ProbeReply to a Probe: {reply:?}");
        };
        assert_eq!(reply.nonce, probe.nonce);
    }
});
