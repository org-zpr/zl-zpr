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
//! 3. Reply verification: the valid ProbeReply to the run's first probe,
//!    with the input XORed into it, is received from the run's LAN peer.
//!    The run may verify only if the input left the reply unchanged: no
//!    altered reply is accepted.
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

    // Stage 3: a fresh run, its first probe answered by a peer under the
    // same key, the answer altered by the input.
    let probes = zbolt::Probes::default();
    let mut run = probes
        .runs
        .start("peer", PairKey::from_bytes(&FUZZ_KEY), src);
    let Some(wire::Message::Probe(probe)) = run.next_probe() else {
        panic!("a new run mints a probe");
    };
    let peer = zbolt::probe::Answering::default();
    peer.open("us", PairKey::from_bytes(&FUZZ_KEY));
    let reply = peer
        .answer(&probe)
        .expect("the peer answers our probe")
        .reply;
    let valid = wire::encode(wire::Message::ProbeReply(reply));
    let mut altered = valid.clone();
    for (byte, flip) in altered.iter_mut().zip(data) {
        *byte ^= flip;
    }
    zbolt::receive(&altered, src, &probes, &counters);
    if run.is_verified() {
        assert_eq!(altered, valid, "an altered reply verified");
    }
});
