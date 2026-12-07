//! Fuzz the ZBOLT wire decoder (docs/ZBOLT.md, "Wire format"). Any input
//! must decode without panicking, and anything that decodes must encode back
//! to exactly the input: the decoder accepts nothing but canonical datagrams.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ph::zbolt::wire;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = wire::decode(data) {
        assert_eq!(&wire::encode(message)[..], data);
    }
});
