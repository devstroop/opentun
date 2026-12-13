#![no_main]
use libfuzzer_sys::fuzz_target;
use opentun_edge::parse_http_request_head_bytes;

fuzz_target!(|data: &[u8]| {
    // HTTP request head parsing must never panic on arbitrary input.
    let _ = parse_http_request_head_bytes(data);
});
