#![no_main]
use libfuzzer_sys::fuzz_target;
use opentun_edge::parse_socks5_request;

fuzz_target!(|data: &[u8]| {
    // SOCKS5 request parsing must never panic on arbitrary input.
    let _ = parse_socks5_request(data);
});
