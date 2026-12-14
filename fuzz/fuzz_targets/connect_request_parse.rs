#![no_main]
use libfuzzer_sys::fuzz_target;
use opentun_edge::parse_host_port;

fuzz_target!(|data: &[u8]| {
    // CONNECT target host:port parsing must never panic on arbitrary input.
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_host_port(s);
    }
});
