#![no_main]
use libfuzzer_sys::fuzz_target;
use opentun_core::dns::{dns_query_name, parse_dns_query_name};

fuzz_target!(|data: &[u8]| {
    // DNS wire parsing must never panic on arbitrary input.
    let _ = dns_query_name(data);
    let _ = parse_dns_query_name(data);
});
