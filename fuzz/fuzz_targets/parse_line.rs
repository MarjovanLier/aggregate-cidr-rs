//! Any line: `parse_line` never panics, every block it returns has no host bits set, and its
//! text reads back as the same block.

#![no_main]

use aggregate_cidr::{Cidr, parse_line};
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

fuzz_target!(|line: &str| {
    let Ok(cidrs) = parse_line(line) else {
        return;
    };
    for cidr in cidrs {
        let width: u32 = if cidr.addr().is_ipv6() { 128 } else { 32 };
        let host = width - u32::from(cidr.prefix());
        let bits = match cidr.addr() {
            IpAddr::V4(v4) => u128::from(v4.to_bits()),
            IpAddr::V6(v6) => v6.to_bits(),
        };
        let host_mask = u128::MAX.checked_shr(128 - host).unwrap_or(0);
        assert_eq!(bits & host_mask, 0, "{line:?} gave {cidr} with host bits set");
        let text = cidr.to_string();
        let again: Cidr = text.parse().expect("a block's own text parses");
        assert_eq!(again, cidr, "{line:?} gave {cidr}, whose text reads back as {again}");
    }
});
