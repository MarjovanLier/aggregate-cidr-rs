//! Any text: `Cidr::from_str` never panics, and a block it accepts has no host bits set and
//! reads back from its own text as the same block.

#![no_main]

use aggregate_cidr::Cidr;
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

fuzz_target!(|text: &str| {
    let Ok(cidr) = text.parse::<Cidr>() else {
        return;
    };
    let (bits, width) = match cidr.addr() {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()), 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    };
    let host = width - u32::from(cidr.prefix());
    let host_mask = u128::MAX.checked_shr(128 - host).unwrap_or(0);
    assert_eq!(bits & host_mask, 0, "{text:?} gave {cidr} with host bits set");
    let again: Cidr = cidr.to_string().parse().expect("a block's own text parses");
    assert_eq!(again, cidr, "{text:?} gave {cidr}, whose text reads back as {again}");
});
