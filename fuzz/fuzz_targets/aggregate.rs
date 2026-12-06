//! Any set of blocks: `aggregate` covers exactly the addresses its input covers, in address
//! order, IPv4 first, with no two blocks overlapping and no block that could be doubled inside
//! the covered space, and running it again changes nothing.
//!
//! The input is read 18 bytes per block: a flag byte, 16 address bytes and a prefix byte. Flag
//! bit 0 picks IPv6; flag bit 1 keeps the block among the first 256 addresses with a long
//! prefix, so blocks meet and merge often (random 128-bit addresses never would).

#![no_main]

use aggregate_cidr::{Cidr, aggregate};
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The block's family and first and last address, as numbers.
fn span(cidr: &Cidr) -> (bool, u128, u128) {
    let (v6, bits, width) = match cidr.addr() {
        IpAddr::V4(v4) => (false, u128::from(v4.to_bits()), 32),
        IpAddr::V6(v6) => (true, v6.to_bits(), 128),
    };
    let host = width - u32::from(cidr.prefix());
    (v6, bits, bits | u128::MAX.checked_shr(128 - host).unwrap_or(0))
}

/// Sorted spans with every overlapping or touching pair joined.
fn union(mut spans: Vec<(bool, u128, u128)>) -> Vec<(bool, u128, u128)> {
    spans.sort_unstable();
    let mut joined: Vec<(bool, u128, u128)> = Vec::new();
    for (v6, start, end) in spans {
        match joined.last_mut() {
            Some(last) if last.0 == v6 && (last.2 == u128::MAX || start <= last.2 + 1) => {
                last.2 = last.2.max(end);
            }
            _ => joined.push((v6, start, end)),
        }
    }
    joined
}

fuzz_target!(|data: &[u8]| {
    let blocks: Vec<Cidr> = data
        .chunks_exact(18)
        .map(|record| {
            let (flag, rest) = record.split_first().unwrap();
            let (address, prefix) = rest.split_at(16);
            let v6 = flag & 1 == 1;
            let width: u8 = if v6 { 128 } else { 32 };
            let (bits, prefix) = if flag & 2 == 2 {
                (u128::from(address[0]), width - prefix[0] % 9)
            } else {
                (u128::from_be_bytes(address.try_into().unwrap()), prefix[0] % (width + 1))
            };
            let addr = if v6 {
                IpAddr::V6(Ipv6Addr::from_bits(bits))
            } else {
                IpAddr::V4(Ipv4Addr::from_bits(bits as u32))
            };
            Cidr::new(addr, prefix).unwrap()
        })
        .collect();

    let out = aggregate(blocks.clone());
    let covered = union(blocks.iter().map(span).collect());
    let spans: Vec<_> = out.iter().map(span).collect();

    // Exactly the same addresses.
    assert_eq!(union(spans.clone()), covered, "{blocks:?} gave {out:?}");
    // In order, IPv4 first, never overlapping.
    for pair in spans.windows(2) {
        assert!(pair[0].0 < pair[1].0 || (pair[0].0 == pair[1].0 && pair[0].2 < pair[1].1));
    }
    // Fewest blocks: no block's parent lies wholly inside the covered space.
    for (cidr, &(v6, start, _)) in out.iter().zip(&spans) {
        if cidr.prefix() == 0 {
            continue;
        }
        let width: u32 = if v6 { 128 } else { 32 };
        let parent_host = width - u32::from(cidr.prefix()) + 1;
        let parent_mask = u128::MAX.checked_shr(128 - parent_host).unwrap_or(0);
        let (parent_start, parent_end) = (start & !parent_mask, start | parent_mask);
        let inside = covered
            .iter()
            .any(|&(f, s, e)| f == v6 && s <= parent_start && parent_end <= e);
        assert!(!inside, "{cidr} could be doubled in {out:?}");
    }
    // Running it again changes nothing.
    assert_eq!(aggregate(out.clone()), out);
});
