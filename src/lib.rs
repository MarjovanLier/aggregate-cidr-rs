//! Combine IP address blocks into the smallest set of CIDR prefixes.
//!
//! A Rust port of the Go `aggregate-cidr` tool, which was inspired by the Perl script
//! `aggregate-cidr-addresses` by Mark Suter. Overlapping and adjacent blocks merge; IPv4 and
//! IPv6 are kept apart.
//!
//! [`parse_line`] reads one line in any of these formats: `192.168.1.0/24`, `192.168.1.1`,
//! `192.168.1.*`, `2001:db8::*`, `192.168.1.1-192.168.1.20`, `192.168.1.0-255` and
//! `192.168.1.0 255.255.255.0`. A `#` or `;` starts a comment. [`aggregate`] combines the
//! blocks.
//!
//! ```
//! use aggregate_cidr::{aggregate, parse_line};
//!
//! let mut blocks = Vec::new();
//! for line in ["192.168.0.*", "192.168.1.0/24 ; office", "10.0.0.1"] {
//!     blocks.extend(parse_line(line)?);
//! }
//! let combined: Vec<String> = aggregate(blocks).iter().map(ToString::to_string).collect();
//! assert_eq!(combined, ["10.0.0.1/32", "192.168.0.0/23"]);
//! # Ok::<(), aggregate_cidr::Error>(())
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An IP network: an address with its host bits cleared, and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    /// The network address; host bits are always zero.
    addr: IpAddr,
    /// Network bits: at most 32 for IPv4, 128 for IPv6.
    prefix: u8,
}

/// Why a line or a block could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl Cidr {
    /// The network holding `addr` with `prefix` network bits; host bits in `addr` are cleared.
    ///
    /// # Errors
    ///
    /// When `prefix` is longer than the address (over 32 for IPv4, over 128 for IPv6).
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, Error> {
        let host = width(addr.is_ipv6())
            .checked_sub(u32::from(prefix))
            .ok_or_else(|| Error(format!("invalid CIDR \"{addr}/{prefix}\"")))?;
        Ok(network(addr, host))
    }

    /// The network address.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The number of network bits.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// The first address, as a number.
    fn first(&self) -> u128 {
        to_bits(self.addr)
    }

    /// The last address, as a number.
    fn last(&self) -> u128 {
        // The host bits of `first` are zero, so adding the mask sets them and cannot carry.
        self.first() + low_mask(width(self.addr.is_ipv6()) - u32::from(self.prefix))
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Cidr {
    type Err = Error;

    /// Reads `address/prefix`, or a plain address as a single-address block.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || Error(format!("invalid CIDR {s:?}"));
        let (ip, prefix) = s.split_once('/').map_or((s, None), |(ip, p)| (ip, Some(p)));
        let addr: IpAddr = ip.parse().map_err(|_| invalid())?;
        let prefix: u8 = match prefix {
            None if addr.is_ipv6() => 128,
            None => 32,
            // u8::from_str also takes a leading `+`; a prefix is digits only.
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().map_err(|_| invalid())?,
            Some(_) => return Err(invalid()),
        };
        // `::ffff:1.2.3.4` is the IPv4 host 1.2.3.4 written as IPv6; the Go tool reads it so.
        if let IpAddr::V6(v6) = addr
            && let Some(v4) = v6.to_ipv4_mapped()
            && let Some(v4_prefix) = prefix.checked_sub(96)
        {
            return Self::new(IpAddr::V4(v4), v4_prefix).map_err(|_| invalid());
        }
        Self::new(addr, prefix).map_err(|_| invalid())
    }
}

/// Reads one input line as zero or more blocks. Blank and comment-only lines give none; a
/// range that is not one prefix gives several.
///
/// # Errors
///
/// When the line holds no valid block in any supported format; the message says why.
pub fn parse_line(line: &str) -> Result<Vec<Cidr>, Error> {
    let text = line.split(['#', ';']).next().unwrap_or_default();
    let mut words = text.split_whitespace();
    let Some(first) = words.next() else {
        return Ok(Vec::new());
    };
    // A second word that looks like an address is a netmask; any other word is a note, as in
    // `1.2.3.4<TAB>443<TAB>malware`, and only the first word counts.
    if let Some(mask) = words.next()
        && mask.contains(['.', ':'])
        && !first.contains(['/', '-', '*'])
    {
        return parse_netmask(first, mask).map(|cidr| vec![cidr]);
    }
    if first.contains('*') {
        return parse_wildcard(first).map(|cidr| vec![cidr]);
    }
    if let Some((start, end)) = first.rsplit_once('-') {
        return parse_range(start, end);
    }
    first.parse().map(|cidr| vec![cidr])
}

/// Merges overlapping and adjacent blocks and returns the fewest prefixes that cover exactly
/// the same addresses: IPv4 first, then IPv6, each in address order.
#[must_use]
pub fn aggregate<I: IntoIterator<Item = Cidr>>(cidrs: I) -> Vec<Cidr> {
    let mut ranges: Vec<(bool, u128, u128)> = cidrs
        .into_iter()
        .map(|c| (c.addr.is_ipv6(), c.first(), c.last()))
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(bool, u128, u128)> = Vec::with_capacity(ranges.len());
    for (v6, start, end) in ranges {
        match merged.last_mut() {
            // No next address after the top one, so nothing can start outside it.
            Some((last_v6, _, last_end))
                if *last_v6 == v6 && last_end.checked_add(1).is_none_or(|next| start <= next) =>
            {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((v6, start, end)),
        }
    }
    merged
        .into_iter()
        .flat_map(|(v6, start, end)| range_to_cidrs(start, end, v6))
        .collect()
}

/// `192.168.1.*` (whole trailing octets only) or `2001:db8::*` (whole trailing groups).
fn parse_wildcard(s: &str) -> Result<Cidr, Error> {
    let invalid = || Error(format!("invalid wildcard format {s:?}"));
    if s.contains(':') {
        let head = s
            .strip_suffix('*')
            .ok_or_else(invalid)?
            .trim_end_matches(':');
        // A `*` or `::` left in `head` makes the `{head}::` below an invalid address, so
        // `2001::db8:*` fails there instead of silently losing a group.
        let groups = if head.is_empty() {
            0
        } else {
            head.split(':').count()
        };
        return format!("{head}::/{}", groups * 16)
            .parse()
            .map_err(|_| invalid());
    }
    let octets: Vec<&str> = s.split('.').collect();
    let fixed = octets.iter().take_while(|o| **o != "*").count();
    if octets.len() != 4 || fixed == 4 || octets.iter().skip(fixed).any(|o| *o != "*") {
        return Err(invalid());
    }
    let base: Vec<&str> = octets
        .into_iter()
        .take(fixed)
        .chain(["0"; 4])
        .take(4)
        .collect();
    format!("{}/{}", base.join("."), fixed * 8)
        .parse()
        .map_err(|_| invalid())
}

/// `start-end` with two full addresses, or `192.168.1.0-255` with only the last octet.
fn parse_range(start: &str, end: &str) -> Result<Vec<Cidr>, Error> {
    let first: IpAddr = start
        .parse()
        .map_err(|_| Error(format!("invalid range start IP {start:?}")))?;
    let last: IpAddr = if let IpAddr::V4(v4) = first
        && !end.contains(['.', ':'])
    {
        let octet: u8 = end
            .parse()
            .map_err(|_| Error(format!("invalid short range end octet {end:?}")))?;
        let [a, b, c, _] = v4.octets();
        IpAddr::V4(Ipv4Addr::new(a, b, c, octet))
    } else {
        end.parse()
            .map_err(|_| Error(format!("invalid range end IP {end:?}")))?
    };
    if first.is_ipv6() != last.is_ipv6() {
        return Err(Error(format!(
            "invalid range: {first} and {last} are different IP versions"
        )));
    }
    if to_bits(first) > to_bits(last) {
        return Err(Error(format!("invalid range: start {first} > end {last}")));
    }
    Ok(range_to_cidrs(
        to_bits(first),
        to_bits(last),
        first.is_ipv6(),
    ))
}

/// `192.168.1.0 255.255.255.0`; the mask must be one run of 1-bits, then 0-bits.
fn parse_netmask(ip: &str, mask: &str) -> Result<Cidr, Error> {
    let addr: IpAddr = ip
        .parse()
        .map_err(|_| Error(format!("invalid IP in netmask notation {ip:?}")))?;
    let mask_addr: IpAddr = mask
        .parse()
        .map_err(|_| Error(format!("invalid netmask {mask:?}")))?;
    let invalid = || Error(format!("invalid netmask {mask:?}: not a valid mask"));
    if addr.is_ipv6() != mask_addr.is_ipv6() {
        return Err(invalid());
    }
    let host = mask_host_bits(to_bits(mask_addr), mask_addr.is_ipv6()).ok_or_else(invalid)?;
    Ok(network(addr, host))
}

/// The host bits of a netmask that is one run of 1-bits then 0-bits; `None` for any other.
fn mask_host_bits(mask: u128, v6: bool) -> Option<u32> {
    // Move the mask to the top of 128 bits, so one check covers both families. The shifted
    // IPv4 mask has 96 zero bits below it, so its 1-bits never exceed 32.
    let top = mask << (128 - width(v6));
    (top.leading_ones() + top.trailing_zeros() == 128).then(|| width(v6) - top.leading_ones())
}

/// Cuts the inclusive range `start..=end` into the fewest aligned blocks, lowest first.
fn range_to_cidrs(mut start: u128, end: u128, v6: bool) -> Vec<Cidr> {
    let mut cidrs = Vec::new();
    loop {
        let host = first_block(start, end, v6);
        cidrs.push(cidr_at(start, host, v6));
        // `start` is aligned to the block, so the sum sets its host bits and cannot carry.
        let block_end = start + low_mask(host);
        if block_end >= end {
            return cidrs;
        }
        start = block_end + 1;
    }
}

/// Host bits of the biggest block that starts on `start` and ends by `end` (`start <= end`).
fn first_block(start: u128, end: u128, v6: bool) -> u32 {
    // The biggest block that fits in what is left. The address count of the whole IPv6
    // space does not fit in a u128, so that case gives 128 directly.
    let fits = (end - start).checked_add(1).map_or(128, u128::ilog2);
    // The block must also start on `start`. Zero is aligned to every block size.
    fits.min(start.trailing_zeros()).min(width(v6))
}

/// The block of `host` host bits that holds `addr`.
fn network(addr: IpAddr, host: u32) -> Cidr {
    cidr_at(to_bits(addr) & !low_mask(host), host, addr.is_ipv6())
}

/// The block at `bits` with `host` host bits; `bits` must be aligned to it.
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "an IPv4 address fits in 32 bits and a prefix length is at most 128"
)]
const fn cidr_at(bits: u128, host: u32, v6: bool) -> Cidr {
    let addr = if v6 {
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    } else {
        IpAddr::V4(Ipv4Addr::from_bits(bits as u32))
    };
    Cidr {
        addr,
        prefix: (width(v6) - host) as u8,
    }
}

/// Address width in bits.
const fn width(v6: bool) -> u32 {
    if v6 { 128 } else { 32 }
}

/// The address as a number.
fn to_bits(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// A number with the lowest `host` bits set (0 to 128).
fn low_mask(host: u32) -> u128 {
    u128::MAX.checked_shr(128 - host).unwrap_or(0)
}

/// Kani proofs of the integer core, run by hand (not in CI) to find inputs the unit and
/// feature tests miss: one at a time, `scripts/kani.sh --harness NAME`. They prove the small
/// integer steps only; error text, `Vec` and sorting pushed Kani past a 2 GB cap.
#[cfg(kani)]
mod proofs {
    use super::{first_block, low_mask, mask_host_bits, network, to_bits, width};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// Every host count from 0 to 128 gives a mask of exactly that many low bits.
    #[kani::proof]
    fn low_mask_sets_exactly_the_low_bits() {
        let host: u32 = kani::any_where(|h| *h <= 128);
        let mask = low_mask(host);
        assert_eq!(mask.count_ones(), host);
        assert_eq!(mask.trailing_ones(), host);
    }

    /// The block `network` gives holds the address, starts on a block boundary, has the
    /// prefix asked for and is 2^host addresses long.
    fn check_network(addr: IpAddr, host: u32) {
        let cidr = network(addr, host);
        let bits = to_bits(addr);
        assert_eq!(u32::from(cidr.prefix()), width(addr.is_ipv6()) - host);
        assert_eq!(cidr.addr().is_ipv6(), addr.is_ipv6());
        assert_eq!(cidr.first() & low_mask(host), 0);
        assert_eq!(cidr.last() - cidr.first(), low_mask(host));
        assert!(cidr.first() <= bits && bits <= cidr.last());
    }

    /// Any IPv4 address with any block size.
    #[kani::proof]
    fn network_holds_the_address_v4() {
        let host: u32 = kani::any_where(|h| *h <= 32);
        kani::cover!(host == 32, "the whole space");
        check_network(IpAddr::V4(Ipv4Addr::from_bits(kani::any())), host);
    }

    /// Any IPv6 address with any block size.
    #[kani::proof]
    fn network_holds_the_address_v6() {
        let host: u32 = kani::any_where(|h| *h <= 128);
        kani::cover!(host == 128, "the whole space");
        check_network(IpAddr::V6(Ipv6Addr::from_bits(kani::any())), host);
    }

    /// The first block of `start..=end` starts on `start`, on its own boundary, ends by
    /// `end`, and is the biggest such block: twice its size is either off a boundary or past
    /// `end`. `range_to_cidrs` repeats this step from the address after the block, so its
    /// blocks tile the range, and the greedy biggest-first cut gives the fewest blocks.
    fn check_first_block(start: u128, end: u128, v6: bool) {
        let host = first_block(start, end, v6);
        assert!(host <= width(v6));
        assert_eq!(start & low_mask(host), 0);
        assert!(start | low_mask(host) <= end);
        if host < width(v6) {
            let doubled = low_mask(host + 1);
            assert!(start & doubled != 0 || start | doubled > end);
        }
    }

    /// Any IPv4 range.
    #[kani::proof]
    fn first_block_is_the_biggest_that_fits_v4() {
        let (start, end): (u32, u32) = (kani::any(), kani::any());
        kani::assume(start <= end);
        kani::cover!(start == 0 && end == u32::MAX, "the whole space");
        check_first_block(u128::from(start), u128::from(end), false);
    }

    /// Any IPv6 range.
    #[kani::proof]
    fn first_block_is_the_biggest_that_fits_v6() {
        let (start, end): (u128, u128) = (kani::any(), kani::any());
        kani::assume(start <= end);
        kani::cover!(start == 0 && end == u128::MAX, "the whole space");
        check_first_block(start, end, true);
    }

    /// Any 32-bit mask: accepted exactly when it is 1-bits then 0-bits, and then the host
    /// bits are its 0-bits. `!mask` of such a mask is a run of low 1-bits, which adding 1
    /// turns into one bit above them.
    #[kani::proof]
    fn mask_host_bits_accepts_only_contiguous_masks_v4() {
        let mask: u32 = kani::any();
        let low = !mask;
        let contiguous = low & low.wrapping_add(1) == 0;
        kani::cover!(!contiguous, "a mask with a gap");
        assert_eq!(
            mask_host_bits(u128::from(mask), false),
            contiguous.then(|| low.count_ones())
        );
    }

    /// Any 128-bit mask, the same rule.
    #[kani::proof]
    fn mask_host_bits_accepts_only_contiguous_masks_v6() {
        let mask: u128 = kani::any();
        let low = !mask;
        let contiguous = low & low.wrapping_add(1) == 0;
        kani::cover!(!contiguous, "a mask with a gap");
        assert_eq!(
            mask_host_bits(mask, true),
            contiguous.then(|| low.count_ones())
        );
    }
}
