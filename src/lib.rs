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

/// Builds an error from its message. Every message goes through here, so a Kani proof can
/// swap this one function for a stub and skip std's formatting code, which otherwise costs
/// gigabytes on each error path.
fn error(message: fmt::Arguments<'_>) -> Error {
    Error(message.to_string())
}

impl Cidr {
    /// The network holding `addr` with `prefix` network bits; host bits in `addr` are cleared.
    ///
    /// # Errors
    ///
    /// When `prefix` is longer than the address (over 32 for IPv4, over 128 for IPv6).
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, Error> {
        block(addr, prefix).ok_or_else(|| error(format_args!("invalid CIDR \"{addr}/{prefix}\"")))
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
        let invalid = || error(format_args!("invalid CIDR {s:?}"));
        let (ip, prefix) = split_first(s, b'/').map_or((s, None), |(ip, p)| (ip, Some(p)));
        let addr: IpAddr = ip.parse().map_err(|_| invalid())?;
        let prefix: u8 = match prefix {
            None if addr.is_ipv6() => 128,
            None => 32,
            // u8::from_str also takes a leading `+`; a prefix is digits only.
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().map_err(|_| invalid())?,
            Some(_) => return Err(invalid()),
        };
        block(addr, prefix).ok_or_else(invalid)
    }
}

/// Reads one input line as zero or more blocks. Blank and comment-only lines give none; a
/// range that is not one prefix gives several.
///
/// # Errors
///
/// When the line holds no valid block in any supported format; the message says why.
pub fn parse_line(line: &str) -> Result<Vec<Cidr>, Error> {
    let text = before_any(line, b"#;");
    let mut words = text.split_whitespace();
    let Some(first) = words.next() else {
        return Ok(Vec::new());
    };
    // A second word that looks like an address is a netmask; any other word is a note, as in
    // `1.2.3.4<TAB>443<TAB>malware`, and only the first word counts.
    if let Some(mask) = words.next()
        && has_any(mask, b".:")
        && !has_any(first, b"/-*")
    {
        return parse_netmask(first, mask).map(|cidr| vec![cidr]);
    }
    if has_any(first, b"*") {
        return parse_wildcard(first).map(|cidr| vec![cidr]);
    }
    if let Some((start, end)) = split_last(first, b'-') {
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
    let parsed = if has_any(s, b":") {
        wildcard_v6(s.as_bytes())
    } else {
        wildcard_v4(s.as_bytes())
    };
    parsed.ok_or_else(|| error(format_args!("invalid wildcard format {s:?}")))
}

// The two wildcard readers parse the fixed part by hand, by the rules std's address parser
// applies, instead of building `10.0.0.0/8` as text and parsing that: the `Vec`, `join` and
// `format!` they replace put each wildcard proof past an 8 GB Kani cap.

/// `10.*.*.*`: fixed octets, then only `*`, four parts in all, at least one `*`.
fn wildcard_v4(text: &[u8]) -> Option<Cidr> {
    let mut octets = [0_u8; 4];
    let (mut fixed, mut parts, mut star) = (0_u8, 0_usize, false);
    for part in text.split(|b| *b == b'.') {
        parts += 1;
        if part == b"*" {
            star = true;
        } else if star {
            return None;
        } else {
            *octets.get_mut(usize::from(fixed))? = decimal_octet(part)?;
            fixed += 1;
        }
    }
    (star && parts == 4).then(|| {
        network(
            IpAddr::V4(Ipv4Addr::from(octets)),
            32 - 8 * u32::from(fixed),
        )
    })
}

/// `2001:db8::*`: up to seven fixed groups, then `*`. Colons before the `*` are dropped, so
/// `2001:db8:*` reads the same; an empty group (`2001::db8:*`) is refused.
fn wildcard_v6(text: &[u8]) -> Option<Cidr> {
    let mut head = text.strip_suffix(b"*")?;
    while let Some(shorter) = head.strip_suffix(b":") {
        head = shorter;
    }
    let mut groups = [0_u16; 8];
    let mut fixed = 0_u8;
    if !head.is_empty() {
        for part in head.split(|b| *b == b':') {
            *groups.get_mut(usize::from(fixed))? = hex_group(part)?;
            fixed += 1;
        }
    }
    // Eight fixed groups leave nothing for the `*`.
    if fixed == 8 {
        return None;
    }
    block(IpAddr::V6(Ipv6Addr::from(groups)), 16 * fixed)
}

/// An IPv4 octet as std reads it: 1 to 3 decimal digits, no leading zero, at most 255.
fn decimal_octet(digits: &[u8]) -> Option<u8> {
    if digits.len() > 3 || matches!(digits, [] | [b'0', _, ..]) {
        return None;
    }
    let value = digits.iter().try_fold(0_u16, |value, digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + u16::from(digit - b'0'))
    })?;
    u8::try_from(value).ok()
}

/// An IPv6 group as std reads it: 1 to 4 hex digits, either case.
fn hex_group(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() || digits.len() > 4 {
        return None;
    }
    digits.iter().try_fold(0_u16, |value, digit| {
        let nibble = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return None,
        };
        Some(value * 16 + u16::from(nibble))
    })
}

/// `start-end` with two full addresses, or `192.168.1.0-255` with only the last octet.
fn parse_range(start: &str, end: &str) -> Result<Vec<Cidr>, Error> {
    let first: IpAddr = start
        .parse()
        .map_err(|_| error(format_args!("invalid range start IP {start:?}")))?;
    let last: IpAddr = if let IpAddr::V4(v4) = first
        && !has_any(end, b".:")
    {
        let octet: u8 = end
            .parse()
            .map_err(|_| error(format_args!("invalid short range end octet {end:?}")))?;
        let [a, b, c, _] = v4.octets();
        IpAddr::V4(Ipv4Addr::new(a, b, c, octet))
    } else {
        end.parse()
            .map_err(|_| error(format_args!("invalid range end IP {end:?}")))?
    };
    if first.is_ipv6() != last.is_ipv6() {
        return Err(error(format_args!(
            "invalid range: {first} and {last} are different IP versions"
        )));
    }
    if to_bits(first) > to_bits(last) {
        return Err(error(format_args!(
            "invalid range: start {first} > end {last}"
        )));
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
        .map_err(|_| error(format_args!("invalid IP in netmask notation {ip:?}")))?;
    let mask_addr: IpAddr = mask
        .parse()
        .map_err(|_| error(format_args!("invalid netmask {mask:?}")))?;
    let invalid = || error(format_args!("invalid netmask {mask:?}: not a valid mask"));
    if addr.is_ipv6() != mask_addr.is_ipv6() {
        return Err(invalid());
    }
    let host = mask_host_bits(to_bits(mask_addr), mask_addr.is_ipv6()).ok_or_else(invalid)?;
    Ok(network(addr, host))
}

// The text helpers below search with plain byte loops on purpose. The `str` pattern searches
// they replace (`contains`, `split_once`, `rsplit_once`, `split` on chars) cost the Kani proofs
// gigabytes: 4.7 GB for one `contains` on 10 bytes, and over 5 GB for a `split_once` that
// finds nothing. Every byte they look for is ASCII, so each split lands on a char boundary.

/// Whether `text` holds any of the ASCII bytes in `set`.
fn has_any(text: &str, set: &[u8]) -> bool {
    text.bytes().any(|b| set.contains(&b))
}

/// `text` up to the first of the ASCII bytes in `set`, or all of it.
fn before_any<'a>(text: &'a str, set: &[u8]) -> &'a str {
    text.bytes()
        .position(|b| set.contains(&b))
        .and_then(|at| text.get(..at))
        .unwrap_or(text)
}

/// `text` split around its first ASCII `byte`, as `split_once` does.
fn split_first(text: &str, byte: u8) -> Option<(&str, &str)> {
    let at = text.bytes().position(|b| b == byte)?;
    Some(split_around(text, at))
}

/// `text` split around its last ASCII `byte`, as `rsplit_once` does.
fn split_last(text: &str, byte: u8) -> Option<(&str, &str)> {
    let at = text.bytes().rposition(|b| b == byte)?;
    Some(split_around(text, at))
}

/// The text before and after the one-byte separator at `at`. The callers find `at` on an
/// ASCII byte, so both cuts land on char boundaries and the fallbacks never apply.
fn split_around(text: &str, at: usize) -> (&str, &str) {
    let (head, tail) = text.split_at_checked(at).unwrap_or((text, ""));
    (head, tail.get(1..).unwrap_or_default())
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

/// The block holding `addr` with `prefix` network bits, or `None` for a prefix longer than the
/// address. The parser calls this, not `Cidr::new`, so it never builds that error's text: the
/// Kani proofs would pay for formatting an IPv6 address on a path the input cannot take.
fn block(addr: IpAddr, prefix: u8) -> Option<Cidr> {
    let host = width(addr.is_ipv6()).checked_sub(u32::from(prefix))?;
    Some(network(addr, host))
}

/// The block of `host` host bits that holds `addr`.
fn network(addr: IpAddr, host: u32) -> Cidr {
    cidr_at(to_bits(addr) & !low_mask(host), host, addr.is_ipv6())
}

/// The block at `bits` with `host` host bits; `bits` must be aligned to it.
///
/// `::ffff:1.2.3.4` is the IPv4 host 1.2.3.4 written as IPv6, and the Go tool reads it so. A
/// block wholly inside that space (at most 32 host bits) is built as IPv4, so every block's text
/// reads back as the same block; one reaching outside it stays IPv6.
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "an IPv4 or IPv4-mapped address keeps its host in the low 32 bits, and a prefix \
              length is at most 128"
)]
const fn cidr_at(bits: u128, host: u32, v6: bool) -> Cidr {
    let v4 = !v6 || (host <= 32 && bits >> 32 == 0xffff);
    let addr = if v4 {
        IpAddr::V4(Ipv4Addr::from_bits(bits as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    };
    Cidr {
        addr,
        prefix: (width(!v4) - host) as u8,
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

/// Kani proofs, run by hand (not in CI) to find inputs the unit and feature tests miss: one at
/// a time, `scripts/kani.sh --harness proofs::NAME --exact`. Together they reach every region
/// of this file: the integer core for all inputs, the digit readers for inputs of up to 5
/// bytes, and the parser, `aggregate` and the text output for one fixed input per branch.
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
    /// prefix asked for and is 2^host addresses long. A block wholly inside IPv4-mapped space
    /// (`::ffff:0:0/96`) comes back as IPv4, so it is checked against the low 32 bits.
    fn check_network(addr: IpAddr, host: u32) {
        let cidr = network(addr, host);
        let mapped = addr.is_ipv6() && host <= 32 && to_bits(addr) >> 32 == 0xffff;
        let v6 = addr.is_ipv6() && !mapped;
        let bits = if mapped {
            to_bits(addr) & 0xffff_ffff
        } else {
            to_bits(addr)
        };
        assert_eq!(u32::from(cidr.prefix()), width(v6) - host);
        assert_eq!(cidr.addr().is_ipv6(), v6);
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
        let bits: u128 = kani::any();
        kani::cover!(
            host <= 32 && bits >> 32 == 0xffff,
            "a block in IPv4-mapped space"
        );
        check_network(IpAddr::V6(Ipv6Addr::from_bits(bits)), host);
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

    // Fixed-input proofs. Kani runs the real code on one input each, so these reach every
    // branch of the parser, `aggregate` and the text output, but they prove each branch for
    // that one input only; the unit tests and the Go comparison cover the rest. The error
    // paths swap `error` for `error_stub`: std's formatting costs gigabytes under Kani, and
    // `error_text_is_the_message` runs the real `error` once.

    /// Stand-in for `error`: the same type, no formatting work.
    fn error_stub(_: core::fmt::Arguments<'_>) -> super::Error {
        super::Error(String::new())
    }

    /// The first block `parse_line` gives for `line`, as address and prefix, and the count.
    fn first_block_of(line: &str) -> Option<(usize, IpAddr, u8)> {
        let cidrs = super::parse_line(line).ok()?;
        let first = cidrs.first()?;
        Some((cidrs.len(), first.addr(), first.prefix()))
    }

    /// A proof that `parse_line` on one fixed line gives `count` blocks starting with
    /// `addr`/`prefix`, or (with `error`) that it refuses the line.
    macro_rules! line_proof {
        ($name:ident, $unwind:literal, $line:literal, $count:literal, $addr:expr, $prefix:literal) => {
            #[kani::proof]
            #[kani::unwind($unwind)]
            #[kani::stub(super::error, error_stub)]
            fn $name() {
                assert_eq!(first_block_of($line), Some(($count, $addr, $prefix)));
            }
        };
        ($name:ident, $unwind:literal, $line:literal, error) => {
            #[kani::proof]
            #[kani::unwind($unwind)]
            #[kani::stub(super::error, error_stub)]
            fn $name() {
                assert!(super::parse_line($line).is_err());
            }
        };
    }

    /// IPv4 address from four octets.
    const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// IPv6 address from its first two groups and its last group.
    const fn v6(a: u16, b: u16, last: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, last))
    }

    /// A comment line gives no blocks.
    #[kani::proof]
    #[kani::unwind(6)]
    fn comment_line_gives_nothing() {
        assert_eq!(super::parse_line("# x").map(|c| c.len()), Ok(0));
    }

    line_proof!(cidr_line, 12, "10.1.2.3/8", 1, v4(10, 0, 0, 0), 8);
    line_proof!(plain_v4_line, 12, "10.0.0.1", 1, v4(10, 0, 0, 1), 32);
    // Proofs that compare an IPv6 address need an unwind bound of at least 17: the
    // comparison is a 16-byte `memcmp` loop.
    line_proof!(
        plain_v6_line,
        18,
        "2001:db8::1",
        1,
        v6(0x2001, 0xdb8, 1),
        128
    );
    line_proof!(mapped_line, 16, "::ffff:1.2.3.4", 1, v4(1, 2, 3, 4), 32);
    line_proof!(mapped_prefix_too_long, 20, "::ffff:1.2.3.4/200", error);
    line_proof!(bad_word, 8, "bogus", error);
    line_proof!(prefix_with_sign, 12, "1.2.3.4/+8", error);
    line_proof!(prefix_over_255, 12, "1.2.3.4/300", error);
    line_proof!(prefix_too_long, 12, "1.2.3.4/33", error);
    line_proof!(
        netmask_line,
        20,
        "10.0.0.0 255.0.0.0",
        1,
        v4(10, 0, 0, 0),
        8
    );
    line_proof!(
        note_after_address,
        14,
        "1.2.3.4 note",
        1,
        v4(1, 2, 3, 4),
        32
    );
    line_proof!(
        mask_after_cidr,
        20,
        "1.0.0.0/8 255.0.0.0",
        1,
        v4(1, 0, 0, 0),
        8
    );
    line_proof!(netmask_bad_address, 16, "x.y 255.0.0.0", error);
    line_proof!(netmask_bad_mask, 12, "1.0.0.0 x.y", error);
    line_proof!(netmask_mixed_families, 16, "1.0.0.0 ffff::", error);
    line_proof!(netmask_with_gap, 22, "1.0.0.0 255.0.255.0", error);
    line_proof!(wildcard_v4, 12, "10.*.*.*", 1, v4(10, 0, 0, 0), 8);
    line_proof!(wildcard_v6, 18, "2001:db8::*", 1, v6(0x2001, 0xdb8, 0), 32);
    line_proof!(wildcard_v6_all, 18, "::*", 1, v6(0, 0, 0), 0);
    line_proof!(wildcard_v6_star_inside, 8, "1:*:2", error);
    line_proof!(wildcard_v6_bad_address, 10, "1::2:*", error);
    line_proof!(wildcard_v6_bad_group, 10, "1:g::*", error);
    line_proof!(wildcard_v6_eight_groups, 22, "1:2:3:4:5:6:7:8:*", error);
    line_proof!(wildcard_v6_nine_groups, 24, "1:2:3:4:5:6:7:8:9:*", error);
    line_proof!(wildcard_v4_star_inside, 10, "1.*.2.3", error);
    line_proof!(wildcard_v4_bad_octet, 12, "300.*.*.*", error);
    line_proof!(wildcard_v4_five_octets, 14, "1.2.3.4.5.*", error);
    line_proof!(wildcard_v4_five_parts, 12, "1.2.*.*.*", error);

    /// Any 0 to 4 bytes: an octet `decimal_octet` accepts is 1 to 3 decimal digits with no
    /// leading zero, and its value is what those digits spell. Checked with `to_digit`, a
    /// different digit reader from the one under proof. This shows that what it accepts is
    /// right, not that it accepts every valid octet; the unit tests and the comparison with
    /// 0.1.0, which used std's parser, cover that direction.
    #[kani::proof]
    #[kani::unwind(6)]
    fn decimal_octet_reads_only_canonical_digits() {
        let bytes: [u8; 4] = kani::any();
        let len: usize = kani::any_where(|l| *l <= 4);
        let digits = bytes.get(..len).unwrap_or_default();
        kani::cover!(super::decimal_octet(digits).is_some(), "an octet");
        if let Some(value) = super::decimal_octet(digits) {
            assert!((1..=3).contains(&len));
            assert!(len == 1 || digits.first() != Some(&b'0'));
            let spelled = digits.iter().try_fold(0_u32, |acc, b| {
                Some(acc * 10 + char::from(*b).to_digit(10)?)
            });
            assert_eq!(spelled, Some(u32::from(value)));
        }
    }

    /// Any 0 to 5 bytes: a group `hex_group` accepts is 1 to 4 hex digits, and its value is
    /// what they spell, again checked with `to_digit`, again in that one direction.
    #[kani::proof]
    #[kani::unwind(7)]
    fn hex_group_reads_only_hex_digits() {
        let bytes: [u8; 5] = kani::any();
        let len: usize = kani::any_where(|l| *l <= 5);
        let digits = bytes.get(..len).unwrap_or_default();
        kani::cover!(super::hex_group(digits).is_some(), "a group");
        if let Some(value) = super::hex_group(digits) {
            assert!((1..=4).contains(&len));
            let spelled = digits.iter().try_fold(0_u32, |acc, b| {
                Some(acc * 16 + char::from(*b).to_digit(16)?)
            });
            assert_eq!(spelled, Some(u32::from(value)));
        }
    }
    line_proof!(range_v4, 18, "1.0.0.1-1.0.0.6", 4, v4(1, 0, 0, 1), 32);
    line_proof!(short_range, 14, "1.0.0.0-255", 1, v4(1, 0, 0, 0), 24);
    line_proof!(range_v6, 18, "1::-1::f", 1, v6(1, 0, 0), 124);
    line_proof!(range_bad_start, 12, "x-1.0.0.1", error);
    line_proof!(range_bad_octet, 12, "1.0.0.0-x", error);
    line_proof!(range_bad_end, 16, "1.0.0.0-1.0.x", error);
    line_proof!(range_mixed_families, 14, "1.0.0.0-1::", error);
    line_proof!(range_reversed, 18, "1.0.0.9-1.0.0.1", error);

    /// `Cidr::new` clears host bits, and refuses a prefix longer than the address.
    #[kani::proof]
    #[kani::stub(super::error, error_stub)]
    fn new_builds_or_refuses() {
        let block = super::Cidr::new(v4(10, 1, 2, 3), 8).map(|c| (c.addr(), c.prefix()));
        assert_eq!(block, Ok((v4(10, 0, 0, 0), 8)));
        assert!(super::Cidr::new(v4(10, 1, 2, 3), 33).is_err());
    }

    /// The real `error` and `Error`'s text, on one fixed message.
    #[kani::proof]
    #[kani::unwind(12)]
    fn error_text_is_the_message() {
        let text = super::error(format_args!("invalid CIDR \"{}\"", "x")).to_string();
        assert_eq!(text.len(), 16);
    }

    /// A block's text is address, slash, prefix.
    #[kani::proof]
    #[kani::unwind(8)]
    fn cidr_text_v4() {
        assert_eq!(network(v4(10, 0, 0, 0), 8).to_string().len(), 11);
    }

    /// The same for IPv6.
    #[kani::proof]
    #[kani::unwind(10)]
    fn cidr_text_v6() {
        assert_eq!(network(v6(1, 0, 0), 112).to_string().len(), 6);
    }

    /// `aggregate` on two fixed blocks: their count once combined.
    fn aggregated(a: IpAddr, a_host: u32, b: IpAddr, b_host: u32) -> usize {
        super::aggregate([network(a, a_host), network(b, b_host)]).len()
    }

    /// Two adjacent halves merge into one block.
    #[kani::proof]
    #[kani::unwind(3)]
    fn aggregate_merges_neighbours() {
        assert_eq!(aggregated(v4(10, 0, 0, 0), 7, v4(10, 0, 0, 128), 7), 1);
    }

    /// Two blocks with a gap stay apart.
    #[kani::proof]
    #[kani::unwind(3)]
    fn aggregate_keeps_a_gap() {
        assert_eq!(aggregated(v4(10, 0, 0, 0), 0, v4(10, 0, 0, 2), 0), 2);
    }

    /// IPv4 and IPv6 never merge.
    #[kani::proof]
    #[kani::unwind(3)]
    fn aggregate_keeps_families_apart() {
        assert_eq!(aggregated(v4(0, 0, 0, 0), 0, v6(0, 0, 1), 0), 2);
    }

    /// A block ending on the last IPv6 address has no next address and still merges.
    #[kani::proof]
    #[kani::unwind(3)]
    fn aggregate_at_the_top_address() {
        let top = IpAddr::V6(Ipv6Addr::from_bits(u128::MAX));
        assert_eq!(aggregated(top, 0, top, 0), 1);
    }
}
