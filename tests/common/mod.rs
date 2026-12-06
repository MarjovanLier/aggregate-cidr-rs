//! The fixed inputs of the Kani proofs in `src/lib.rs`, with what each must give. The unit tests
//! (`tests/library.rs`) check every case through `parse_line` and `aggregate`, and the feature
//! tests (`tests/cli.rs`) through the command, so each proved property has a unit and a feature
//! test. A new `line_proof!` or `aggregate_*` proof adds its case here.

/// One line and its result: the blocks' text, or a phrase the error message holds.
pub(crate) type LineCase = (&'static str, Result<&'static [&'static str], &'static str>);

/// The line of `comment_line_gives_nothing`, then the 36 `line_proof!` harnesses' lines in the
/// order they appear in `src/lib.rs`.
pub(crate) const LINES: &[LineCase] = &[
    ("# x", Ok(&[])),
    ("10.1.2.3/8", Ok(&["10.0.0.0/8"])),
    ("10.0.0.1", Ok(&["10.0.0.1/32"])),
    ("2001:db8::1", Ok(&["2001:db8::1/128"])),
    ("::ffff:1.2.3.4", Ok(&["1.2.3.4/32"])),
    ("::ffff:1.2.3.4/200", Err("invalid CIDR")),
    ("bogus", Err("invalid CIDR")),
    ("1.2.3.4/+8", Err("invalid CIDR")),
    ("1.2.3.4/300", Err("invalid CIDR")),
    ("1.2.3.4/33", Err("invalid CIDR")),
    ("10.0.0.0 255.0.0.0", Ok(&["10.0.0.0/8"])),
    ("1.2.3.4 note", Ok(&["1.2.3.4/32"])),
    ("1.0.0.0/8 255.0.0.0", Ok(&["1.0.0.0/8"])),
    ("x.y 255.0.0.0", Err("invalid IP in netmask notation")),
    ("1.0.0.0 x.y", Err("invalid netmask \"x.y\"")),
    ("1.0.0.0 ffff::", Err("not a valid mask")),
    ("1.0.0.0 255.0.255.0", Err("not a valid mask")),
    ("10.*.*.*", Ok(&["10.0.0.0/8"])),
    ("2001:db8::*", Ok(&["2001:db8::/32"])),
    ("::*", Ok(&["::/0"])),
    ("1:*:2", Err("invalid wildcard format")),
    ("1::2:*", Err("invalid wildcard format")),
    ("1:g::*", Err("invalid wildcard format")),
    ("1:2:3:4:5:6:7:8:*", Err("invalid wildcard format")),
    ("1:2:3:4:5:6:7:8:9:*", Err("invalid wildcard format")),
    ("1.*.2.3", Err("invalid wildcard format")),
    ("300.*.*.*", Err("invalid wildcard format")),
    ("1.2.3.4.5.*", Err("invalid wildcard format")),
    ("1.2.*.*.*", Err("invalid wildcard format")),
    (
        "1.0.0.1-1.0.0.6",
        Ok(&["1.0.0.1/32", "1.0.0.2/31", "1.0.0.4/31", "1.0.0.6/32"]),
    ),
    ("1.0.0.0-255", Ok(&["1.0.0.0/24"])),
    ("1::-1::f", Ok(&["1::/124"])),
    ("x-1.0.0.1", Err("invalid range start IP")),
    ("1.0.0.0-x", Err("invalid short range end octet")),
    ("1.0.0.0-1.0.x", Err("invalid range end IP")),
    ("1.0.0.0-1::", Err("different IP versions")),
    ("1.0.0.9-1.0.0.1", Err("start 1.0.0.9 > end 1.0.0.1")),
];

/// The `aggregate_*` harnesses: input lines and the aggregate's lines.
pub(crate) const AGGREGATES: &[(&str, &[&str])] = &[
    ("10.0.0.0/25\n10.0.0.128/25", &["10.0.0.0/24"]),
    ("10.0.0.0\n10.0.0.2", &["10.0.0.0/32", "10.0.0.2/32"]),
    ("0.0.0.0\n::1", &["0.0.0.0/32", "::1/128"]),
    (
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        &["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"],
    ),
];
