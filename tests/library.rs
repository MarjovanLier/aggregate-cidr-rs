//! Library tests through the public API only. The cases come from the Go tool's test tables
//! (`aggregate-cidr/main_test.go`), plus the numeric edges of both address families.

mod common;

use aggregate_cidr::{Cidr, aggregate, parse_line};

/// Parse one line and render each block, or the error text.
fn parsed(line: &str) -> Result<Vec<String>, String> {
    parse_line(line)
        .map(|cidrs| cidrs.iter().map(ToString::to_string).collect())
        .map_err(|e| e.to_string())
}

/// Parse every line the way the command line does (bad lines skipped), aggregate, render.
fn aggregated(input: &str) -> Vec<String> {
    let cidrs = input.lines().filter_map(|l| parse_line(l).ok()).flatten();
    aggregate(cidrs).iter().map(ToString::to_string).collect()
}

#[test]
fn every_proved_line_gives_its_result() {
    for (line, want) in common::LINES {
        match (parsed(line), want) {
            (Ok(got), Ok(want)) => assert_eq!(got, *want, "{line:?}"),
            (Err(got), Err(phrase)) => assert!(got.contains(phrase), "{line:?}: {got}"),
            (got, want) => panic!("{line:?}: got {got:?}, want {want:?}"),
        }
    }
}

#[test]
fn every_proved_aggregate_gives_its_result() {
    for (input, want) in common::AGGREGATES {
        assert_eq!(aggregated(input), *want, "{input:?}");
    }
}

#[test]
fn parse_line_accepts_every_input_format() {
    let cases: &[(&str, &[&str])] = &[
        ("192.168.1.0/24", &["192.168.1.0/24"]),
        ("192.168.1.1", &["192.168.1.1/32"]),
        ("2001:db8::/64", &["2001:db8::/64"]),
        ("2001:db8::1", &["2001:db8::1/128"]),
        ("192.168.1.5/24", &["192.168.1.0/24"]),
        ("", &[]),
        ("# comment", &[]),
        ("; comment", &[]),
        ("   ", &[]),
        // Wildcards.
        ("192.168.1.*", &["192.168.1.0/24"]),
        ("192.168.*.*", &["192.168.0.0/16"]),
        ("10.*.*.*", &["10.0.0.0/8"]),
        ("*.*.*.*", &["0.0.0.0/0"]),
        ("255.255.255.*", &["255.255.255.0/24"]),
        ("2001:db8::*", &["2001:db8::/32"]),
        ("2001:db8:abcd::*", &["2001:db8:abcd::/48"]),
        ("2001::*", &["2001::/16"]),
        ("2001:db8:*", &["2001:db8::/32"]),
        ("2001:*", &["2001::/16"]),
        ("2001:db8:abcd:ef01:*", &["2001:db8:abcd:ef01::/64"]),
        ("::*", &["::/0"]),
        ("2001:DB8::*", &["2001:db8::/32"]),
        ("0db8::*", &["db8::/16"]),
        ("1:2:3:4:5:6:7:*", &["1:2:3:4:5:6:7:0/112"]),
        ("0.*.*.*", &["0.0.0.0/8"]),
        ("1.2.3.*", &["1.2.3.0/24"]),
        // A wildcard over IPv4-mapped space is IPv4, as in 0.1.0 and `::ffff:1.2.3.4`.
        ("0:0:0:0:0:ffff:*", &["0.0.0.0/0"]),
        ("0:0:0:0:0:ffff:102:*", &["1.2.0.0/16"]),
        // Full ranges.
        ("192.168.1.1-192.168.1.1", &["192.168.1.1/32"]),
        ("192.168.1.0-192.168.1.1", &["192.168.1.0/31"]),
        ("192.168.1.0-192.168.1.3", &["192.168.1.0/30"]),
        ("192.168.1.0-192.168.1.255", &["192.168.1.0/24"]),
        ("192.168.0.0-192.168.255.255", &["192.168.0.0/16"]),
        (
            "192.168.1.1-192.168.1.5",
            &["192.168.1.1/32", "192.168.1.2/31", "192.168.1.4/31"],
        ),
        (
            "192.168.1.0-192.168.1.5",
            &["192.168.1.0/30", "192.168.1.4/31"],
        ),
        (
            "192.168.1.1-192.168.1.6",
            &[
                "192.168.1.1/32",
                "192.168.1.2/31",
                "192.168.1.4/31",
                "192.168.1.6/32",
            ],
        ),
        ("2001:db8::1-2001:db8::1", &["2001:db8::1/128"]),
        ("2001:db8::0-2001:db8::1", &["2001:db8::/127"]),
        ("2001:db8::0-2001:db8::3", &["2001:db8::/126"]),
        // Short ranges.
        ("192.168.1.0-255", &["192.168.1.0/24"]),
        ("192.168.1.5-5", &["192.168.1.5/32"]),
        ("192.168.1.0-127", &["192.168.1.0/25"]),
        ("192.168.1.128-255", &["192.168.1.128/25"]),
        // Netmasks.
        ("192.168.1.0 255.255.255.0", &["192.168.1.0/24"]),
        ("172.16.0.0 255.255.0.0", &["172.16.0.0/16"]),
        ("192.168.1.1 255.255.255.255", &["192.168.1.1/32"]),
        ("0.0.0.0 0.0.0.0", &["0.0.0.0/0"]),
        ("192.168.1.0 255.255.255.224", &["192.168.1.0/27"]),
        ("2001:db8:: ffff:ffff:ffff:ffff::", &["2001:db8::/64"]),
        (
            "2001:db8::1 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            &["2001:db8::1/128"],
        ),
        // Trailing comments and extra words.
        ("192.168.1.* ; comment", &["192.168.1.0/24"]),
        ("192.168.1.0-255 # comment", &["192.168.1.0/24"]),
        ("192.168.1.0 255.255.255.0 ; SBL123", &["192.168.1.0/24"]),
        ("1.2.3.0/24 ; SBL123456", &["1.2.3.0/24"]),
        ("192.168.1.0/24 extra", &["192.168.1.0/24"]),
        ("192.168.1.0/24\t; comment", &["192.168.1.0/24"]),
        ("\t# comment", &[]),
        (" ;", &[]),
        ("0.0.0.0/32", &["0.0.0.0/32"]),
        ("::1", &["::1/128"]),
        (
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
            &["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"],
        ),
        // IPv4-mapped IPv6 is the IPv4 host, as in the Go tool.
        ("::ffff:192.168.1.1/128", &["192.168.1.1/32"]),
        ("::ffff:1.2.3.4", &["1.2.3.4/32"]),
        ("::ffff:1.2.3.0/120", &["1.2.3.0/24"]),
        // Shorter than /96 it covers more than IPv4 space, so it stays IPv6.
        ("::ffff:0:0/95", &["::fffe:0:0/95"]),
        // Words after the block that are not an address are notes.
        ("1.2.3.4 foo bar", &["1.2.3.4/32"]),
        ("1.2.3.4\t443\tmalware", &["1.2.3.4/32"]),
        // Deliberate differences from the Go tool (README): the mask is not dropped, and a
        // single note word is not read as a mask.
        ("10.0.0.0\t255.255.255.0", &["10.0.0.0/24"]),
        ("10.0.0.0 255.255.255.0 extra", &["10.0.0.0/24"]),
        ("1.2.3.4 foo", &["1.2.3.4/32"]),
    ];
    for (line, want) in cases {
        assert_eq!(
            parsed(line),
            Ok(want.iter().map(ToString::to_string).collect()),
            "{line:?}"
        );
    }
}

#[test]
fn parse_line_rejects_bad_input_with_a_reason() {
    let cases = [
        ("not-valid", "invalid"),
        ("192.168.1.0/33", "invalid CIDR"),
        ("::/129", "invalid CIDR"),
        ("192.*.1.0", "wildcard"),
        ("192.168.1*", "wildcard"),
        ("192.168.*", "wildcard"),
        ("2001:*:db8::", "wildcard"),
        ("2001::db8:*", "wildcard"),
        ("192.168.1.255-192.168.1.0", "range"),
        ("not.an.ip-192.168.1.255", "range"),
        ("192.168.1.0-not.an.ip", "range"),
        ("192.168.1.0-abc", "range"),
        ("192.168.1.0-256", "range"),
        ("192.168.1.0--1", "range"),
        ("999.999.999.999-255", "range"),
        ("192.168.1.0-2001:db8::1", "range"),
        ("not.an.ip 255.255.255.0", "invalid IP"),
        ("192.168.1.0 not.a.mask", "netmask"),
        ("192.168.1.0 255.255.254.1", "not a valid mask"),
        ("192.168.1.0 255.0.255.0", "not a valid mask"),
        ("2001:db8:: ffff::ffff", "not a valid mask"),
        ("192.168.1.0 ffff::", "not a valid mask"),
        ("not.an.ip/24", "invalid CIDR"),
        ("not-valid/24", "range"),
        ("192.168.1.0/-1", "range"),
        ("192.168.1/24", "invalid CIDR"),
        ("192.168.1.0//24", "invalid CIDR"),
        ("/24", "invalid CIDR"),
        ("192.168.a.1/24", "invalid CIDR"),
        ("192.168.1.1.1/24", "invalid CIDR"),
        ("192.168.-1.0/24", "range"),
        ("192.168.256.0/24", "invalid CIDR"),
        ("1.2.3.4/256", "invalid CIDR"),
        ("::ffff:1.2.3.4/129", "invalid CIDR"),
        ("192.168.x.*", "wildcard"),
        ("300.1.1.*", "wildcard"),
        ("2001:zzzz::*", "wildcard"),
        ("1:2:3:4:5:6:7:8:*", "wildcard"),
        ("1:2:3:4:5:6:7:8:9:*", "wildcard"),
        ("010.*.*.*", "wildcard"),
        ("1000.*.*.*", "wildcard"),
        ("256.*.*.*", "wildcard"),
        ("1.2.3.4.5.*", "wildcard"),
        ("1.2.*.*.*", "wildcard"),
        ("1..*.*", "wildcard"),
        ("+1::*", "wildcard"),
        ("12345::*", "wildcard"),
        ("1:g::*", "wildcard"),
        ("10.0.0.0-5abc", "range"),
        ("2001:db8::1:*", "wildcard"),
        ("1.2.3.4/+24", "invalid CIDR"),
    ];
    for (line, reason) in cases {
        let error = parsed(line).expect_err(line);
        assert!(
            error.contains(reason),
            "{line:?}: {error:?} lacks {reason:?}"
        );
    }
}

#[test]
fn aggregate_combines_and_drops_covered_blocks() {
    let cases: &[(&str, &[&str])] = &[
        ("192.168.1.0/25\n192.168.1.128/25", &["192.168.1.0/24"]),
        (
            "192.168.1.0/25\n2001:db8::/65\n192.168.1.128/25\n2001:db8::8000:0:0:0/65",
            &["192.168.1.0/24", "2001:db8::/64"],
        ),
        (
            "192.168.1.0\n192.168.1.1\n2001:db8::1",
            &["192.168.1.0/31", "2001:db8::1/128"],
        ),
        (
            "192.168.1.0\n192.168.1.1/32\n192.168.1.2\n192.168.1.3/32",
            &["192.168.1.0/30"],
        ),
        ("10.0.0.0/24\n10.0.0.5", &["10.0.0.0/24"]),
        (
            "192.168.0.1\n192.168.1.1",
            &["192.168.0.1/32", "192.168.1.1/32"],
        ),
        (
            "192.168.1.0/24\n192.168.1.0/24\n192.168.1.0/24",
            &["192.168.1.0/24"],
        ),
        (
            "0.0.0.0/0\n192.168.1.0/24\n10.0.0.0/8\n172.16.0.0/12",
            &["0.0.0.0/0"],
        ),
        ("::/0\n2001:db8::/32\nfe80::/10", &["::/0"]),
        ("0.0.0.0/32\n0.0.0.1/32", &["0.0.0.0/31"]),
        (
            "255.255.255.254/32\n255.255.255.255/32",
            &["255.255.255.254/31"],
        ),
        ("fe80::1/128\nfe80::2/128", &["fe80::1/128", "fe80::2/128"]),
        (
            "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",
            &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        ),
        ("10.0.0.0/8\n10.1.0.0/16\n10.1.1.0/24", &["10.0.0.0/8"]),
        (
            "192.168.0.*\n192.168.1.0/24\n192.168.2.0 255.255.255.0\n192.168.3.0-255",
            &["192.168.0.0/22"],
        ),
        (
            "192.168.1.*\n192.168.1.0/24\n192.168.1.0-255",
            &["192.168.1.0/24"],
        ),
        ("2001:db8::0-2001:db8::ff", &["2001:db8::/120"]),
        // Overlapping but unaligned ranges merge before they are cut into prefixes.
        (
            "10.0.0.1-10.0.0.6\n10.0.0.5-10.0.0.8",
            &["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/30", "10.0.0.8/32"],
        ),
        ("", &[]),
        ("# comment\n; comment\n   \n", &[]),
    ];
    for (input, want) in cases {
        assert_eq!(aggregated(input), *want, "{input:?}");
    }
}

#[test]
fn aggregate_handles_the_top_and_bottom_of_both_families() {
    assert_eq!(aggregated("0.0.0.0-255.255.255.255"), ["0.0.0.0/0"]);
    assert_eq!(
        aggregated("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ["::/0"]
    );
    assert_eq!(
        aggregated("255.255.255.255\n255.255.255.255/32"),
        ["255.255.255.255/32"]
    );
    assert_eq!(
        aggregated(
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        ),
        ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"]
    );
    // Everything but the first address: one block per bit.
    assert_eq!(aggregated("0.0.0.1-255.255.255.255").len(), 32);
    assert_eq!(
        aggregated("::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").len(),
        128
    );
    // A block ending on the last address merges with its neighbour below.
    assert_eq!(aggregated("128.0.0.0/1\n0.0.0.0/1"), ["0.0.0.0/0"]);
    assert_eq!(aggregated("8000::/1\n::/1"), ["::/0"]);
}

#[test]
fn cidr_is_usable_on_its_own() {
    let cidr: Cidr = "10.1.2.3/8".parse().unwrap();
    assert_eq!(cidr.to_string(), "10.0.0.0/8");
    assert_eq!(cidr.prefix(), 8);
    assert_eq!(cidr.addr().to_string(), "10.0.0.0");
    assert_eq!(
        Cidr::new(cidr.addr(), 33).map_err(|e| e.to_string()),
        Err("invalid CIDR \"10.0.0.0/33\"".to_owned())
    );
}

/// Found by the `parse_line` fuzz target: a range or netmask over IPv4-mapped space gave an
/// IPv6 block whose own text reads back as IPv4 (`::ffff:0.0.0.0/105` as `0.0.0.0/9`).
#[test]
fn every_block_reads_back_from_its_own_text() {
    let cases: &[(&str, &[&str])] = &[
        (
            "::ffff:1.2.3.4-::ffff:1.2.3.9",
            &["1.2.3.4/30", "1.2.3.8/31"],
        ),
        (
            "::ffff:1.2.3.0 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00",
            &["1.2.3.0/24"],
        ),
        ("::-::ffff:AA:C", &[]),
    ];
    for (line, want) in cases {
        let blocks = parse_line(line).unwrap();
        for cidr in &blocks {
            let again: Cidr = cidr.to_string().parse().unwrap();
            assert_eq!(again, *cidr, "{line:?}: {cidr} reads back as {again}");
        }
        if !want.is_empty() {
            let text: Vec<String> = blocks.iter().map(ToString::to_string).collect();
            assert_eq!(text, *want, "{line:?}");
        }
    }
    let mapped = Cidr::new("::ffff:1.2.3.4".parse().unwrap(), 128).unwrap();
    assert_eq!(mapped.to_string(), "1.2.3.4/32");
}
