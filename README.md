# aggregate-cidr

Combines IP address blocks into the smallest set of CIDR prefixes. Overlapping and adjacent
blocks merge; IPv4 and IPv6 are kept apart. Use it as a command or as a Rust library. It has no
dependencies.

A Rust port of the Go tool [aggregate-cidr](https://github.com/MarjovanLier/aggregate-cidr).

## Input formats

One block per line. A `#` or `;` starts a comment.

| Format | Example | Result |
|---|---|---|
| CIDR | `192.168.1.0/24` | `192.168.1.0/24` |
| Plain address | `192.168.1.1` | `192.168.1.1/32` |
| Wildcard | `192.168.1.*`, `2001:db8::*` | `192.168.1.0/24`, `2001:db8::/32` |
| Range | `192.168.1.1-192.168.1.5` | `192.168.1.1/32`, `192.168.1.2/31`, `192.168.1.4/31` |
| Short range | `192.168.1.0-255` | `192.168.1.0/24` |
| Netmask | `192.168.1.0 255.255.255.0` | `192.168.1.0/24` |
| Spamhaus DROP | `1.2.3.0/24 ; SBL123456` | `1.2.3.0/24` |

## Command

```bash
cargo install aggregate-cidr

aggregate-cidr ip-list.txt > aggregated.txt
aggregate-cidr < ip-list.txt > aggregated.txt
printf '192.168.0.*\n192.168.1.0/24\n192.168.2.0 255.255.255.0\n192.168.3.0-255\n' | aggregate-cidr
# 192.168.0.0/22
```

Output is IPv4 first, then IPv6, each in address order. A line that cannot be read goes to
stderr as `line N: <reason>` and is skipped; the exit code stays 0. The exit code is 1 only
when the file cannot be opened, or input or output fails.

## Library

```toml
[dependencies]
aggregate-cidr = "0.1"
```

```rust
use aggregate_cidr::{aggregate, parse_line, Cidr};

let mut blocks = Vec::new();
for line in ["192.168.0.*", "192.168.1.0/24 ; office"] {
    blocks.extend(parse_line(line)?);
}
let cidr: Cidr = "10.1.2.3/8".parse()?; // host bits are cleared: 10.0.0.0/8
blocks.push(cidr);
for block in aggregate(blocks) {
    println!("{block}"); // 10.0.0.0/8, then 192.168.0.0/23
}
```

- `parse_line(&str) -> Result<Vec<Cidr>, Error>`: one line in any format above.
- `aggregate(impl IntoIterator<Item = Cidr>) -> Vec<Cidr>`: the fewest prefixes that cover
  exactly the same addresses.
- `Cidr`: `FromStr` (CIDR or plain address), `Display`, `Cidr::new(addr, prefix)`, `addr()`,
  `prefix()`.

## Differences from the Go tool

The Go tool and this one gave the same output, exit code and failed line numbers on 9,000
random batches of up to 60 lines. Half the batches used addresses from the whole IPv4 and
IPv6 space with every prefix length; the other half packed blocks close together so that
they merge. The lines covered every format above, IPv6 netmasks, note columns
(`1.2.3.4<TAB>443<TAB>malware`) and invalid lines. They did not cover the inputs below,
which differ on purpose:

| Input | Go | Rust |
|---|---|---|
| `10.0.0.0<TAB>255.255.255.0` | `10.0.0.0/32` (mask ignored) | `10.0.0.0/24` |
| `10.0.0.0 255.255.255.0 extra` | `10.0.0.0/32` (mask ignored) | `10.0.0.0/24` |
| `1.2.3.4 foo` | error (`foo` read as a mask) | `1.2.3.4/32` |
| `10.0.0.0-5abc` | reads `5`, gives a range | error |
| `2001:db8::1:*` | `2001:db8::/32` (drops `1:`) | error |
| `10.0.0.0 ffff::` (mixed families) | `10.0.0.0/16` | error |

A second word counts as a netmask only when it holds a `.` or `:`; any other word after
the block is a note. A block wholly inside IPv4-mapped space (`::ffff:1.2.3.4`,
`::ffff:1.2.3.0/120`, or a range or netmask there) becomes IPv4, as in Go, so every line of
output reads back as the same block. In 0.1.0 a range or netmask there stayed IPv6, and its
text read back as a different IPv4 block.

## Proofs

`src/lib.rs` holds 54 Kani proofs, a search for inputs that the unit and feature tests miss,
run by hand, not in CI. Together they reach every code region of `src/lib.rs`:

- For every IPv4 and IPv6 input: the block mask, the block that holds an address, the biggest
  block that starts a range and the netmask check.
- For every input of up to 4 or 5 bytes: whatever the IPv4 octet and IPv6 group readers
  accept is a valid octet or group with the value it spells. That they accept every valid one
  rests on the unit tests and on a comparison with 0.1.0, which used std's parser.
- For one fixed input per branch: every branch of the line parser, `aggregate` and the text
  output. On error paths the message builder is replaced with a stub, because std's
  formatting costs gigabytes under Kani; one proof runs the real message builder.

How "every region" was measured (5 Dec 2026): each proof ran with `--coverage
-Z source-coverage`; a region (one source span, merged across the copies generic code gets)
counted as covered when any proof covered it, and every line
`cargo llvm-cov` counts as code in `src/lib.rs` had to fall inside a Kani region, so code no
proof reaches still counts against the total.

`src/command.rs` (9) and `src/main.rs` (5) hold 14 more, one fixed input per branch, for the
whole command but six one-line functions at the edge to the operating system. Those six are
out of Kani 0.68's reach on macOS, so the proofs stub them, and the feature tests and the
`command` fuzz target run them:

- The arguments and `File::open`: Kani does not model the C functions they call
  (`_NSGetArgc`, `open`).
- Stdin and stdout crash the Kani compiler; stderr calls `pthread_mutexattr_init`, also not
  modelled.
- The text of an `io::Error`: formatting even a bare error kind passed the 8 GB cap.

The command reads its input with one `read_to_end` and writes with one `write_all`, and joins
its I/O error messages by hand: std's line splitting, buffered writer and `format!` with a heap
string each passed 8 GB under Kani on two bytes of input.

### Coverage list

| Function | Kani proofs | Unit tests | Feature tests | Fuzz target |
|---|---|---|---|---|
| `parse_line` | 37 `line_proof!` lines, `comment_line_gives_nothing`, and the helpers below | `tests/library.rs` | `tests/cli.rs` | `parse_line` |
| `Cidr::from_str` | the `line_proof!` lines it parses | `tests/library.rs` | `tests/cli.rs` | `cidr` |
| `Cidr::new`, `addr`, `prefix` | `new_builds_or_refuses`, `network_holds_the_address_v4`, `_v6` | `tests/library.rs` | none: library only, no command path | `aggregate` |
| `Display` for `Cidr` | `cidr_text_v4`, `cidr_text_v6` | `tests/library.rs` | `tests/cli.rs` | `cidr` |
| `Display` for `Error` | `error_text_is_the_message` | `tests/library.rs` | `tests/cli.rs` | `parse_line` |
| `aggregate` | `aggregate_merges_neighbours`, `_keeps_a_gap`, `_keeps_families_apart`, `_at_the_top_address` | `tests/library.rs` | `tests/cli.rs` | `aggregate` |
| Helpers: `low_mask`, `first_block`, `mask_host_bits`, `decimal_octet`, `hex_group` | one proof each over all inputs (the readers: up to 4 or 5 bytes) | through `parse_line` | through the command | `parse_line` |
| `run`, `read_blocks`, `write_blocks`, `failure`, `exit_code` | `command::proofs::*` | `tests/command.rs` | `tests/cli.rs` | `command` |
| `main`, `open_input` | `proofs::main_exits_*`, `proofs::open_input_*` | none: they wire the OS | `tests/cli.rs` | `command` |
| `argument`, `stdin_reader`, `stdout_writer`, `stderr_writer`, `open_file`, `io_text` | not provable: see the list above | `io_text` in `tests/command.rs` | `tests/cli.rs` | `command` |

`tests/common/mod.rs` holds every fixed input of the `line_proof!` and `aggregate_*` proofs
with its expected result; the unit and the feature tests both run the whole table, so each of
those proved properties has a test at both levels.

### Running everything

One command runs the full test suite, then every proof one at a time under an 8 GB and 300 s
cap, and prints each proof's unwind bound, time and peak memory:

```bash
scripts/verify.sh
```

One proof alone:

```bash
scripts/kani.sh --harness proofs::first_block_is_the_biggest_that_fits_v6 --exact
```

## Fuzzing

`fuzz/` holds four cargo-fuzz targets, run by hand like the proofs (they need nightly):

- `parse_line`: any line; nothing panics, every block has its host bits cleared, and every
  block's text reads back as the same block. `fuzz/parse_line.dict` gives it the formats'
  tokens; without them it never spelled `::ffff:` in 41 million runs, and with them it found
  the IPv4-mapped round-trip bug, fixed in 0.1.1, within seconds.
- `aggregate`: any set of blocks; the result covers exactly the same addresses, in order, with
  no overlap, no block that could be doubled, and no change on a second run.
- `cidr`: any text through `Cidr::from_str`; nothing panics, host bits are cleared, and the
  block's text reads back as the same block.
- `command`: the built binary, with the input as stdin, as a file argument or as a missing
  file; stdout must be the library's own aggregate and stderr must number each refused line.
  It runs the six OS edge functions the proofs stub. Build it first with
  `cargo build --release`.

```bash
cargo +nightly fuzz run parse_line -- -dict=fuzz/parse_line.dict -max_len=128 -rss_limit_mb=1024 -max_total_time=300
cargo +nightly fuzz run aggregate -- -max_len=512 -rss_limit_mb=1024 -max_total_time=180
cargo +nightly fuzz run cidr -- -dict=fuzz/parse_line.dict -max_len=64 -rss_limit_mb=1024 -max_total_time=120
cargo build --release && cargo +nightly fuzz run command -- -dict=fuzz/parse_line.dict -max_len=96 -rss_limit_mb=1024 -max_total_time=150
```

The crash input the `parse_line` target found (`::-::ffff:AA:C`) is a fixed regression case in
`tests/library.rs` (`every_block_reads_back_from_its_own_text`) and `tests/cli.rs`
(`output_reads_back_as_the_same_blocks`).

## Licence

Licensed under either of

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT licence (`LICENSE-MIT`)

at your option. Unless you state otherwise, any contribution you submit for inclusion in this
work, as defined in the Apache-2.0 licence, is dual licensed as above, without any additional
terms or conditions.

## Credits

Inspired by the Perl script `aggregate-cidr-addresses` by Mark Suter.
