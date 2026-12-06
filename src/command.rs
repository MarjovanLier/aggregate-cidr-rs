//! What the command does between opening its input and exiting: read the lines, aggregate,
//! write, and turn the result into an exit code. Everything here takes any reader and writer, so
//! the unit tests (`tests/command.rs`, which includes this file) and the Kani proofs run it on
//! bytes in memory; `main.rs` keeps the calls to the operating system.

use aggregate_cidr::Cidr;
use std::fmt::Display;
use std::io::{self, Read, Write};
use std::process::ExitCode;

// `run` is split into reading and writing so a Kani proof can stub both: as one function, each
// `run` proof passed an 8 GB cap.

/// Reads every line of `input`, reports bad lines on `errors`, then writes the aggregate to
/// `out`. Fails only on an I/O error.
pub(crate) fn run(input: impl Read, out: impl Write, errors: impl Write) -> Result<(), String> {
    let cidrs = read_blocks(input, errors, aggregate_cidr::parse_line)?;
    write_blocks(&cidrs, out)
}

/// Blocks to gather before the first merge, so a run of plain lines is not merged line by line.
const MERGE_FLOOR: usize = 512;

// The reading and writing below use one `read_to_end` and one `write_all`, not `BufRead::split`
// and a `BufWriter`: under Kani those passed 8 GB even on 2 bytes. The cost is holding the raw
// input in memory once, beside the blocks the run keeps anyway.

/// The fewest blocks that cover what `parse` finds on every good line of `input`; each bad
/// line is reported on `errors` and skipped. `parse` is a parameter so a Kani proof can pass a
/// parser with a short error text: the library's quoted error text alone passed 8 GB.
pub(crate) fn read_blocks<E: Display>(
    mut input: impl Read,
    mut errors: impl Write,
    parse: impl Fn(&str) -> Result<Vec<Cidr>, E>,
) -> Result<Vec<Cidr>, String> {
    let mut bytes = Vec::new();
    let _read = input
        .read_to_end(&mut bytes)
        .map_err(|e| failure("error reading input", &e))?;
    let mut cidrs = Vec::new();
    let mut merged = 0;
    // Split on bytes so one non-UTF-8 line is reported as invalid instead of stopping the read.
    // A final newline leaves an empty last piece, which parses as a blank line: no blocks.
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        match parse(&String::from_utf8_lossy(line)) {
            Ok(parsed) => cidrs.extend(parsed),
            Err(e) => writeln!(errors, "line {}: {e}", index + 1)
                .map_err(|e| failure("error writing errors", &e))?,
        }
        // A range line gives up to 254 blocks, so a feed that repeats short range lines kept
        // every copy: about 1 KB per input byte. Merging once the list has doubled since the
        // last merge keeps it within twice the merged size plus one line, at O(n log n) in all.
        if cidrs.len() > 2 * merged.max(MERGE_FLOOR) {
            cidrs = aggregate_cidr::aggregate(cidrs);
            merged = cidrs.len();
        }
    }
    Ok(aggregate_cidr::aggregate(cidrs))
}

/// Writes one block per line to `out`.
pub(crate) fn write_blocks(cidrs: &[Cidr], mut out: impl Write) -> Result<(), String> {
    let mut text = String::new();
    for cidr in cidrs {
        text.push_str(&cidr.to_string());
        text.push('\n');
    }
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| failure("error writing output", &e))
}

/// `what` failed, then why: `error opening file: No such file or directory (os error 2)`.
pub(crate) fn failure(what: &str, error: &io::Error) -> String {
    // Joined by hand: under Kani, `format!` with a heap string argument passed 8 GB.
    [what, ": ", &io_text(error)].concat()
}

/// The text of an I/O error. Under Kani, formatting even a bare error kind passed 8 GB, so the
/// proofs stub this one line; the unit and feature tests run it.
pub(crate) fn io_text(error: &io::Error) -> String {
    error.to_string()
}

/// The exit code for `result`, after reporting a failure on `errors`.
pub(crate) fn exit_code(result: Result<(), String>, mut errors: impl Write) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Stderr is the last place to report to; if it fails too, the exit code still says
            // the run failed.
            let _ = writeln!(errors, "{message}");
            ExitCode::FAILURE
        }
    }
}

/// Kani proofs of this file, run by hand like those in `src/lib.rs`: every function but
/// `io_text`, on values in memory, one fixed input per branch, `io_text` stubbed.
#[cfg(kani)]
mod proofs {
    use super::{exit_code, io_text, read_blocks, run, write_blocks};
    use aggregate_cidr::Cidr;
    use std::fmt::Display;
    use std::io::{self, Read, Write};
    use std::net::Ipv4Addr;
    use std::process::ExitCode;

    /// A reader and writer whose every call fails.
    struct Broken;

    // `read_to_end` and `write_all` fail at once too: std's default versions add buffer-growth
    // and retry loops that cost Kani gigabytes and prove nothing about this crate.

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Other.into())
        }
        fn read_to_end(&mut self, _: &mut Vec<u8>) -> io::Result<usize> {
            Err(io::ErrorKind::Other.into())
        }
    }

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Other.into())
        }
        fn write_all(&mut self, _: &[u8]) -> io::Result<()> {
            Err(io::ErrorKind::Other.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::Other.into())
        }
    }

    /// The error text, without std's formatting.
    fn short_io_text(_: &io::Error) -> String {
        "io".to_owned()
    }

    /// A read that fails.
    fn read_fails<E, R, W, P>(_: R, _: W, _: P) -> Result<Vec<Cidr>, String>
    where
        E: Display,
        R: Read,
        W: Write,
        P: Fn(&str) -> Result<Vec<Cidr>, E>,
    {
        Err("read".to_owned())
    }

    /// A read that finds nothing.
    fn read_nothing<E, R, W, P>(_: R, _: W, _: P) -> Result<Vec<Cidr>, String>
    where
        E: Display,
        R: Read,
        W: Write,
        P: Fn(&str) -> Result<Vec<Cidr>, E>,
    {
        Ok(Vec::new())
    }

    /// A write that succeeds.
    fn write_done<W: Write>(_: &[Cidr], _: W) -> Result<(), String> {
        Ok(())
    }

    /// The blocks as given, unmerged. The library's own proofs cover `aggregate`; the real one
    /// inside `read_blocks` put `read_keeps_a_good_line` past the 8 GB cap.
    fn aggregate_as_is<I: IntoIterator<Item = Cidr>>(cidrs: I) -> Vec<Cidr> {
        cidrs.into_iter().collect()
    }

    /// A parser that refuses every line with a short text. The library's own proofs cover
    /// `parse_line` and its messages.
    fn refuse(_: &str) -> Result<Vec<Cidr>, &'static str> {
        Err("bad")
    }

    /// `run` stops at a read failure and writes nothing.
    #[kani::proof]
    #[kani::stub(read_blocks, read_fails)]
    fn run_stops_when_reading_fails() {
        assert_eq!(run(&b""[..], Broken, Vec::new()), Err("read".to_owned()));
    }

    /// `run` hands what it read to the writer.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::stub(read_blocks, read_nothing)]
    #[kani::stub(write_blocks, write_done)]
    fn run_writes_what_it_read() {
        assert_eq!(run(&b""[..], Vec::new(), Vec::new()), Ok(()));
    }

    /// A good line gives its block, and nothing is reported.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::stub(io_text, short_io_text)]
    #[kani::stub(aggregate_cidr::aggregate, aggregate_as_is)]
    fn read_keeps_a_good_line() {
        let mut errors = Vec::new();
        let blocks = read_blocks(&b"::\n"[..], &mut errors, aggregate_cidr::parse_line);
        assert_eq!(blocks.map(|b| b.len()), Ok(1));
        assert!(errors.is_empty());
    }

    /// A bad line is reported with its number and skipped.
    #[kani::proof]
    #[kani::unwind(26)]
    #[kani::stub(io_text, short_io_text)]
    fn read_reports_a_bad_line() {
        let mut errors = Vec::new();
        let blocks = read_blocks(&b"x\n"[..], &mut errors, refuse);
        assert_eq!(blocks.map(|b| b.len()), Ok(0));
        assert_eq!(errors, b"line 1: bad\nline 2: bad\n");
    }

    /// A read failure stops the read.
    #[kani::proof]
    #[kani::unwind(24)]
    #[kani::stub(io_text, short_io_text)]
    fn read_fails_on_a_read_error() {
        let blocks = read_blocks(Broken, Vec::new(), refuse).map(|b| b.len());
        assert_eq!(blocks, Err("error reading input: io".to_owned()));
    }

    /// A failure to report a bad line stops the read.
    #[kani::proof]
    #[kani::unwind(26)]
    #[kani::stub(io_text, short_io_text)]
    fn read_fails_when_errors_cannot_be_written() {
        let blocks = read_blocks(&b"x\n"[..], Broken, refuse).map(|b| b.len());
        assert_eq!(blocks, Err("error writing errors: io".to_owned()));
    }

    /// One block, one line.
    #[kani::proof]
    #[kani::unwind(16)]
    #[kani::stub(io_text, short_io_text)]
    fn write_puts_one_block_per_line() {
        let block = Cidr::new(Ipv4Addr::LOCALHOST.into(), 32).unwrap();
        let mut out = Vec::new();
        assert_eq!(write_blocks(&[block], &mut out), Ok(()));
        assert_eq!(out, b"127.0.0.1/32\n");
    }

    /// A write failure is returned.
    #[kani::proof]
    #[kani::unwind(26)]
    #[kani::stub(io_text, short_io_text)]
    fn write_fails_on_a_write_error() {
        let block = Cidr::new(Ipv4Addr::LOCALHOST.into(), 32).unwrap();
        let result = write_blocks(&[block], Broken);
        assert_eq!(result, Err("error writing output: io".to_owned()));
    }

    /// Success exits 0 and reports nothing; a failure is reported and exits 1.
    #[kani::proof]
    #[kani::unwind(8)]
    fn exit_code_follows_the_result() {
        let mut errors = Vec::new();
        assert_eq!(exit_code(Ok(()), &mut errors), ExitCode::SUCCESS);
        assert!(errors.is_empty());
        assert_eq!(
            exit_code(Err("x".to_owned()), &mut errors),
            ExitCode::FAILURE
        );
        assert_eq!(errors, b"x\n");
    }
}
