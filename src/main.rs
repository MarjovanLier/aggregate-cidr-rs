//! `aggregate-cidr [FILE]`: reads IP blocks, one per line, from FILE or stdin and prints the
//! fewest CIDR prefixes that cover them. Bad lines are reported on stderr and skipped.

use aggregate_cidr::Cidr;
use std::ffi::OsString;
use std::fmt::Display;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let result =
        open_input(argument()).and_then(|input| run(input, stdout_writer(), stderr_writer()));
    exit_code(result, stderr_writer())
}

/// The file `path` names, or stdin when there is no argument.
fn open_input(path: Option<OsString>) -> Result<Box<dyn Read>, String> {
    path.map_or_else(
        || Ok(stdin_reader()),
        |path| open_file(path).map_err(|e| failure("error opening file", &e)),
    )
}

// `run` is split into reading and writing so a Kani proof can stub both: as one function, each
// `run` proof passed an 8 GB cap.

/// Reads every line of `input`, reports bad lines on `errors`, then writes the aggregate to
/// `out`. Fails only on an I/O error.
fn run(input: impl Read, out: impl Write, errors: impl Write) -> Result<(), String> {
    let cidrs = read_blocks(input, errors, aggregate_cidr::parse_line)?;
    write_blocks(&aggregate_cidr::aggregate(cidrs), out)
}

// The reading and writing below use one `read_to_end` and one `write_all`, not `BufRead::split`
// and a `BufWriter`: under Kani those passed 8 GB even on 2 bytes. The cost is holding the raw
// input in memory once, beside the blocks the run keeps anyway.

/// The blocks `parse` finds on every good line of `input`; each bad line is reported on
/// `errors` and skipped. `parse` is a parameter so a Kani proof can pass a parser with a short
/// error text: the library's quoted error text alone passed 8 GB.
fn read_blocks<E: Display>(
    mut input: impl Read,
    mut errors: impl Write,
    parse: impl Fn(&str) -> Result<Vec<Cidr>, E>,
) -> Result<Vec<Cidr>, String> {
    let mut bytes = Vec::new();
    let _read = input
        .read_to_end(&mut bytes)
        .map_err(|e| failure("error reading input", &e))?;
    let mut cidrs = Vec::new();
    // Split on bytes so one non-UTF-8 line is reported as invalid instead of stopping the read.
    // A final newline leaves an empty last piece, which parses as a blank line: no blocks.
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        match parse(&String::from_utf8_lossy(line)) {
            Ok(parsed) => cidrs.extend(parsed),
            Err(e) => writeln!(errors, "line {}: {e}", index + 1)
                .map_err(|e| failure("error writing errors", &e))?,
        }
    }
    Ok(cidrs)
}

/// Writes one block per line to `out`.
fn write_blocks(cidrs: &[Cidr], mut out: impl Write) -> Result<(), String> {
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
fn failure(what: &str, error: &io::Error) -> String {
    // Joined by hand: under Kani, `format!` with a heap string argument passed 8 GB.
    [what, ": ", &io_text(error)].concat()
}

/// The exit code for `result`, after reporting a failure on `errors`.
fn exit_code(result: Result<(), String>, mut errors: impl Write) -> ExitCode {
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

// The edge to the operating system: one std call per function, each one Kani 0.68 cannot run
// on macOS. The proofs replace them with stubs; the feature tests run them for real.

/// The first argument, if any. Kani does not model `_NSGetArgc`, which this reads.
fn argument() -> Option<OsString> {
    std::env::args_os().nth(1)
}

/// Stdin, locked. The Kani compiler crashes on stdin.
fn stdin_reader() -> Box<dyn Read> {
    Box::new(io::stdin().lock())
}

/// Stdout, locked. The Kani compiler crashes on stdout.
fn stdout_writer() -> Box<dyn Write> {
    Box::new(io::stdout().lock())
}

/// Stderr, locked. Kani does not model `pthread_mutexattr_init`, which this calls.
fn stderr_writer() -> Box<dyn Write> {
    Box::new(io::stderr().lock())
}

/// The file at `path`. Kani does not model `open`, which this calls.
fn open_file(path: OsString) -> io::Result<Box<dyn Read>> {
    Ok(Box::new(File::open(path)?))
}

/// The text of an I/O error. Under Kani, formatting even a bare error kind passed 8 GB.
fn io_text(error: &io::Error) -> String {
    error.to_string()
}

/// Kani proofs of the command, run by hand like those in `src/lib.rs`: every function above the
/// OS edge, on values in memory, one fixed input per branch, with the edge functions stubbed.
#[cfg(kani)]
mod proofs {
    use super::{
        argument, exit_code, io_text, main, open_file, open_input, read_blocks, run, stderr_writer,
        stdin_reader, stdout_writer, write_blocks,
    };
    use aggregate_cidr::Cidr;
    use std::ffi::OsString;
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

    // Stand-ins for the OS edge and for the parts a proof hands off to.

    /// No argument.
    fn no_argument() -> Option<OsString> {
        None
    }

    /// A file name as the argument.
    fn file_argument() -> Option<OsString> {
        Some(OsString::from("f"))
    }

    /// Empty input.
    fn empty_input() -> Box<dyn Read> {
        Box::new(&b""[..])
    }

    /// A writer that keeps everything.
    fn memory_writer() -> Box<dyn Write> {
        Box::new(Vec::new())
    }

    /// A file that opens, holding nothing.
    fn file_opens(_: OsString) -> io::Result<Box<dyn Read>> {
        Ok(Box::new(&b""[..]))
    }

    /// A file that cannot be opened.
    fn file_missing(_: OsString) -> io::Result<Box<dyn Read>> {
        Err(io::ErrorKind::NotFound.into())
    }

    /// The error text, without std's formatting.
    fn short_io_text(_: &io::Error) -> String {
        "io".to_owned()
    }

    /// A run that succeeds.
    fn run_done<R: Read, W: Write, E: Write>(_: R, _: W, _: E) -> Result<(), String> {
        Ok(())
    }

    /// A run that fails.
    fn run_fails<R: Read, W: Write, E: Write>(_: R, _: W, _: E) -> Result<(), String> {
        Err("run".to_owned())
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

    /// A parser that refuses every line with a short text. The library's own proofs cover
    /// `parse_line` and its messages.
    fn refuse(_: &str) -> Result<Vec<Cidr>, &'static str> {
        Err("bad")
    }

    /// `main` exits 0 when the run succeeds.
    #[kani::proof]
    #[kani::stub(argument, no_argument)]
    #[kani::stub(stdin_reader, empty_input)]
    #[kani::stub(stdout_writer, memory_writer)]
    #[kani::stub(stderr_writer, memory_writer)]
    #[kani::stub(run, run_done)]
    fn main_exits_0_on_success() {
        assert_eq!(main(), ExitCode::SUCCESS);
    }

    /// `main` exits 1 when the run fails.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::stub(argument, no_argument)]
    #[kani::stub(stdin_reader, empty_input)]
    #[kani::stub(stdout_writer, memory_writer)]
    #[kani::stub(stderr_writer, memory_writer)]
    #[kani::stub(run, run_fails)]
    fn main_exits_1_on_failure() {
        assert_eq!(main(), ExitCode::FAILURE);
    }

    /// No argument means stdin.
    #[kani::proof]
    #[kani::stub(stdin_reader, empty_input)]
    fn open_input_falls_back_to_stdin() {
        assert!(open_input(None).is_ok());
    }

    /// An argument names a file to open.
    #[kani::proof]
    #[kani::stub(argument, file_argument)]
    #[kani::stub(stdin_reader, empty_input)]
    #[kani::stub(open_file, file_opens)]
    fn open_input_opens_the_named_file() {
        assert!(open_input(argument()).is_ok());
    }

    /// A file that cannot be opened is an error that says so.
    #[kani::proof]
    #[kani::unwind(24)]
    #[kani::stub(stdin_reader, empty_input)]
    #[kani::stub(open_file, file_missing)]
    #[kani::stub(io_text, short_io_text)]
    fn open_input_reports_a_missing_file() {
        let result = open_input(Some(OsString::from("f"))).map(|_| ());
        assert_eq!(result, Err("error opening file: io".to_owned()));
    }

    /// `run` stops at a read failure and writes nothing.
    #[kani::proof]
    #[kani::stub(read_blocks, read_fails)]
    fn run_stops_when_reading_fails() {
        assert_eq!(run(&b""[..], Broken, Vec::new()), Err("read".to_owned()));
    }

    /// `run` hands what it read, aggregated, to the writer.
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
