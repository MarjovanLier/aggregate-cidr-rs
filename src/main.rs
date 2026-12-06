//! `aggregate-cidr [FILE]`: reads IP blocks, one per line, from FILE or stdin and prints the
//! fewest CIDR prefixes that cover them. Bad lines are reported on stderr and skipped.

mod command;

use command::{exit_code, failure, run};
use std::ffi::OsString;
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

// The edge to the operating system: one std call per function, each one Kani 0.68 cannot run
// on macOS. The proofs replace them with stubs; the feature tests and the `command` fuzz target
// run them for real.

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

/// Kani proofs of `main` and `open_input`, run by hand like those in `src/lib.rs`, with the OS
/// edge stubbed; `command.rs` holds the proofs of the rest.
#[cfg(kani)]
mod proofs {
    use super::{
        argument, main, open_file, open_input, stderr_writer, stdin_reader, stdout_writer,
    };
    use std::ffi::OsString;
    use std::io::{self, Read, Write};
    use std::process::ExitCode;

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

    /// `main` exits 0 when the run succeeds.
    #[kani::proof]
    #[kani::stub(argument, no_argument)]
    #[kani::stub(stdin_reader, empty_input)]
    #[kani::stub(stdout_writer, memory_writer)]
    #[kani::stub(stderr_writer, memory_writer)]
    #[kani::stub(crate::command::run, run_done)]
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
    #[kani::stub(crate::command::run, run_fails)]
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
    #[kani::stub(crate::command::io_text, short_io_text)]
    fn open_input_reports_a_missing_file() {
        let result = open_input(Some(OsString::from("f"))).map(|_| ());
        assert_eq!(result, Err("error opening file: io".to_owned()));
    }
}
