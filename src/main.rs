//! `aggregate-cidr [FILE]`: reads IP blocks, one per line, from FILE or stdin and prints the
//! fewest CIDR prefixes that cover them. Bad lines are reported on stderr and skipped.

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// Reads all input, then writes the aggregate. Fails only on an I/O error.
fn run() -> Result<(), String> {
    let input: Box<dyn BufRead> = match std::env::args_os().nth(1) {
        Some(file) => Box::new(BufReader::new(
            File::open(file).map_err(|e| format!("error opening file: {e}"))?,
        )),
        None => Box::new(io::stdin().lock()),
    };
    let mut cidrs = Vec::new();
    // Split on bytes so one non-UTF-8 line is reported as invalid instead of stopping the read.
    for (index, line) in input.split(b'\n').enumerate() {
        let bytes = line.map_err(|e| format!("error reading input: {e}"))?;
        match aggregate_cidr::parse_line(&String::from_utf8_lossy(&bytes)) {
            Ok(parsed) => cidrs.extend(parsed),
            Err(e) => eprintln!("line {}: {e}", index + 1),
        }
    }
    let mut out = BufWriter::new(io::stdout().lock());
    aggregate_cidr::aggregate(cidrs)
        .iter()
        .try_for_each(|cidr| writeln!(out, "{cidr}"))
        .and_then(|()| out.flush())
        .map_err(|e| format!("error writing output: {e}"))
}
