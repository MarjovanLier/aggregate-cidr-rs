//! The real command, so the six OS edge functions Kani cannot run (the argument, stdin,
//! stdout, stderr, opening a file and the text of an I/O error) run here. Build it first:
//! `cargo build --release` in the crate root, or set `AGGREGATE_CIDR_BIN` to the binary.
//!
//! The first byte picks how the rest reaches the command: as stdin, as a file named by the
//! argument, or as a file that does not exist. With input, stdout must be the library's own
//! aggregate of the lines and stderr one numbered line per refused line; with a missing file,
//! exit code 1 and the OS's reason.

#![no_main]

use aggregate_cidr::{aggregate, parse_line};
use libfuzzer_sys::fuzz_target;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// The binary under test.
fn binary() -> String {
    std::env::var("AGGREGATE_CIDR_BIN").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../target/release/aggregate-cidr").to_owned()
    })
}

/// A file name no other run of this process uses.
fn temp_path() -> std::path::PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("aggregate-cidr-fuzz-{}-{n}", std::process::id()))
}

/// What the command must print for `input`: the library's aggregate, and one numbered line per
/// refused line, split on bytes as the command splits.
fn expected(input: &[u8]) -> (String, Vec<usize>) {
    let mut blocks = Vec::new();
    let mut refused = Vec::new();
    for (index, line) in input.split(|b| *b == b'\n').enumerate() {
        match parse_line(&String::from_utf8_lossy(line)) {
            Ok(parsed) => blocks.extend(parsed),
            Err(_) => refused.push(index + 1),
        }
    }
    let out = aggregate(blocks)
        .iter()
        .flat_map(|cidr| [cidr.to_string(), "\n".to_owned()])
        .collect();
    (out, refused)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, input)) = data.split_first() else {
        return;
    };
    let mut command = Command::new(binary());
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let path = temp_path();
    match mode % 3 {
        0 => {}
        1 => {
            // A new file only: a link planted at the guessable name is refused, not followed.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap()
                .write_all(input)
                .unwrap();
            let _ = command.arg(&path);
        }
        _ => {
            let _ = command.arg(&path);
        }
    }
    let mut child = command.spawn().expect("build the binary first: cargo build --release");
    let feed = if mode % 3 == 0 { input } else { &[][..] };
    child.stdin.take().unwrap().write_all(feed).unwrap();
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_file(&path);
    let (stdout, stderr) = (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    );

    if mode % 3 == 2 {
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            "error opening file: No such file or directory (os error 2)\n"
        );
        return;
    }
    let (want_out, refused) = expected(input);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(stdout, want_out);
    let numbers: Vec<usize> = stderr
        .lines()
        .map(|l| {
            let rest = l.strip_prefix("line ").expect("each report starts with `line `");
            rest.split(':').next().unwrap().parse().unwrap()
        })
        .collect();
    assert_eq!(numbers, refused);
});
