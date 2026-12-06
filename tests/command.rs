//! Unit tests of the command's logic (`src/command.rs`, included here as a module) on bytes in
//! memory: one test per branch the Kani proofs in that file cover, plus `io_text`, which the
//! proofs stub.

#[path = "../src/command.rs"]
mod command;

use command::{exit_code, failure, io_text, read_blocks, run, write_blocks};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;

/// A reader and writer whose every call fails.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Other.into())
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Other.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Other.into())
    }
}

/// A parser that refuses every line, as the proofs' `refuse` does.
fn refuse(_: &str) -> Result<Vec<aggregate_cidr::Cidr>, &'static str> {
    Err("bad")
}

#[test]
fn run_aggregates_and_reports() {
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    let input = b"10.0.0.0/25\nbogus\n10.0.0.128/25\n";
    assert_eq!(run(&input[..], &mut out, &mut errors), Ok(()));
    assert_eq!(String::from_utf8(out).unwrap(), "10.0.0.0/24\n");
    assert_eq!(
        String::from_utf8(errors).unwrap(),
        "line 2: invalid CIDR \"bogus\"\n"
    );
}

#[test]
fn run_stops_when_reading_fails() {
    let mut out = Vec::new();
    let result = run(Broken, &mut out, Vec::new());
    assert_eq!(result, Err("error reading input: other error".to_owned()));
    assert_eq!(out, b"");
}

#[test]
fn read_keeps_a_good_line() {
    let mut errors = Vec::new();
    let blocks = read_blocks(&b"::\n"[..], &mut errors, aggregate_cidr::parse_line).unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(errors, b"");
}

#[test]
fn read_keeps_no_more_blocks_than_the_lines_cover() {
    // `::1-f::` is 119 blocks: 115 that double from ::1 up to 2^115 - 1, then blocks of 2^114,
    // 2^113 and 2^112 addresses, then the last address alone. A hundred copies cover the same
    // 119. Keeping every copy's blocks let a feed of short range lines cost about 1 KB of
    // memory per input byte.
    let input = "::1-f::\n".repeat(100);
    let blocks = read_blocks(input.as_bytes(), Vec::new(), aggregate_cidr::parse_line).unwrap();
    assert_eq!(blocks.len(), 119);
}

#[test]
fn read_numbers_every_line_the_empty_last_one_too() {
    let mut errors = Vec::new();
    let blocks = read_blocks(&b"x\n"[..], &mut errors, refuse).unwrap();
    assert_eq!(blocks.len(), 0);
    assert_eq!(errors, b"line 1: bad\nline 2: bad\n");
}

#[test]
fn read_fails_on_a_read_error() {
    let result = read_blocks(Broken, Vec::new(), refuse).map(|b| b.len());
    assert_eq!(result, Err("error reading input: other error".to_owned()));
}

#[test]
fn read_fails_when_errors_cannot_be_written() {
    let result = read_blocks(&b"x\n"[..], Broken, refuse).map(|b| b.len());
    assert_eq!(result, Err("error writing errors: other error".to_owned()));
}

#[test]
fn write_puts_one_block_per_line() {
    let blocks = [
        aggregate_cidr::Cidr::new(Ipv4Addr::LOCALHOST.into(), 32).unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ];
    let mut out = Vec::new();
    assert_eq!(write_blocks(&blocks, &mut out), Ok(()));
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "127.0.0.1/32\n2001:db8::/32\n"
    );
}

#[test]
fn write_fails_on_a_write_error() {
    let block = aggregate_cidr::Cidr::new(Ipv4Addr::LOCALHOST.into(), 32).unwrap();
    let result = write_blocks(&[block], Broken);
    assert_eq!(result, Err("error writing output: other error".to_owned()));
}

#[test]
fn failure_names_what_failed_then_why() {
    let error = io::Error::from_raw_os_error(2);
    assert_eq!(io_text(&error), "No such file or directory (os error 2)");
    assert_eq!(
        failure("error opening file", &error),
        "error opening file: No such file or directory (os error 2)"
    );
}

#[test]
fn exit_code_follows_the_result() {
    let mut errors = Vec::new();
    assert_eq!(exit_code(Ok(()), &mut errors), ExitCode::SUCCESS);
    assert_eq!(errors, b"");
    assert_eq!(
        exit_code(Err("x".to_owned()), &mut errors),
        ExitCode::FAILURE
    );
    assert_eq!(errors, b"x\n");
    // A failure that cannot even be reported still exits 1.
    assert_eq!(exit_code(Err("x".to_owned()), Broken), ExitCode::FAILURE);
}
