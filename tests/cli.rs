//! Command line tests: stdin, a file argument, bad lines, and read, write and open failures.

use std::io::Write;
use std::process::{Child, Command, Output, Stdio};

/// Start the binary with `args` and every stream piped.
fn spawn(args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_aggregate-cidr"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Run the binary with `args`, feed `stdin`, and wait for it.
fn run(args: &[&str], stdin: impl AsRef<[u8]>) -> Output {
    let mut child = spawn(args);
    // Dropping the handle closes the pipe, so the binary sees end of input.
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_ref())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn prints_nothing_for_empty_input() {
    let out = run(&[], "");
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "");
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "");
}

#[test]
fn reports_a_non_utf8_line_and_keeps_going() {
    let out = run(&[], b"10.0.0.0/25\n\xff\xfe\n10.0.0.128/25\n");
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "10.0.0.0/24\n");
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .starts_with("line 2: invalid CIDR")
    );
}

#[test]
fn fails_when_the_input_cannot_be_read() {
    // Opening a directory works on Unix; reading it fails.
    let out = run(&[std::env::temp_dir().to_str().unwrap()], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .starts_with("error reading input: ")
    );
}

#[test]
fn fails_when_the_output_cannot_be_written() {
    let mut child = spawn(&[]);
    // Close the read end before the binary writes, so its first write fails.
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"10.0.0.0/8\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .starts_with("error writing output: ")
    );
}

#[test]
fn reads_stdin_and_prints_one_block_per_line() {
    let out = run(&[], "192.168.1.0/25\r\n192.168.1.128/25\n2001:db8::1\n");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "192.168.1.0/24\n2001:db8::1/128\n"
    );
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "");
}

#[test]
fn reads_a_file_argument() {
    let file = std::env::temp_dir().join(format!("aggregate-cidr-test-{}.txt", std::process::id()));
    std::fs::write(&file, "192.168.0.*\n192.168.1.0/24\n").unwrap();
    let out = run(&[file.to_str().unwrap()], "");
    std::fs::remove_file(&file).unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "192.168.0.0/23\n");
}

#[test]
fn reports_bad_lines_and_keeps_going() {
    let out = run(&[], "192.168.1.0/24\nnot-valid\n192.168.2.0/24\n");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "192.168.1.0/24\n192.168.2.0/24\n"
    );
    // The dash makes it a range, as in the Go tool.
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "line 2: invalid range start IP \"not\"\n"
    );
}

#[test]
fn fails_on_a_missing_file() {
    let out = run(&["/nonexistent/aggregate-cidr-input.txt"], "");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "");
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .starts_with("error opening file: ")
    );
}
