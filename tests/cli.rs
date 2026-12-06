//! Command line tests: stdin, a file argument, bad lines, and read, write and open failures.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;

/// Held around every spawn in this file. A child forked by one test thread gets a copy of
/// every descriptor another thread has open at that moment, until it execs; the broken-pipe
/// test needs no copy of its closed read end to exist, or its write may succeed.
static SPAWN: Mutex<()> = Mutex::new(());

/// Start the binary with `args` and every stream piped.
fn spawn(args: &[&str]) -> Child {
    let _guard = SPAWN.lock().unwrap();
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

/// Peak resident memory, in bytes, of one run of the binary on `stdin`, as `/usr/bin/time`
/// reports it: `<bytes>  maximum resident set size` on macOS, and
/// `Maximum resident set size (kbytes): <n>` from GNU time on Linux. `None` when there is no
/// `/usr/bin/time`, which slim Linux images lack.
fn peak_memory(stdin: &[u8]) -> Option<u64> {
    let spawned = {
        let _guard = SPAWN.lock().unwrap();
        Command::new("/usr/bin/time")
            .arg(if cfg!(target_os = "macos") {
                "-l"
            } else {
                "-v"
            })
            .arg(env!("CARGO_BIN_EXE_aggregate-cidr"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    // Unwrapped after the guard is dropped: a panic while holding SPAWN poisons it, and every
    // other test in this file then fails on its lock.
    let mut child = match spawned {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        spawned => spawned.unwrap(),
    };
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let report = String::from_utf8(out.stderr).unwrap();
    report
        .lines()
        .map(str::trim)
        .find_map(|line| {
            line.strip_suffix("maximum resident set size")
                .and_then(|bytes| bytes.trim().parse().ok())
                .or_else(|| {
                    line.strip_prefix("Maximum resident set size (kbytes):")
                        .and_then(|kilobytes| kilobytes.trim().parse::<u64>().ok())
                        .map(|kilobytes| kilobytes * 1024)
                })
        })
        .map_or_else(|| panic!("no peak memory line in: {report}"), Some)
}

#[test]
fn range_lines_cost_no_more_memory_than_plain_lines() {
    // 32 KiB of input either way. Each 8-byte range line covers 119 blocks; keeping all of
    // them for every copy made the range input cost about 1 KB per input byte, where plain
    // addresses cost tens of bytes.
    let ranges = "::1-f::\n".repeat(4096);
    let plain = "::\n".repeat(ranges.len() / 3);
    let (Some(ranges_peak), Some(plain_peak)) = (
        peak_memory(ranges.as_bytes()),
        peak_memory(plain.as_bytes()),
    ) else {
        eprintln!("skipped: no /usr/bin/time to read peak memory from");
        return;
    };
    assert!(
        ranges_peak <= 2 * plain_peak,
        "range lines peaked at {ranges_peak} bytes, plain lines at {plain_peak}"
    );
}

#[test]
fn every_proved_line_gives_its_result() {
    for (line, want) in common::LINES {
        let out = run(&[], format!("{line}\n"));
        let (stdout, stderr) = (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        );
        assert!(out.status.success(), "{line:?}");
        match want {
            Ok(blocks) => {
                let expected: String = blocks.iter().flat_map(|b| [*b, "\n"]).collect();
                assert_eq!((stdout, stderr), (expected, String::new()), "{line:?}");
            }
            Err(phrase) => {
                assert_eq!(stdout, "", "{line:?}");
                assert!(stderr.starts_with("line 1: "), "{line:?}: {stderr}");
                assert!(stderr.contains(phrase), "{line:?}: {stderr}");
            }
        }
    }
}

#[test]
fn every_proved_aggregate_gives_its_result() {
    for (input, want) in common::AGGREGATES {
        let out = run(&[], format!("{input}\n"));
        let expected: String = want.iter().flat_map(|b| [*b, "\n"]).collect();
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            expected,
            "{input:?}"
        );
    }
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
    // The whole message, the OS's reason included: checking only the start let a lost reason
    // through (cargo mutants).
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "error reading input: Is a directory (os error 21)\n"
    );
}

#[test]
fn fails_when_the_output_cannot_be_written() {
    // Stdout is a pipe whose read end is closed before the binary starts, so its first write
    // fails with a broken pipe. (A read-only file does not work: std treats a "bad file
    // descriptor" error on stdout as success.)
    let mut child = {
        let _guard = SPAWN.lock().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        Command::new(env!("CARGO_BIN_EXE_aggregate-cidr"))
            .stdin(Stdio::piped())
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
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
fn fails_when_a_bad_line_cannot_be_reported() {
    // Stderr is a pipe whose read end is closed first, so reporting the bad line fails, and
    // so does reporting that failure: only the exit code is left to say so.
    let mut child = {
        let _guard = SPAWN.lock().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        Command::new(env!("CARGO_BIN_EXE_aggregate-cidr"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(writer)
            .spawn()
            .unwrap()
    };
    child.stdin.take().unwrap().write_all(b"bogus\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "");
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

/// Writes `contents` to a new input file at `path`. Nothing may exist there yet, so a link
/// planted at the name is refused, not followed.
fn write_input(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(contents.as_bytes())
}

#[test]
fn input_file_is_never_written_through_a_planted_link() {
    // The input file of `reads_a_file_argument` has a name another user can guess; one who
    // plants a link there first must not get a file of the tester's overwritten.
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("planted-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (victim, link) = (dir.join("victim.txt"), dir.join("input.txt"));
    std::fs::write(&victim, "keep me\n").unwrap();
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let written = write_input(&link, "10.0.0.0/8\n");
    let kept = std::fs::read_to_string(&victim).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        written.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(kept, "keep me\n");
}

#[test]
fn reads_a_file_argument() {
    // Under the build's own target directory, not the shared system temp directory.
    let file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("aggregate-cidr-test-{}.txt", std::process::id()));
    write_input(&file, "192.168.0.*\n192.168.1.0/24\n").unwrap();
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
fn counts_blank_lines_and_reads_a_last_line_without_newline() {
    // The read proofs showed each piece between newlines is parsed, the empty one after a
    // final newline too; blank lines must still count, and a last line needs no newline.
    let out = run(&[], "\n\nbogus\n10.0.0.0/8");
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "10.0.0.0/8\n");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "line 3: invalid CIDR \"bogus\"\n"
    );
}

#[test]
fn output_reads_back_as_the_same_blocks() {
    // Found by fuzzing: a range over IPv4-mapped space printed IPv6 blocks that, fed back in,
    // read as other IPv4 blocks. They are IPv4 now, as in the Go tool.
    let first = run(&[], "::ffff:1.2.3.4-::ffff:1.2.3.9\n");
    let text = String::from_utf8(first.stdout).unwrap();
    assert_eq!(text, "1.2.3.4/30\n1.2.3.8/31\n");
    let second = run(&[], &text);
    assert_eq!(String::from_utf8(second.stdout).unwrap(), text);
}

#[test]
fn fails_on_a_missing_file() {
    let out = run(&["/nonexistent/aggregate-cidr-input.txt"], "");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "error opening file: No such file or directory (os error 2)\n"
    );
}
