use super::*;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn shell(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(script: &str, stdout: usize, stderr: usize) -> io::Result<Output> {
    collect(shell(script).spawn().unwrap(), stdout, stderr)
}

// A stopped child that was never reaped still accepts signals.
fn exists(pid: u32) -> bool {
    let signal = shell(&format!("kill -0 {pid}")).output().unwrap();
    signal.status.success()
}

// Any child that has to be stopped would otherwise run for at least 30 seconds.
fn assert_stopped(child: Child, stdout: usize, stderr: usize, message: &str) {
    let pid = child.id();
    let start = Instant::now();
    let error = collect(child, stdout, stderr).unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!(error.to_string(), message);
    assert!(!exists(pid));
}

#[test]
fn each_stream_may_use_exactly_its_limit() {
    let script = "printf 12345; printf 123 >&2; exit 7";
    let output = run(script, 5, 3).unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(
        (&*output.stdout, &*output.stderr),
        (&b"12345"[..], &b"123"[..])
    );
    for (stdout, stderr, message) in [
        (4, 3, "stdout exceeds the limit of 4 bytes"),
        (5, 2, "stderr exceeds the limit of 2 bytes"),
    ] {
        let child = shell(script).spawn().unwrap();
        assert_stopped(child, stdout, stderr, message);
    }
    let output = run("exit 0", 0, 0).unwrap();
    assert!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
}

#[test]
fn a_child_may_exit_after_closing_both_streams() {
    let output = run("printf 1; exec >&- 2>&-; sleep 0.2; exit 7", 1, 0).unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, b"1");
}

#[test]
fn both_streams_are_read_at_the_same_time() {
    // Either stream fills its pipe before the other one is closed.
    let fill = "i=0; while [ $i -lt 300 ]; do printf '%1000s' ''; i=$((i+1)); done";
    for script in [
        format!("({fill}) >&2; {fill}"),
        format!("{fill}; ({fill}) >&2"),
    ] {
        let output = run(&script, 300_000, 300_000).unwrap();
        assert_eq!(
            (output.stdout.len(), output.stderr.len()),
            (300_000, 300_000)
        );
    }
}

#[test]
fn a_flood_on_either_stream_is_stopped_while_the_other_stays_open() {
    for (redirect, message) in [
        ("", "stdout exceeds the limit of 100000 bytes"),
        (">&2", "stderr exceeds the limit of 100000 bytes"),
    ] {
        for setup in ["", "trap '' PIPE;"] {
            // One long line fills the pipe again after the limit was exceeded.
            let script = format!("{setup} printf '%0200000d' 0 {redirect}; exec sleep 30");
            let child = shell(&script).spawn().unwrap();
            assert_stopped(child, 100_000, 100_000, message);
        }
    }
}

#[test]
fn another_process_holding_the_pipes_cannot_delay_the_error() {
    for (redirect, message) in [
        ("", "stdout exceeds the limit of 1000 bytes"),
        (">&2", "stderr exceeds the limit of 1000 bytes"),
    ] {
        let script = format!("sleep 30 & printf '%0200000d' 0 {redirect}; exec sleep 30");
        let child = shell(&script).process_group(0).spawn().unwrap();
        let group = child.id();
        assert_stopped(child, 1000, 1000, message);
        // Only the other process is left in the group.
        let stopped = shell(&format!("kill -9 -{group}")).output().unwrap();
        assert!(stopped.status.success());
    }
}

#[test]
fn a_failure_to_read_either_stream_stops_the_child() {
    // Reading a directory fails.
    let directory = || OwnedFd::from(File::open("/").unwrap());
    let error = File::open("/").unwrap().read(&mut [0]).unwrap_err();
    for stdout in [true, false] {
        let mut child = shell("exec sleep 30").spawn().unwrap();
        if stdout {
            child.stdout = Some(directory().into());
        } else {
            child.stderr = Some(directory().into());
        }
        assert_stopped(child, 1000, 1000, &error.to_string());

        // Without a pipe, the reader can't start.
        let mut child = shell("exec sleep 30").spawn().unwrap();
        let message = if stdout {
            child.stdout = None;
            "stdout is not piped"
        } else {
            child.stderr = None;
            "stderr is not piped"
        };
        assert_stopped(child, 1000, 1000, message);
    }
}
