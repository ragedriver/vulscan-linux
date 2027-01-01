use std::io::{self, Read};
use std::process::{Child, Output};
use std::sync::mpsc::{self, Sender};
use std::thread;

#[cfg(all(unix, test))]
mod tests;

const STREAMS: [&str; 2] = ["stdout", "stderr"];

// Reads the output of a running child, which may write at most the given number
// of bytes to each stream. Any error stops the child, and it is always reaped.
pub fn collect(mut child: Child, stdout: usize, stderr: usize) -> io::Result<Output> {
    let streams = read(&mut child, stdout, stderr);
    if streams.is_err() {
        // A closed pipe alone doesn't end a child that ignores SIGPIPE.
        let _ = child.kill();
    }
    let status = child.wait();
    let [stdout, stderr] = streams?;
    Ok(Output {
        status: status?,
        stdout,
        stderr,
    })
}

// A full pipe blocks the child, so read both at once. The threads aren't scoped,
// because another process can keep a pipe open after the child was stopped.
fn read(child: &mut Child, stdout: usize, stderr: usize) -> io::Result<[Vec<u8>; 2]> {
    let (sender, finished) = mpsc::channel();
    start(0, child.stdout.take(), stdout, sender.clone())?;
    start(1, child.stderr.take(), stderr, sender)?;
    let mut streams = [const { Vec::new() }; 2];
    for _ in STREAMS {
        let (i, data) = finished
            .recv()
            .map_err(|_| io::Error::other("output reader failed"))?;
        streams[i] = data?;
    }
    Ok(streams)
}

fn start(
    i: usize,
    pipe: Option<impl Read + Send + 'static>,
    limit: usize,
    sender: Sender<(usize, io::Result<Vec<u8>>)>,
) -> io::Result<()> {
    let name = STREAMS[i];
    let pipe = pipe.ok_or_else(|| io::Error::other(format!("{name} is not piped")))?;
    thread::Builder::new().spawn(move || {
        let mut data = Vec::new();
        // One more byte tells longer output from output of exactly the limit.
        let result = pipe.take(limit as u64 + 1).read_to_end(&mut data);
        let result = result.and_then(|_| {
            if data.len() > limit {
                let message = format!("{name} exceeds the limit of {limit} bytes");
                return Err(io::Error::other(message));
            }
            Ok(data)
        });
        // Nobody receives this if the other stream has already failed.
        let _ = sender.send((i, result));
    })?;
    Ok(())
}
