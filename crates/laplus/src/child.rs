//! Run a child process with input, captured output and a time limit.

use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Run `cmd` to completion, feeding `stdin`. `Ok(None)` if it ran past
/// `timeout`; it is then killed with its whole process group, so a child it
/// started cannot keep the output pipes (and this call) open.
pub fn run(
    cmd: &mut Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<Option<Output>> {
    let mut child = cmd
        .process_group(0)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let writer = stdin.map(|bytes| {
        let input = bytes.to_vec();
        let mut pipe_in = child.stdin.take();
        thread::spawn(move || {
            if let Some(p) = pipe_in.as_mut() {
                let _ = p.write_all(&input);
            }
        })
    });
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let read_out = thread::spawn(move || drain(out.as_mut()));
    let read_err = thread::spawn(move || drain(err.as_mut()));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            crate::macos::kill_group(child.id());
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    let stdout = read_out.join().unwrap_or_default();
    let stderr = read_err.join().unwrap_or_default();
    Ok(status.map(|status| Output {
        status,
        stdout,
        stderr,
    }))
}

fn drain(r: Option<&mut impl Read>) -> Vec<u8> {
    let mut buf = vec![];
    if let Some(r) = r {
        let _ = r.read_to_end(&mut buf);
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_output_and_feeds_stdin() {
        let out = run(
            Command::new("/bin/sh").args(["-c", "cat; echo err >&2; exit 3"]),
            Some(b"in"),
            Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (
                out.stdout.as_slice(),
                out.stderr.as_slice(),
                out.status.code()
            ),
            (&b"in"[..], &b"err\n"[..], Some(3))
        );
    }

    #[test]
    fn kills_the_childs_children_on_timeout() {
        let t = Instant::now();
        let out = run(
            Command::new("/bin/sh").args(["-c", "sleep 5; echo late"]),
            None,
            Duration::from_millis(100),
        )
        .unwrap();
        assert!(out.is_none());
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn none_stdin_is_not_a_pipe() {
        // Real `op item create` treats a piped stdin as a JSON template and
        // fails with "invalid JSON in piped input" on an empty pipe.
        let out = run(
            Command::new("/bin/sh").args(["-c", "test ! -p /dev/stdin"]),
            None,
            Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        assert!(out.status.success(), "stdin must not be a pipe when None");
    }

    #[test]
    fn kills_on_timeout() {
        let t = Instant::now();
        let out = run(
            Command::new("/bin/sleep").arg("5"),
            None,
            Duration::from_millis(100),
        )
        .unwrap();
        assert!(out.is_none());
        assert!(t.elapsed() < Duration::from_secs(3));
    }
}
