//! Contract: the only place in `geoblock-kernel` that starts child processes.
//! Inputs: program path, argv (without argv[0]), optional stdin bytes, a timeout.
//! Outputs: `Output { status, stdout, stderr }`. At most `STDOUT_CAP` bytes of stdout are kept
//! (more is `OutputParse`) and at most `STDERR_CAP` bytes of stderr (the rest is dropped); both
//! pipes are always read to the end, so the child never blocks on them. `stream` hands stdout to
//! a function as it arrives instead of keeping it.
//! Invariants: no shell; environment reduced to `PATH` and `LC_ALL=C`; one loop feeds stdin and
//! drains stdout and stderr as each pipe is ready, so a 45 MB script cannot deadlock on a full
//! pipe; the timeout covers the whole run: feeding stdin, reading both pipes to their end and the
//! child's exit. The child leads its own process group. At the timeout that whole group is
//! killed (`SIGKILL`) and the child reaped, and the caller returns without waiting for the pipes
//! again: neither a helper the child left behind nor one that moved to another group can hold it
//! by keeping a pipe open. The child is reaped only when its pipes are at their end or its group
//! was killed, so the group id cannot name another group by then. A child in its own
//! group does not get the terminal's signals: when this process is interrupted, a running child
//! finishes on its own (an `nft` transaction is atomic either way).
//! A child killed by a signal reports status `128 + signal`.
//! Must not: include stdin content in errors; leave a child unreaped.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process_group};

use crate::error::{KernelError, trimmed_excerpt};

/// `PATH` given to every child: programs that re-exec helpers still find them.
pub const CHILD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Longest pause between two exit polls.
const POLL_MAX: Duration = Duration::from_millis(20);

/// Most stdout bytes kept from one child; more is `OutputParse`. The largest output captured
/// whole is a foreign table listed with its elements (`foreign::view`; one as large as this
/// tool's own full dataset lists as about 45 MB).
pub const STDOUT_CAP: u64 = 256 << 20;
/// Most stderr bytes kept from one child; the rest is drained and dropped (errors keep only an
/// excerpt of `STDERR_LIMIT` bytes).
pub const STDERR_CAP: u64 = 64 << 10;

/// Most bytes read from a pipe at once (the default capacity of a pipe).
const CHUNK: usize = 64 << 10;

/// The first bytes of a stream, up to a cap; `overflowed` when it carried more.
#[derive(Debug)]
struct Captured {
    bytes: Vec<u8>,
    cap: u64,
    overflowed: bool,
}

impl Captured {
    fn new(cap: u64) -> Self {
        Self {
            bytes: Vec::new(),
            cap,
            overflowed: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        let kept = u64::try_from(self.bytes.len()).unwrap_or(u64::MAX);
        let room = usize::try_from(self.cap.saturating_sub(kept)).unwrap_or(usize::MAX);
        self.bytes
            .extend_from_slice(&chunk[..room.min(chunk.len())]);
        self.overflowed |= chunk.len() > room;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    #[must_use]
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Runs `program args...` and waits for it, killing it after `timeout`.
///
/// # Errors
/// `ProgramMissing` when the program does not exist, `Timeout` when it was killed,
/// `Io` when pipes or the wait fail, `OutputParse` when stdout exceeds `STDOUT_CAP`.
/// A non-zero exit status is NOT an error here.
pub fn run(
    program: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, KernelError> {
    let mut stdout = Captured::new(STDOUT_CAP);
    let mut output = stream(program, args, stdin, timeout, |chunk| stdout.push(chunk))?;
    if stdout.overflowed {
        return Err(KernelError::parse(
            format!("{} output", program_name(program)),
            format!("larger than {STDOUT_CAP} bytes"),
        ));
    }
    output.stdout = stdout.bytes;
    Ok(output)
}

/// Like `run`, but gives stdout to `sink` in the pieces it arrives in; `Output::stdout` is empty.
///
/// # Errors
/// As `run`, without the limit on stdout.
pub(crate) fn stream(
    program: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout: Duration,
    sink: impl FnMut(&[u8]),
) -> Result<Output, KernelError> {
    let mut command = base_command(program, args);
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = spawn(command, program)?;
    let deadline = Instant::now() + timeout;
    let mut pipes = Pipes {
        stdin: child.stdin.take(),
        stdout: child.stdout.take(),
        stderr: child.stderr.take(),
    };
    let mut stderr = Captured::new(STDERR_CAP);
    let exchanged = pipes.exchange(stdin.unwrap_or_default(), sink, &mut stderr, deadline);
    let waited = match exchanged {
        Ok(Some(written)) => {
            wait_until(&mut child, deadline).map(|status| Some((status?, written)))
        }
        Ok(None) => reap(&mut child).map(|_| None),
        Err(error) => {
            let _ = reap(&mut child);
            Err(error)
        }
    };
    let waited = waited
        .map_err(|error| KernelError::io(format!("running {}", program_name(program)), &error))?;
    let Some((status, written)) = waited else {
        return Err(KernelError::Timeout {
            program: program_name(program),
            seconds: timeout.as_secs(),
        });
    };
    let status = status_code(status);
    // A child that stops reading early fails on its own; only report a write error when the
    // child claims success.
    if let Err(error) = written
        && status == 0
        && error.kind() != ErrorKind::BrokenPipe
    {
        return Err(KernelError::io(
            format!("feeding stdin of {}", program_name(program)),
            &error,
        ));
    }
    Ok(Output {
        status,
        stdout: Vec::new(),
        stderr: stderr.bytes,
    })
}

/// Like `run`, but a non-zero exit status becomes `ProgramFailed` (stderr, else stdout, trimmed).
///
/// # Errors
/// Everything `run` returns, plus `ProgramFailed`.
pub fn run_checked(
    program: &Path,
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, KernelError> {
    checked(program, run(program, args, stdin, timeout)?)
}

pub(crate) fn checked(program: &Path, output: Output) -> Result<Output, KernelError> {
    if output.success() {
        return Ok(output);
    }
    Err(failure(
        program,
        output.status,
        &output.stderr,
        &output.stdout,
    ))
}

pub(crate) fn failure(program: &Path, status: i32, stderr: &[u8], stdout: &[u8]) -> KernelError {
    let source = if stderr.iter().all(u8::is_ascii_whitespace) {
        stdout
    } else {
        stderr
    };
    KernelError::ProgramFailed {
        program: program_name(program),
        status,
        stderr: trimmed_excerpt(source),
    }
}

pub(crate) fn program_name(program: &Path) -> String {
    program.display().to_string()
}

fn base_command(program: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", CHILD_PATH)
        .env("LC_ALL", "C")
        // Its own process group, so a timeout can kill everything it started (`kill_group`).
        .process_group(0);
    command
}

fn spawn(mut command: Command, program: &Path) -> Result<Child, KernelError> {
    command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            KernelError::ProgramMissing {
                program: program_name(program),
            }
        } else {
            KernelError::io(format!("cannot start {}", program_name(program)), &error)
        }
    })
}

fn status_code(status: ExitStatus) -> i32 {
    match (status.code(), status.signal()) {
        (Some(code), _) => code,
        (None, Some(signal)) => signal.saturating_add(128),
        (None, None) => -1,
    }
}

/// This side of a child's pipes; one that is finished with is closed (`None`).
struct Pipes {
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
}

impl Pipes {
    /// Writes `data` to stdin and reads stdout and stderr to their end. `Ok(None)` when that is
    /// not done by `deadline`; the inner result is how the writing ended.
    fn exchange(
        &mut self,
        data: &[u8],
        mut stdout: impl FnMut(&[u8]),
        stderr: &mut Captured,
        deadline: Instant,
    ) -> std::io::Result<Option<std::io::Result<()>>> {
        let mut rest = data;
        let mut written = Ok(());
        let mut chunk = vec![0_u8; CHUNK];
        if let Some(pipe) = &self.stdin {
            // A write to a blocking pipe waits for room for all of it, past any deadline.
            rustix::io::ioctl_fionbio(pipe, true)?;
        }
        loop {
            if rest.is_empty() {
                self.stdin = None;
            }
            if self.stdin.is_none() && self.stdout.is_none() && self.stderr.is_none() {
                return Ok(Some(written));
            }
            let Some([write, read_out, read_err]) = self.ready(deadline)? else {
                return Ok(None);
            };
            if write && let Some(pipe) = &mut self.stdin {
                match pipe.write(rest) {
                    Ok(count) => rest = &rest[count..],
                    Err(error) if is_retry(&error) => {}
                    Err(error) => {
                        written = Err(error);
                        self.stdin = None;
                    }
                }
            }
            if read_out {
                read_chunk(&mut self.stdout, &mut chunk, &mut stdout)?;
            }
            if read_err {
                read_chunk(&mut self.stderr, &mut chunk, |bytes| stderr.push(bytes))?;
            }
        }
    }

    /// Waits until a pipe can be used (or is at its end) and tells which: stdin, stdout, stderr.
    /// `None` at `deadline`.
    fn ready(&self, deadline: Instant) -> std::io::Result<Option<[bool; 3]>> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            let mut polled = Vec::with_capacity(3);
            if let Some(pipe) = &self.stdin {
                polled.push((0, PollFd::new(pipe, PollFlags::OUT)));
            }
            if let Some(pipe) = &self.stdout {
                polled.push((1, PollFd::new(pipe, PollFlags::IN)));
            }
            if let Some(pipe) = &self.stderr {
                polled.push((2, PollFd::new(pipe, PollFlags::IN)));
            }
            let (which, mut fds): (Vec<usize>, Vec<PollFd<'_>>) = polled.into_iter().unzip();
            let left = Timespec::try_from(left).map_err(std::io::Error::other)?;
            match poll(&mut fds, Some(&left)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => {}
                Ok(_) => {
                    let mut ready = [false; 3];
                    for (index, fd) in which.into_iter().zip(&fds) {
                        ready[index] = !fd.revents().is_empty();
                    }
                    return Ok(Some(ready));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn is_retry(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

/// Reads once from a pipe that is ready; closes it at its end.
fn read_chunk<R: Read>(
    pipe: &mut Option<R>,
    chunk: &mut [u8],
    mut sink: impl FnMut(&[u8]),
) -> std::io::Result<()> {
    let Some(open) = pipe else {
        return Ok(());
    };
    match open.read(chunk) {
        Ok(0) => *pipe = None,
        Ok(count) => sink(&chunk[..count]),
        Err(error) if is_retry(&error) => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

/// Kills the process group `child` leads. Only for a child that was not reaped yet: until
/// then its pid, and with it the group id, cannot name anything else.
fn kill_group(child: &mut Child) {
    let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
    let killed = group.is_some_and(|group| kill_process_group(group, Signal::KILL).is_ok());
    if !killed {
        // The group is already empty, or cannot be signalled: the child itself at least.
        let _ = child.kill();
    }
}

/// Waits for `child`, polling with a growing pause; kills its process group and reaps it at
/// `deadline`. Returns `Ok(None)` on timeout.
fn wait_until(child: &mut Child, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    let mut pause = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let now = Instant::now();
        if now >= deadline {
            reap(child)?;
            return Ok(None);
        }
        std::thread::sleep(pause.min(deadline - now));
        pause = pause.saturating_mul(2).min(POLL_MAX);
    }
}

/// Kills the group of a child whose run is over, and reaps the child. The kill fails only when
/// the group is gone already; the wait reaps the child either way.
fn reap(child: &mut Child) -> std::io::Result<ExitStatus> {
    kill_group(child);
    child.wait()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;

    fn sh() -> &'static Path {
        Path::new("/bin/sh")
    }

    #[test]
    fn missing_program_is_reported_as_missing() {
        let error = run(
            Path::new("/nonexistent/nft"),
            &[],
            None,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(error.code(), Code::ProgramMissing);
    }

    #[test]
    fn environment_is_reduced_to_path_and_lc_all() {
        let output = run(sh(), &["-c", "env | sort"], None, Duration::from_secs(5)).unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let mut keys: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split('=').next())
            .collect();
        keys.retain(|key| *key != "PWD" && *key != "SHLVL" && *key != "_");
        assert_eq!(keys, ["LC_ALL", "PATH"], "{text}");
        assert!(text.contains("LC_ALL=C\n"));
    }

    #[test]
    fn large_stdin_and_large_outputs_do_not_deadlock() {
        // 8 MiB in, echoed to stdout, plus 1 MiB of stderr: needs concurrent draining.
        let data = vec![b'x'; 8 << 20];
        let output = run(
            sh(),
            &["-c", "cat; head -c 1048576 /dev/zero >&2"],
            Some(&data),
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(output.status, 0);
        assert_eq!(output.stdout.len(), data.len());
        assert_eq!(output.stderr.len() as u64, STDERR_CAP);
    }
    #[test]
    fn timeout_kills_and_reports() {
        let started = Instant::now();
        let error = run(
            sh(),
            &["-c", "exec sleep 30"],
            None,
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(error.code(), Code::Timeout);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn timeout_kills_the_helpers_the_child_started() {
        // The shell starts a helper that inherits both pipes and would hold them open for 30 s:
        // the run can only return once the helper is dead too.
        let dir = std::env::temp_dir().join(format!("geoblock-exec-group-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("helper.pid");
        let script = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
        let started = Instant::now();
        let error = run(sh(), &["-c", &script], None, Duration::from_millis(500)).unwrap_err();
        assert_eq!(error.code(), Code::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "returned after {:?}",
            started.elapsed()
        );
        assert_dies(&pid_file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Waits until the process whose id `pid_file` holds is gone, or a zombie its new parent has
    /// not reaped yet: a kill takes effect a moment after it was sent.
    fn assert_dies(pid_file: &Path) {
        let pid = std::fs::read_to_string(pid_file).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
                .ok()
                .and_then(|stat| {
                    let (_, rest) = stat.rsplit_once(") ")?;
                    rest.chars().next()
                });
            if matches!(state, None | Some('Z')) {
                return;
            }
            assert!(Instant::now() < deadline, "helper state {state:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_helper_that_outlives_the_child_does_not_hold_the_caller_past_the_timeout() {
        // The child ends with status 0 once its helper runs; the helper keeps stdout and stderr
        // open for 30 s, or only stdin. With `setsid` it reports from its own session, out of
        // the child's group, so the timeout cannot kill it.
        let dir =
            std::env::temp_dir().join(format!("geoblock-exec-outlive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("helper.pid");
        let report = format!("echo $$ > {0}.new; mv {0}.new {0}", pid_file.display());
        let wait = format!("until [ -e {} ]; do sleep 0.01; done", pid_file.display());
        let data = vec![b'z'; 1 << 20];
        for (helper, stdin) in [
            (format!("sh -c '{report}; exec sleep 30'"), None),
            (
                format!("exec 3<&0; sh -c '{report}; exec sleep 30' >/dev/null 2>&1"),
                Some(data.as_slice()),
            ),
            (format!("setsid sh -c '{report}; exec sleep 30'"), None),
        ] {
            let _ = std::fs::remove_file(&pid_file);
            let script = format!("{helper} & {wait}; exit 0");
            // On a loaded machine the helper may not have started by the timeout, and then the
            // run says nothing: again, with more time.
            for timeout in [500, 2_000, 8_000].map(Duration::from_millis) {
                let started = Instant::now();
                let result = run(sh(), &["-c", &script], stdin, timeout);
                let elapsed = started.elapsed();
                assert!(
                    elapsed < timeout + Duration::from_secs(10),
                    "{helper}: a timeout of {timeout:?} held the caller for {elapsed:?}: {result:?}"
                );
                assert_eq!(result.unwrap_err().code(), Code::Timeout, "{helper}");
                if pid_file.exists() {
                    break;
                }
            }
            if helper.starts_with("setsid") {
                let pid = std::fs::read_to_string(&pid_file).unwrap();
                let pid = Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
                match rustix::process::kill_process(pid, Signal::KILL) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                    Err(error) => panic!("{error}"),
                }
            }
            assert_dies(&pid_file);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_child_runs_in_its_own_process_group() {
        let output = run(
            sh(),
            &["-c", "echo $$; cut -d' ' -f5 /proc/$$/stat"],
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), lines.next(), "pid equals pgid: {text}");
    }

    #[test]
    fn exit_status_and_failure_text() {
        let output = run(
            sh(),
            &["-c", "echo oops >&2; exit 3"],
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(output.status, 3);
        let error = checked(sh(), output).unwrap_err();
        assert_eq!(
            error,
            KernelError::ProgramFailed {
                program: "/bin/sh".into(),
                status: 3,
                stderr: "oops".into()
            }
        );
        let killed = run(sh(), &["-c", "kill -9 $$"], None, Duration::from_secs(5)).unwrap();
        assert_eq!(killed.status, 137);
    }

    #[test]
    fn failure_never_contains_stdin() {
        let secret = b"table inet geoblock { secret-body }";
        let error = run_checked(
            sh(),
            &["-c", "cat >/dev/null; exit 1"],
            Some(secret),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("secret-body"));
    }

    #[test]
    fn child_that_ignores_stdin_still_reports_its_status() {
        let data = vec![b'y'; 4 << 20];
        let output = run(sh(), &["-c", "exit 0"], Some(&data), Duration::from_secs(5)).unwrap();
        assert_eq!(output.status, 0);
    }
}
