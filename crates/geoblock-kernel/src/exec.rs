//! Contract: the only place in `geoblock-kernel` that starts child processes.
//! Inputs: program path, argv (without argv[0]), optional stdin bytes, a timeout.
//! Outputs: `Output { status, stdout, stderr }`. At most `STDOUT_CAP` bytes of stdout are kept
//! (more is `OutputParse`) and at most `STDERR_CAP` bytes of stderr (the rest is dropped); both
//! pipes are always read to the end, so the child never blocks on them.
//! Invariants: no shell; environment reduced to `PATH` and `LC_ALL=C`; stdin is fed from a
//! writer thread while stdout and stderr are drained concurrently, so a 45 MB script cannot
//! deadlock on a full pipe; the child leads its own process group, and on timeout that whole
//! group is killed (`SIGKILL`) and the child reaped before returning, so a helper the child
//! started cannot keep the pipes open and hold the caller past the timeout. A child in its own
//! group does not get the terminal's signals: when this process is interrupted, a running child
//! finishes on its own (an `nft` transaction is atomic either way). Helper
//! threads are started through `std::thread::Builder`: one that cannot be started is an `Io`
//! error, returned after the group was killed and the child reaped (never a panic).
//! A child killed by a signal reports status `128 + signal`.
//! Must not: include stdin content in errors; leave a child unreaped.

use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::Builder;
use std::time::{Duration, Instant};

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

/// Bytes read from one pipe, up to a cap; `overflowed` when the pipe carried more.
#[derive(Debug, Default)]
struct Captured {
    bytes: Vec<u8>,
    overflowed: bool,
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
    let mut command = base_command(program, args);
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = spawn(command, program)?;
    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let deadline = Instant::now() + timeout;

    std::thread::scope(|scope| {
        let started = (|| {
            let writer = match (stdin_pipe, stdin) {
                (Some(mut pipe), Some(data)) => {
                    Some(Builder::new().spawn_scoped(scope, move || {
                        let written = pipe.write_all(data);
                        drop(pipe);
                        written
                    })?)
                }
                _ => None,
            };
            let out_reader = stdout_pipe
                .map(|pipe| Builder::new().spawn_scoped(scope, move || drain(pipe, STDOUT_CAP)))
                .transpose()?;
            let err_reader = stderr_pipe
                .map(|pipe| Builder::new().spawn_scoped(scope, move || drain(pipe, STDERR_CAP)))
                .transpose()?;
            Ok::<_, std::io::Error>((writer, out_reader, err_reader))
        })();
        // Threads already started end once the child is gone (EOF or EPIPE); the scope joins them.
        let (writer, out_reader, err_reader) = match started {
            Ok(handles) => handles,
            Err(error) => {
                reap(&mut child);
                return Err(thread_error(program, &error));
            }
        };
        let waited = wait_until(&mut child, deadline);
        let write_result = writer.map(|handle| handle.join());
        let stdout = joined(out_reader, "reading child stdout")?.unwrap_or_default();
        let stderr = joined(err_reader, "reading child stderr")?.unwrap_or_default();
        let waited = waited.map_err(|error| {
            KernelError::io(format!("waiting for {}", program_name(program)), &error)
        })?;
        let Some(status) = waited else {
            return Err(KernelError::Timeout {
                program: program_name(program),
                seconds: timeout.as_secs(),
            });
        };
        let status = status_code(status);
        match write_result {
            Some(Err(_)) => {
                return Err(KernelError::Io {
                    context: format!("feeding stdin of {}", program_name(program)),
                    detail: "writer thread panicked".into(),
                });
            }
            // A child that stops reading early fails on its own; only report a write error
            // when the child claims success.
            Some(Ok(Err(error)))
                if status == 0 && error.kind() != std::io::ErrorKind::BrokenPipe =>
            {
                return Err(KernelError::io(
                    format!("feeding stdin of {}", program_name(program)),
                    &error,
                ));
            }
            _ => {}
        }
        if stdout.overflowed {
            return Err(KernelError::parse(
                format!("{} output", program_name(program)),
                format!("larger than {STDOUT_CAP} bytes"),
            ));
        }
        Ok(Output {
            status,
            stdout: stdout.bytes,
            stderr: stderr.bytes,
        })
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

/// Keeps the first `cap` bytes of `pipe` and reads the rest to the end without keeping it, so
/// the child never blocks on a full pipe.
fn drain<R: Read>(mut pipe: R, cap: u64) -> std::io::Result<Captured> {
    let mut bytes = Vec::new();
    pipe.by_ref().take(cap).read_to_end(&mut bytes)?;
    let dropped = std::io::copy(&mut pipe, &mut std::io::sink())?;
    Ok(Captured {
        bytes,
        overflowed: dropped > 0,
    })
}

fn joined<T>(
    handle: Option<std::thread::ScopedJoinHandle<'_, std::io::Result<T>>>,
    what: &str,
) -> Result<Option<T>, KernelError> {
    let Some(handle) = handle else {
        return Ok(None);
    };
    match handle.join() {
        Ok(Ok(value)) => Ok(Some(value)),
        Ok(Err(error)) => Err(KernelError::io(what.to_owned(), &error)),
        Err(_) => Err(KernelError::Io {
            context: what.to_owned(),
            detail: "thread panicked".into(),
        }),
    }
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
            // The kill fails only when the child already exited; wait reaps it either way.
            kill_group(child);
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(pause.min(deadline - now));
        pause = pause.saturating_mul(2).min(POLL_MAX);
    }
}

/// Kills the group of a child whose run is being abandoned, and reaps the child.
fn reap(child: &mut Child) {
    kill_group(child);
    let _ = child.wait();
}

fn thread_error(program: &Path, error: &std::io::Error) -> KernelError {
    KernelError::io(
        format!("starting a thread for {}", program_name(program)),
        error,
    )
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
        let helper = std::fs::read_to_string(&pid_file).unwrap();
        let state = std::fs::read_to_string(format!("/proc/{}/stat", helper.trim()))
            .ok()
            .and_then(|stat| {
                let (_, rest) = stat.rsplit_once(") ")?;
                rest.chars().next()
            });
        // Gone, or a zombie its new parent has not reaped yet.
        assert!(matches!(state, None | Some('Z')), "helper state {state:?}");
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
