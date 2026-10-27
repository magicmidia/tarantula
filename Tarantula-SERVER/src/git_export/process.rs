//! Running the system `git` (03-T17, decision of the responsible: the SERVER uses the `git` binary of
//! the system, not a Git library).
//!
//! * No shell: `std::process::Command` with an argument vector built by the caller from fixed
//!   words and validated values (`remote.rs`). Nothing is interpolated into a command line.
//! * A clean environment: `env_clear()` and then only what is listed here (the PATH to find `git` and
//!   `ssh`, the Windows system variables `git` cannot start without, a private HOME, an empty global
//!   configuration, `GIT_TERMINAL_PROMPT=0`, the allowed protocols). The configuration of the user
//!   or of the machine never applies (`GIT_CONFIG_GLOBAL` is an empty file, `GIT_CONFIG_NOSYSTEM`),
//!   and neither do the hooks of a repository (`core.hooksPath` is an empty directory).
//! * A deadline and a ceiling on what `git` may write: a child that outlives its time is killed, one
//!   that writes more than the ceiling too.
//! * A secret never goes in an argument: SSH keys are files with owner-only permission, an HTTP
//!   header is passed by the environment of the child.
//!
//! `git` missing from the PATH is a state, not a crash: the caller sees `GitBinary::missing()`.

use std::{
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub struct GitBinary(Option<PathBuf>);

impl GitBinary {
    /// The first `git` (`git.exe` on Windows) that the PATH of this process names.
    pub fn locate() -> Self {
        Self(locate_in(std::env::var_os("PATH").as_deref()))
    }

    /// A specific binary (tests).
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self(Some(path.into()))
    }

    /// The feature is unavailable: there is no `git`.
    pub fn missing() -> Self {
        Self(None)
    }

    pub fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }

    pub fn is_available(&self) -> bool {
        self.0.is_some()
    }
}

/// Searches a PATH value for the `git` executable. A directory that is not absolute is skipped: a
/// relative entry would make the answer depend on the working directory.
pub fn locate_in(path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["git.exe"]
    } else {
        &["git"]
    };
    for directory in std::env::split_paths(path?) {
        if !directory.is_absolute() {
            continue;
        }
        for name in names {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Ceilings of one `git` invocation.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub network_timeout: Duration,
    pub local_timeout: Duration,
    pub max_output: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            network_timeout: Duration::from_secs(120),
            local_timeout: Duration::from_secs(30),
            max_output: 1 << 20,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum RunError {
    Spawn,
    Timeout,
    OutputTooLarge,
    Io,
}

pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }

    pub fn stderr_lower(&self) -> String {
        String::from_utf8_lossy(&self.stderr).to_ascii_lowercase()
    }
}

/// Everything that makes the environment of the child, apart from the per-call variables.
#[derive(Clone, Debug)]
pub struct Sandbox {
    /// A private directory used as HOME and TEMP.
    pub home: PathBuf,
    /// An EMPTY directory used as `core.hooksPath`.
    pub no_hooks: PathBuf,
    /// An EMPTY file used as the global configuration.
    pub empty_config: PathBuf,
    /// `GIT_CEILING_DIRECTORIES`: `git` never looks for a repository in this directory or above it.
    /// Outside a repository (or when the `.git` of the clone is damaged) it would walk up from the
    /// working directory and could adopt the `.git/config` of whatever tree the installation was
    /// put in, with its `url.<x>.insteadOf` and the like (M6). It is the root of the working
    /// directories of the exporter.
    pub ceiling: PathBuf,
    /// `ssh:https` (and `file` in tests): `GIT_ALLOW_PROTOCOL`.
    pub protocols: &'static str,
}

/// Variables added to the child environment for one call (identity of the commit, the SSH command,
/// the HTTP header). Debug never prints the values: some of them are secrets.
#[derive(Default)]
pub struct CallEnv {
    pub vars: Vec<(String, String)>,
}

impl std::fmt::Debug for CallEnv {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "CallEnv({} variables)", self.vars.len())
    }
}

impl Drop for CallEnv {
    fn drop(&mut self) {
        for (_, value) in &mut self.vars {
            zeroize::Zeroize::zeroize(value);
        }
    }
}

/// The configuration that every invocation carries, ahead of the subcommand.
fn fixed_config(sandbox: &Sandbox) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let hooks = format!("core.hooksPath={}", sandbox.no_hooks.display()).replace('\\', "/");
    for setting in [
        hooks.as_str(),
        "core.fsmonitor=false",
        "core.symlinks=false",
        "core.autocrlf=false",
        "core.protectNTFS=true",
        "core.protectHFS=true",
        "credential.helper=",
        "protocol.version=2",
        "transfer.fsckObjects=true",
        "fetch.fsckObjects=true",
        "receive.fsckObjects=true",
        "gc.auto=0",
        "maintenance.auto=false",
        "commit.gpgsign=false",
        "tag.gpgsign=false",
        "push.gpgsign=false",
        "advice.detachedHead=false",
        "http.sslVerify=true",
        "http.followRedirects=false",
        "submodule.recurse=false",
    ] {
        args.push("-c".into());
        args.push(setting.into());
    }
    // The trust store of the machine: the Windows certificate store (the system configuration that
    // would say so is ignored, so it is said here).
    #[cfg(windows)]
    {
        args.push("-c".into());
        args.push("http.sslBackend=schannel".into());
    }
    args
}

fn child_env(command: &mut Command, sandbox: &Sandbox, call: &CallEnv) {
    command.env_clear();
    // Needed to find `git` and `ssh`, and without which `git` on Windows cannot even start.
    for name in ["PATH", "SystemRoot", "SYSTEMROOT", "windir", "SystemDrive"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let home = sandbox.home.as_os_str();
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("TEMP", home)
        .env("TMP", home)
        .env("TMPDIR", home)
        .env("XDG_CONFIG_HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &sandbox.empty_config)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env(
            "GIT_CEILING_DIRECTORIES",
            sandbox.ceiling.to_string_lossy().replace('\\', "/"),
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", sandbox.protocols)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("LC_ALL", "C")
        .env("LANG", "C");
    for (name, value) in &call.vars {
        command.env(name, value);
    }
}

fn read_capped(
    mut source: impl Read + Send + 'static,
    cap: usize,
    over: Arc<AtomicBool>,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut chunk = [0_u8; 8192];
        loop {
            match source.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if kept.len() + read > cap {
                        over.store(true, Ordering::SeqCst);
                        break;
                    }
                    kept.extend_from_slice(&chunk[..read]);
                }
            }
        }
        kept
    })
}

/// Stops `child` and what it started (`git` starts `ssh` and `git-remote-https`): killing only `git`
/// would leave them holding the connection.
fn kill_tree(child: &mut std::process::Child) {
    let id = child.id().to_string();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let taskkill = std::path::Path::new(&root)
            .join("System32")
            .join("taskkill.exe");
        let _ = Command::new(taskkill)
            .args(["/F", "/T", "/PID", &id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .status();
    }
    #[cfg(unix)]
    {
        for kill in ["/bin/kill", "/usr/bin/kill"] {
            let stopped = Command::new(kill)
                .args(["-KILL", "--", &format!("-{id}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if stopped.is_ok_and(|status| status.success()) {
                break;
            }
        }
    }
    let _ = child.kill();
}

/// The system `git`, the environment it runs in and its ceilings: one value per exporter.
#[derive(Clone, Debug)]
pub struct Runner {
    pub binary: GitBinary,
    pub sandbox: Sandbox,
    pub limits: Limits,
}

impl Runner {
    /// Runs `git <fixed config> <args>` in `cwd` and waits for it: `network` picks the deadline.
    /// `stdin` (the message of a commit) is written by a thread so a child that does not read cannot
    /// block us.
    pub fn run(
        &self,
        cwd: &Path,
        args: &[&str],
        stdin: Option<&[u8]>,
        call: &CallEnv,
        network: bool,
    ) -> Result<Output, RunError> {
        let timeout = if network {
            self.limits.network_timeout
        } else {
            self.limits.local_timeout
        };
        let path = self.binary.path().ok_or(RunError::Spawn)?;
        let mut command = Command::new(path);
        command
            .args(fixed_config(&self.sandbox))
            .args(args)
            .current_dir(cwd);
        child_env(&mut command, &self.sandbox, call);
        command
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW: a service has no console to show.
            command.creation_flags(0x0800_0000);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Its own process group, so that a timeout can stop `ssh` and `git-remote-https` too.
            command.process_group(0);
        }
        let mut child = command.spawn().map_err(|_| RunError::Spawn)?;
        if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
            let bytes = bytes.to_vec();
            thread::spawn(move || {
                let _ = pipe.write_all(&bytes);
            });
        }
        let over = Arc::new(AtomicBool::new(false));
        let cap = self.limits.max_output;
        let out = child
            .stdout
            .take()
            .map(|pipe| read_capped(pipe, cap, Arc::clone(&over)));
        let err = child
            .stderr
            .take()
            .map(|pipe| read_capped(pipe, cap, Arc::clone(&over)));
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(_) => {
                    kill_tree(&mut child);
                    return Err(RunError::Io);
                }
            }
            if over.load(Ordering::SeqCst) {
                kill_tree(&mut child);
                let _ = child.wait();
                return Err(RunError::OutputTooLarge);
            }
            if Instant::now() >= deadline {
                kill_tree(&mut child);
                let _ = child.wait();
                return Err(RunError::Timeout);
            }
            thread::sleep(Duration::from_millis(10));
        };
        // The child is gone: its pipes close and the readers finish (a grandchild that kept a pipe
        // open would hold them, so the wait is bounded).
        let join = |handle: Option<thread::JoinHandle<Vec<u8>>>| -> Vec<u8> {
            let Some(handle) = handle else {
                return Vec::new();
            };
            let until = Instant::now() + Duration::from_secs(2);
            while !handle.is_finished() && Instant::now() < until {
                thread::sleep(Duration::from_millis(5));
            }
            if handle.is_finished() {
                handle.join().unwrap_or_default()
            } else {
                Vec::new()
            }
        };
        let (stdout, stderr) = (join(out), join(err));
        if over.load(Ordering::SeqCst) {
            return Err(RunError::OutputTooLarge);
        }
        Ok(Output {
            code: status.code(),
            stdout,
            stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner(root: &Path, binary: GitBinary, limits: Limits) -> Runner {
        let home = root.join("home");
        let no_hooks = root.join("no-hooks");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&no_hooks).unwrap();
        let empty_config = root.join("empty.gitconfig");
        std::fs::write(&empty_config, b"").unwrap();
        Runner {
            binary,
            sandbox: Sandbox {
                home,
                no_hooks,
                empty_config,
                ceiling: root.to_path_buf(),
                protocols: "ssh:https",
            },
            limits,
        }
    }

    #[test]
    fn a_missing_git_is_a_state_and_a_relative_path_entry_is_not_searched() {
        assert!(!GitBinary::missing().is_available());
        assert_eq!(locate_in(None), None);
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(locate_in(Some(empty.path().as_os_str())), None);
        // A relative entry is skipped even when it would hold a file called git.
        assert_eq!(locate_in(Some(std::ffi::OsStr::new("."))), None);
        let root = tempfile::tempdir().unwrap();
        let missing = runner(root.path(), GitBinary::missing(), Limits::default());
        assert_eq!(
            missing
                .run(
                    root.path(),
                    &["--version"],
                    None,
                    &CallEnv::default(),
                    false
                )
                .err(),
            Some(RunError::Spawn)
        );
    }

    #[test]
    fn git_runs_without_a_shell_in_a_clean_environment_and_with_the_fixed_configuration() {
        let git = GitBinary::locate();
        if !git.is_available() {
            eprintln!("skipped: no git in the PATH");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let runner = runner(root.path(), git, Limits::default());
        let run = |args: &[&str], call: &CallEnv| {
            runner
                .run(root.path(), args, None, call, false)
                .expect("git runs")
        };
        let version = run(&["--version"], &CallEnv::default());
        assert!(
            version.success()
                && String::from_utf8_lossy(&version.stdout).starts_with("git version")
        );
        // The hooks directory is the empty one the sandbox names.
        let hooks = run(&["config", "--get", "core.hooksPath"], &CallEnv::default());
        assert!(hooks.stdout_text().ends_with("no-hooks"));
        // A shell metacharacter in an argument is text: it is not interpreted.
        let marker = root.path().join("pwned");
        let weird = format!("x;touch {}", marker.display());
        let result = run(
            &["rev-parse", "--verify", "--", &weird],
            &CallEnv::default(),
        );
        assert!(!result.success() && !marker.exists());
        // Only the variables the caller names reach the child.
        let call = CallEnv {
            vars: vec![
                ("GIT_AUTHOR_NAME".into(), "Env Test".into()),
                ("GIT_AUTHOR_EMAIL".into(), "e@example.net".into()),
            ],
        };
        let seen = run(&["var", "GIT_AUTHOR_IDENT"], &call);
        assert!(seen.stdout_text().contains("Env Test <e@example.net>"));
    }

    #[test]
    fn a_child_that_writes_too_much_or_outlives_its_time_is_stopped() {
        let git = GitBinary::locate();
        if !git.is_available() {
            eprintln!("skipped: no git in the PATH");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let noisy = runner(
            root.path(),
            git.clone(),
            Limits {
                max_output: 50,
                ..Limits::default()
            },
        );
        assert_eq!(
            noisy
                .run(
                    root.path(),
                    &["var", "-l"],
                    None,
                    &CallEnv::default(),
                    false
                )
                .err(),
            Some(RunError::OutputTooLarge)
        );
        // `GIT_SSH_COMMAND` is run by a shell; a process that does not answer in time is stopped with
        // what it started (the shell and `sleep` below are grandchildren of `git`).
        let patient = runner(
            root.path(),
            git,
            Limits {
                network_timeout: Duration::from_millis(400),
                ..Limits::default()
            },
        );
        let stuck = CallEnv {
            // The trailing `#` turns the arguments that `git` appends into a comment.
            vars: vec![("GIT_SSH_COMMAND".into(), "sleep 30 #".into())],
        };
        let started = Instant::now();
        let result = patient.run(
            root.path(),
            &["ls-remote", "--", "ssh://git@example.invalid/x.git"],
            None,
            &stuck,
            true,
        );
        assert_eq!(result.err(), Some(RunError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
