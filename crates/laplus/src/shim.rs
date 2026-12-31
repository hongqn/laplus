//! The `op` an agent sees (laplus symlinked as `op`, first on PATH).
//!
//! Inside an agent session it sends the command to the daemon. Everywhere
//! else, or when the daemon is not running, it runs the real `op` unchanged, so
//! 1Password's own prompt applies, as before laplus.
//!
//! On a host without a daemon but with `~/.laplus/upstream.sock` (a forward of
//! the Mac's remote socket), it sends the command to the Mac's daemon, naming
//! its agent session in the request, and never falls back to a local `op`.
//!
//! `op run` is handled here: the daemon resolves the `op://` references (with
//! approval) and the command is exec'd with the values in its environment. The
//! output masking of the real `op run` is not reproduced.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};
use std::{env, fs};

use std::path::{Path, PathBuf};

use laplus_core::policy;
use laplus_core::wire::{Call, Origin, Request, Response};

use crate::config::Config;
use crate::macos;

/// Where requests go: the local daemon, or the Mac's daemon through the
/// forward, with this host's session as the origin.
struct Route {
    socket: PathBuf,
    origin: Option<Origin>,
}

/// Run as `op <argv>`.
pub fn main(cfg: &Config, argv: Vec<String>) -> ExitCode {
    let bypass = env_set("OP_SERVICE_ACCOUNT_TOKEN") || env_set("LAPLUS_DISABLE");
    let session = macos::procs::find_session(macos::own_pid(), &cfg.agent_names);
    let route = if bypass {
        None
    } else if cfg.socket().exists() {
        session.map(|_| Route {
            socket: cfg.socket(),
            origin: None,
        })
    } else if cfg.upstream_socket().exists() {
        let Some(s) = session else {
            eprintln!(
                "laplus: op on {} goes to laplus on the Mac, which serves agent sessions only",
                cfg.host_name
            );
            return ExitCode::from(1);
        };
        Some(Route {
            socket: cfg.upstream_socket(),
            origin: Some(Origin {
                host: cfg.host_name.clone(),
                label: macos::procs::describe(&s),
                pid: s.pid,
                start_us: s.start_us,
            }),
        })
    } else {
        None
    };
    let Some(route) = route else {
        return exec_real(cfg, &argv);
    };
    let sub = policy::subcommand(&argv);
    let result = if sub.as_deref() == Some("run") {
        op_run(cfg, &route, &argv)
    } else {
        op(&route, argv.clone(), sub.as_deref())
    };
    match result {
        Ok(code) => code,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && route.origin.is_some() => {
            eprintln!(
                "laplus: cannot reach laplus on the Mac through {} (is the rex forward up?): {e}",
                route.socket.display()
            );
            ExitCode::from(1)
        }
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            eprintln!("laplus: daemon not running; using op directly");
            exec_real(cfg, &argv)
        }
        Err(e) => {
            eprintln!("laplus: {e}");
            ExitCode::from(1)
        }
    }
}

fn env_set(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty())
}

fn exec_real(cfg: &Config, argv: &[String]) -> ExitCode {
    let err = Command::new(&cfg.real_op).args(argv).exec();
    eprintln!("laplus: cannot run {}: {err}", cfg.real_op.display());
    ExitCode::from(127)
}

/// Any `op` command other than `run`: the daemon runs it.
fn op(route: &Route, argv: Vec<String>, sub: Option<&str>) -> io::Result<ExitCode> {
    if sub == Some("inject") && route.origin.is_some() {
        return remote_inject(route, argv);
    }
    let reads_stdin = sub == Some("inject") && policy::classify(&argv).inject.in_file.is_none();
    let stdin = if reads_stdin {
        let mut buf = vec![];
        io::stdin().read_to_end(&mut buf)?;
        Some(buf)
    } else if policy::accepts_optional_stdin(&argv) && !io::stdin().is_terminal() {
        let mut buf = vec![];
        io::stdin().read_to_end(&mut buf)?;
        (!buf.is_empty()).then_some(buf)
    } else {
        None
    };
    let resp = call(route, Call::Op { argv, stdin })?;
    io::stdout().write_all(resp.stdout.expose())?;
    io::stderr().write_all(&resp.stderr)?;
    Ok(exit_code(resp.rc))
}

/// `op inject` from another host: the template and the output are files here,
/// so the shim reads and writes them and the Mac only renders stdin to stdout.
fn remote_inject(route: &Route, argv: Vec<String>) -> io::Result<ExitCode> {
    let args = policy::classify(&argv).inject;
    let template = match &args.in_file {
        Some(f) => fs::read(f)?,
        None => {
            let mut buf = vec![];
            io::stdin().read_to_end(&mut buf)?;
            buf
        }
    };
    let resp = call(
        route,
        Call::Op {
            argv: without_file_flags(&argv),
            stdin: Some(template),
        },
    )?;
    io::stderr().write_all(&resp.stderr)?;
    if resp.rc != 0 {
        return Ok(exit_code(resp.rc));
    }
    let Some(out) = &args.out_file else {
        io::stdout().write_all(resp.stdout.expose())?;
        return Ok(ExitCode::SUCCESS);
    };
    let mode = match args.file_mode.as_deref().map(|m| u32::from_str_radix(m, 8)) {
        None => 0o600,
        Some(Ok(m)) if m <= 0o777 => m,
        Some(_) => {
            eprintln!("laplus: --file-mode must be octal, e.g. 0600");
            return Ok(ExitCode::from(1));
        }
    };
    write_private(Path::new(out), resp.stdout.expose(), mode, args.force)?;
    Ok(ExitCode::SUCCESS)
}

/// `argv` without inject's file flags (and their values).
fn without_file_flags(argv: &[String]) -> Vec<String> {
    const WITH_VALUE: &[&str] = &["--in-file", "-i", "--out-file", "-o", "--file-mode"];
    let mut out = vec![];
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let name = a.split_once('=').map_or(a.as_str(), |(n, _)| n);
        if WITH_VALUE.contains(&name) {
            if !a.contains('=') {
                it.next();
            }
        } else if a != "--force" && a != "-f" {
            out.push(a.clone());
        }
    }
    out
}

/// Write `contents` with `mode`; an existing file only with `overwrite`.
fn write_private(path: &Path, contents: &[u8], mode: u32, overwrite: bool) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = fs::OpenOptions::new();
    opts.write(true).mode(mode);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            io::Error::new(e.kind(), format!("{} exists (use --force)", path.display()))
        } else {
            e
        }
    })?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.write_all(contents)
}

/// `op run [--env-file F]... [--no-masking] -- cmd args`. Global flags,
/// `--environment` and anything else unusual go to the real `op`.
fn op_run(cfg: &Config, route: &Route, argv: &[String]) -> io::Result<ExitCode> {
    let Some(("run", rest)) = argv.split_first().map(|(a, r)| (a.as_str(), r)) else {
        return Ok(exec_real(cfg, argv));
    };
    let Some(sep) = rest.iter().position(|a| a == "--") else {
        eprintln!("laplus: use `op run [flags] -- command`");
        return Ok(ExitCode::from(2));
    };
    let (flags, cmd) = (&rest[..sep], &rest[sep + 1..]);
    if cmd.is_empty() {
        eprintln!("laplus: op run needs a command after --");
        return Ok(ExitCode::from(2));
    }
    let mut vars: BTreeMap<String, String> = env::vars().collect();
    let mut i = 0;
    while i < flags.len() {
        let f = flags[i].as_str();
        if let Some(path) = f.strip_prefix("--env-file=") {
            vars.extend(parse_env_file(&fs::read_to_string(path)?));
        } else if f == "--env-file" && i + 1 < flags.len() {
            vars.extend(parse_env_file(&fs::read_to_string(&flags[i + 1])?));
            i += 1;
        } else if f != "--no-masking" {
            return Ok(exec_real(cfg, argv));
        }
        i += 1;
    }
    let refs: Vec<String> = vars
        .values()
        .filter(|v| v.starts_with("op://"))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !refs.is_empty() {
        let command: String = format!("op {}", argv.join(" ")).chars().take(300).collect();
        let resp = call(route, Call::Resolve { refs, command })?;
        // A denial, or a note for the agent before the program starts.
        io::stderr().write_all(&resp.stderr)?;
        if resp.rc != 0 {
            return Ok(exit_code(resp.rc));
        }
        for v in vars.values_mut() {
            if let Some(value) = resp.values.get(v.as_str()) {
                *v = value.expose().clone();
            }
        }
    }
    let err = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env_clear()
        .envs(&vars)
        .exec();
    eprintln!("laplus: cannot run {}: {err}", cmd[0]);
    Ok(ExitCode::from(127))
}

/// `KEY=value` lines; `#` comments, blank lines and `export ` prefixes allowed;
/// one pair of matching quotes around the value is removed.
fn parse_env_file(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.strip_prefix("export ").unwrap_or(line).split_once('=') else {
            continue;
        };
        let v = v.trim();
        let unquoted = [b'"', b'\'']
            .iter()
            .find(|&&q| v.len() >= 2 && v.as_bytes()[0] == q && v.as_bytes()[v.len() - 1] == q)
            .map_or(v, |_| &v[1..v.len() - 1]);
        out.insert(k.trim().to_owned(), unquoted.to_owned());
    }
    out
}

fn call(route: &Route, call: Call) -> io::Result<Response> {
    let req = Request {
        cwd: env::current_dir()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".into()),
        reason: env::var("LAPLUS_REASON").unwrap_or_default(),
        env: env::vars()
            .filter(|(k, _)| {
                (k.starts_with("OP_")
                    && k != "OP_SERVICE_ACCOUNT_TOKEN"
                    && !k.starts_with("OP_SESSION"))
                    // Where the agent runs, for the phone notification; never passed to op.
                    || k == "CMUX_WORKSPACE_ID"
                    || k == "CMUX_SURFACE_ID"
            })
            .collect(),
        origin: route.origin.clone(),
        call,
    };
    // Any failure to connect means "daemon not running" to the caller.
    let mut stream = UnixStream::connect(&route.socket)
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e))?;
    let mut line = serde_json::to_vec(&req).map_err(io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp)?;
    serde_json::from_str(&resp)
        .map_err(|e| io::Error::other(format!("bad answer from the daemon: {e}")))
}

fn exit_code(rc: i32) -> ExitCode {
    ExitCode::from(u8::try_from(rc).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_file_flags_are_dropped_with_their_values() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            without_file_flags(&v(&[
                "--account",
                "me",
                "inject",
                "-i",
                "t",
                "--out-file=o",
                "--file-mode",
                "0640",
                "-f",
            ])),
            v(&["--account", "me", "inject"])
        );
    }

    #[test]
    fn env_file_parsing() {
        let got = parse_env_file("# c\n\nexport A=op://V/I/a\nB = \"x y\"\nC='q'\nD=\"\nnoeq\n");
        let want: BTreeMap<String, String> =
            [("A", "op://V/I/a"), ("B", "x y"), ("C", "q"), ("D", "\"")]
                .map(|(k, v)| (k.into(), v.into()))
                .into();
        assert_eq!(got, want);
    }
}
