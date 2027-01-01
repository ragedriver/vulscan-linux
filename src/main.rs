mod arch;
mod cachyos;
mod date;
mod distro;
mod inventory;
mod kernel;
mod kev;
mod process;
mod report;
mod reviewed;
mod scan;
mod tracker;
mod upstream;
mod validate;

#[cfg(all(unix, test))]
mod tests;

use date::Day;
use report::View;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Output, Stdio};
use std::thread;

const USAGE: &str = "Usage: vulscan start [--vulnerable-only] [--exploited-only]

Detect the Linux distribution and check installed packages against its advisory sources.
  --vulnerable-only  Show only actionable version matches.
  --exploited-only   Show actionable CVEs in CISA's Known Exploited
                     Vulnerabilities (KEV) catalog.
Both filters retain the full summary and coverage.

Requires pacman, curl and an internet connection. Package information stays local.";

// The most bytes a command may write to one stream. Real feeds stay below 2.1 MB,
// and pacman's details for every package in the repositories take about 15 MB.
// curl has the same feed limit, but versions before 8.4 enforce it only if the
// server sends the size.
struct Limits {
    inventory: usize,
    feed: usize,
    stderr: usize,
}

const LIMITS: Limits = Limits {
    inventory: 64 << 20,
    feed: 8 << 20,
    stderr: 8 << 20,
};

// The longest error output to show from a failed command, in bytes.
const DETAIL_LIMIT: usize = 1000;

fn view(args: &[OsString]) -> Option<View> {
    let (cmd, flags) = args.split_first()?;
    if cmd != "start" {
        return None;
    }
    let mut vulnerable = false;
    let mut exploited = false;
    for flag in flags {
        if flag == "--vulnerable-only" && !vulnerable {
            vulnerable = true;
        } else if flag == "--exploited-only" && !exploited {
            exploited = true;
        } else {
            return None;
        }
    }
    Some(if exploited {
        View::Exploited
    } else if vulnerable {
        View::Vulnerable
    } else {
        View::All
    })
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}\nSupported distributions: {}", distro::supported());
        return ExitCode::SUCCESS;
    }
    let Some(view) = view(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let stdout = io::stdout().lock();
    let color = stdout.is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").is_none_or(|v| v != "dumb");
    Host::system().start(
        view,
        color,
        &mut io::BufWriter::new(stdout),
        &mut io::stderr(),
    )
}

fn join_feed<T>(worker: io::Result<thread::ScopedJoinHandle<'_, io::Result<T>>>) -> io::Result<T> {
    worker?
        .join()
        .map_err(|_| io::Error::other("feed worker failed"))?
}

// Both distributions install pacman and curl here. With a full path, the caller's
// PATH can't select another program.
fn tool(program: &str) -> Command {
    Command::new(format!("/usr/bin/{program}"))
}

struct Host<'a> {
    root: &'a Path,
    command: &'a (dyn Fn(&str) -> Command + Sync),
    limits: Limits,
    today: Day,
}

impl Host<'static> {
    fn system() -> Self {
        Self {
            root: Path::new("/"),
            command: &tool,
            limits: LIMITS,
            today: date::today(),
        }
    }
}

impl Host<'_> {
    fn start(
        &self,
        view: View,
        color: bool,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> ExitCode {
        let result =
            distro::detect(self.root).and_then(|profile| self.scan(profile, view, color, out, err));
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(e) => {
                let _ = writeln!(err, "vulscan: {e}");
                ExitCode::FAILURE
            }
        }
    }

    fn scan(
        &self,
        profile: &distro::Profile,
        view: View,
        color: bool,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> io::Result<()> {
        if view == View::Exploited && !profile.kev {
            return Err(io::Error::other(
                "--exploited-only requires the CISA KEV catalog",
            ));
        }
        let backend = profile.inventory;
        let Output { stdout, stderr, .. } =
            self.run(backend.program, backend.args, self.limits.inventory)?;
        let notices = (backend.check)(&stderr)?;
        drop(stderr);
        let packages = (backend.parse)(&stdout)?;
        let fixes = profile
            .reviewed
            .map(|source| (source.load)())
            .transpose()?
            .unwrap_or_default();
        let bundled = profile
            .bundled
            .then(upstream::bundled)
            .transpose()?
            .unwrap_or_default();
        let kernel = packages
            .keys()
            .any(|p| profile.supports_kernel(p))
            .then(kernel::bundled)
            .transpose()?;

        // These are whole public feeds. Never send local package or CVE
        // identifiers, and join both workers even if a required feed fails.
        let (groups, curl, kev) = thread::scope(|scope| {
            let download_curl = || {
                self.download(upstream::CURL_URL)
                    .and_then(|b| upstream::curl(&b))
            };
            // Give the advisory worker priority over enrichment if threads
            // are scarce. Without a tracker, curl can run on this thread.
            let curl = (profile.tracker.is_some() && profile.curl)
                .then(|| thread::Builder::new().spawn_scoped(scope, download_curl));
            let kev = profile.kev.then(|| {
                thread::Builder::new().spawn_scoped(scope, || {
                    self.download(kev::URL).and_then(|b| kev::parse(&b))
                })
            });
            let (groups, curl) = if let Some(tracker) = profile.tracker {
                let groups = self.download(tracker.url).and_then(|b| (tracker.parse)(&b));
                (groups, curl.map(join_feed))
            } else {
                (Ok(Vec::new()), profile.curl.then(download_curl))
            };
            (groups, curl, kev.map(join_feed))
        });
        let curl = match curl {
            Some(Ok(records)) => records,
            Some(Err(e)) => {
                let _ = writeln!(
                    err,
                    "vulscan: warning: curl advisories unavailable, reduced coverage ({e})"
                );
                Vec::new()
            }
            None => Vec::new(),
        };
        let groups = groups?;
        if groups.is_empty()
            && fixes.is_empty()
            && bundled.is_empty()
            && curl.is_empty()
            && kernel.is_none()
        {
            return Err(io::Error::other(format!(
                "no advisory sources available for {}",
                profile.name
            )));
        }
        let catalog = match kev {
            Some(Ok(catalog)) => Some(catalog),
            Some(Err(e)) if view != View::Exploited => {
                let _ = writeln!(err, "vulscan: warning: CISA KEV catalog unavailable ({e})");
                None
            }
            Some(Err(e)) => {
                return Err(io::Error::other(format!(
                    "--exploited-only requires the CISA KEV catalog ({e})"
                )));
            }
            None => None,
        };
        let scan = scan::scan(
            profile,
            &packages,
            &groups,
            &fixes,
            &bundled,
            &curl,
            kernel.as_ref(),
        );
        let options = report::Options {
            view,
            color,
            today: self.today,
            catalog: catalog.as_ref(),
            notices: &notices,
        };
        report::write(out, &scan, &options)?;
        out.flush()
    }

    fn download(&self, url: &str) -> io::Result<Vec<u8>> {
        self.run(
            "curl",
            &[
                "-q", // Must be first to ignore user curl configuration.
                "--fail",
                "--silent",
                "--show-error",
                "--proto",
                "=https",
                "--connect-timeout",
                "5",
                "--max-time",
                "30",
                "--max-filesize",
                &LIMITS.feed.to_string(),
                url,
            ],
            self.limits.feed,
        )
        .map(|output| output.stdout)
    }

    fn run(&self, program: &str, args: &[&str], limit: usize) -> io::Result<Output> {
        let mut command = (self.command)(program);
        let child = command
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                let path = command.get_program().display();
                io::Error::other(format!("could not run {path}: {e}"))
            })?;
        let output = process::collect(child, limit, self.limits.stderr)
            .map_err(|e| io::Error::other(format!("could not read {program} output: {e}")))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let detail = detail.trim();
            let shown = &detail[..detail.floor_char_boundary(DETAIL_LIMIT)];
            let more = if shown.len() < detail.len() {
                "..."
            } else {
                ""
            };
            return Err(io::Error::other(format!(
                "{program} failed ({}): {}{more}",
                output.status,
                shown.escape_debug()
            )));
        }
        Ok(output)
    }
}
