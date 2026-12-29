mod arch;
mod cachyos;
mod distro;
mod inventory;
mod kernel;
mod report;
mod reviewed;
mod scan;
mod tracker;
mod upstream;
mod validate;

#[cfg(all(unix, test))]
mod tests;

use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread;

const USAGE: &str = "Usage: vulscan start [--vulnerable-only]

Detect the Linux distribution and check installed packages against its advisory sources.
  --vulnerable-only  Show only actionable version matches.
                     Summary and coverage still include the entire inventory.

Requires pacman, curl and an internet connection. Package information stays local.";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let vulnerable_only = match args.as_slice() {
        [cmd] if cmd == "start" => false,
        [cmd, flag] if cmd == "start" && flag == "--vulnerable-only" => true,
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{USAGE}\nSupported distributions: {}", distro::supported());
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let stdout = io::stdout().lock();
    let color = stdout.is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").is_none_or(|v| v != "dumb");
    let host = Host {
        root: Path::new("/"),
        command: &|program| Command::new(program),
    };
    host.start(
        vulnerable_only,
        color,
        &mut io::BufWriter::new(stdout),
        &mut io::stderr(),
    )
}

struct Host<'a> {
    root: &'a Path,
    command: &'a (dyn Fn(&str) -> Command + Sync),
}

impl Host<'_> {
    fn start(
        &self,
        vulnerable_only: bool,
        color: bool,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> ExitCode {
        let result = distro::detect(self.root)
            .and_then(|profile| self.scan(profile, vulnerable_only, color, out, err));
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
        vulnerable_only: bool,
        color: bool,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> io::Result<()> {
        let backend = profile.inventory;
        let inventory = self.run(backend.program, backend.args)?;
        let packages = (backend.parse)(&inventory)?;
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

        // The profile alone selects fixed URLs. Always join the optional
        // download even if the required tracker fails.
        let download_curl = || {
            self.download(upstream::CURL_URL)
                .and_then(|b| upstream::curl(&b))
        };
        let (groups, curl) = if let Some(tracker) = profile.tracker {
            thread::scope(|scope| {
                let curl = profile.curl.then(|| scope.spawn(download_curl));
                let groups = self.download(tracker.url).and_then(|b| (tracker.parse)(&b));
                let curl = curl.map(|worker| worker.join()).transpose();
                (groups, curl)
            })
        } else {
            (Ok(Vec::new()), Ok(profile.curl.then(download_curl)))
        };
        let curl = match curl.map_err(|_| io::Error::other("curl advisory worker failed"))? {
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
        let scan = scan::scan(
            profile,
            &packages,
            &groups,
            &fixes,
            &bundled,
            &curl,
            kernel.as_ref(),
        );
        report::write(out, &scan, vulnerable_only, color)?;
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
                "8388608",
                url,
            ],
        )
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        let output = (self.command)(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .map_err(|e| io::Error::other(format!("could not run {program}: {e}")))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "{program} failed ({}): {}",
                output.status,
                detail.trim().escape_debug()
            )));
        }
        Ok(output.stdout)
    }
}
