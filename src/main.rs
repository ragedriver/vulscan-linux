mod arch;
mod kernel;
mod report;
mod scan;
mod upstream;

use std::io::{self, IsTerminal, Write};
use std::process::{Command, ExitCode};
use std::thread;

const USAGE: &str = "Usage: vulscan start [--vulnerable-only]

Check installed Arch Linux packages against Arch and upstream advisories.
  --vulnerable-only  Show only Arch and upstream version matches.
                     Summary and coverage still include the entire inventory.

Requires pacman, curl and an internet connection. Package information stays local.";
const TRACKER: &str = "https://security.archlinux.org/issues/all.json";
const CURL_ADVISORIES: &str = "https://curl.se/docs/vuln.json";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let vulnerable_only = match args.as_slice() {
        [cmd] if cmd == "start" => false,
        [cmd, flag] if cmd == "start" && flag == "--vulnerable-only" => true,
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    match start(vulnerable_only) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vulscan: {e}");
            ExitCode::FAILURE
        }
    }
}

fn start(vulnerable_only: bool) -> io::Result<()> {
    let inventory = run("pacman", &["-Q", "--color", "never"])?;
    let packages = arch::packages(&inventory)?;
    let bundled = upstream::bundled()?;
    let kernel = packages
        .keys()
        .any(|p| kernel::supported(p))
        .then(kernel::bundled)
        .transpose()?;

    // Both URLs are fixed, regardless of which packages are installed.
    let curl = thread::spawn(|| download(CURL_ADVISORIES).and_then(|b| upstream::curl(&b)));
    let arch = download(TRACKER).and_then(|b| arch::advisories(&b));
    let curl = curl
        .join()
        .map_err(|_| io::Error::other("curl advisory worker failed"))?
        .unwrap_or_else(|e| {
            eprintln!("vulscan: warning: curl advisories unavailable, reduced coverage ({e})");
            Vec::new()
        });

    // Join both downloads even if the primary feed failed.
    let arch = arch?;
    let scan = scan::scan(&packages, &arch, &bundled, &curl, kernel.as_ref());
    let stdout = io::stdout().lock();
    let color = stdout.is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").is_none_or(|v| v != "dumb");
    let mut out = io::BufWriter::new(stdout);
    report::write(&mut out, &scan, vulnerable_only, color)?;
    out.flush()
}

fn download(url: &str) -> io::Result<Vec<u8>> {
    run(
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

fn run(program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    let output = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| {
            io::Error::other(format!(
                "could not run {program} (required on Arch Linux): {e}"
            ))
        })?;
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
