<p align="center">
  <img src="assets/logos/03-terminal-crab.png" alt="Vulscan's orange crab with a terminal prompt" width="128" height="128">
</p>

<h1 align="center">Vulscan</h1>

Vulscan checks the versions of installed Arch Linux packages against Arch and
upstream security advisories. It lists every package by default and puts the
actionable version matches at the end of the report.

## Supported Linux distributions

| Distribution | Package manager | Advisory sources |
| --- | --- | --- |
| Arch Linux | `pacman` | [Arch Security Tracker](https://security.archlinux.org/) and [selected upstream advisories](#data-and-matching) |

## Install or upgrade

Build with Rust 1.97 or later and Cargo. From the directory containing
`Cargo.toml`, run these commands as your normal user.

```sh
cargo install --locked --path .
export PATH="$PATH:$HOME/.cargo/bin"
vulscan start
```

If you use zsh, add the `export` line once to `~/.zshrc` for future sessions.
You can also run `"$HOME/.cargo/bin/vulscan" start` directly. If Cargo reports
a different installation directory, use it instead. To try the checkout
without installing, run `cargo run --release --locked -- start`.

## Read a scan

| Command | Output |
| --- | --- |
| `vulscan start` | All installed package versions, inconclusive advisories, actionable matches and coverage |
| `vulscan start --vulnerable-only` | Arch and upstream version matches, with summary counts for the full inventory |
| `vulscan start \| less` | A searchable report. Press `G` to jump to the summary. |
| `vulscan --help` | Usage and requirements |

Columns adapt to the displayed package names and versions. Severity colors
appear on a terminal. Set `NO_COLOR=1` for plain output. Pipes and files
receive plain text automatically.

**Actionable version matches** identify releases worth checking. Each entry
includes the source, severity, issue type or summary, CVEs and any listed fix.

- **Arch affected** means the installed version is at least the affected
  build and earlier than the listed fix, or matches the known vulnerable build
  when Arch has no fix recorded. A tracker status of `Fixed` means Arch lists
  a fix that the installed package has yet to reach.
- **Upstream match** means the release falls inside a published upstream
  range. Arch may already have backported the fix. Check the linked advisory
  and Arch's package history before drawing conclusions about exposure.

**Inconclusive advisories** include unknown tracker status, newer builds
without a recorded fix, incomplete upstream ranges and conflicting evidence.
They remain visible in the full report. A package can have both actionable
and inconclusive CVEs.
The filtered view hides inconclusive details while retaining the summary.

**Coverage** measures how many installed names appear in each source or their
union. A matching name can have only historical advisories. A missing entry or
a scan with zero matches gives no assurance that the system is safe. A CVE
affecting two packages counts once in the unique CVE count and twice in the
package-CVE count.

## Data and matching

Scans require `pacman`, `curl` and an internet connection. Vulscan runs
[`pacman -Q`](https://man.archlinux.org/man/pacman.8) once and downloads two
public feeds in parallel over HTTPS, independent of the installed inventory.
Package names and versions stay local. Scans make no system changes.

- The [Arch Security Tracker](https://security.archlinux.org/issues/all.json)
  supplies Arch package versions, issue groups and distribution status.
- The [curl project](https://curl.se/docs/vuln.json) supplies version ranges
  for curl and libcurl, including fixes in separate release branches. Arch's
  [curl package](https://archlinux.org/packages/core/x86_64/curl/files/)
  contains both the command and the shared library. Library-only packages
  such as [lib32-curl](https://archlinux.org/packages/multilib/x86_64/lib32-curl/files/)
  receive only advisories that affect the library.
- A [dated snapshot](data/README.md) compiled into the binary supplies OpenSSL
  and selected Python package ranges plus individually reviewed fixes. The
  report prints the snapshot date. Update the binary for a newer snapshot.

Vulscan uses exact Arch package names. It compares epochs and package releases
using [pacman ordering](https://man.archlinux.org/man/vercmp.8) and normalizes
known stable release formats only for upstream comparisons. It resolves
individual CVEs, so resolving one issue in a group keeps the others visible.
An explicit Arch fix or `Not affected` decision takes priority over an
upstream match. An upstream range can identify an earlier vulnerable version
than the one Arch recorded. A known upper bound alone can rule out a stale
warning, but cannot establish which earlier releases were affected.

Coverage can be incomplete or out of date, especially for AUR and locally
patched builds. Unrecognized upstream versions are counted as skipped. An
unavailable or malformed curl advisory feed triggers a reduced-coverage
warning. An invalid Arch feed or failed inventory query stops the scan.

## Exit codes and tests

The exit code is `0` for a completed scan, including scans with findings or
a reduced-coverage warning, `1` for a failed scan and `2` for invalid arguments.

```sh
cargo test --locked --all-targets
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

Tests use local fixtures and do not query your system packages or the network.
