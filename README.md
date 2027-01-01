<p align="center">
  <img src="assets/logos/03-terminal-crab.png" alt="Vulscan's orange crab with a terminal prompt" width="128" height="128">
</p>

<h1 align="center">Vulscan</h1>

Vulscan is a lightweight command-line tool for finding known vulnerabilities
in installed Linux packages. It compares package versions with security
advisories from your distribution and upstream projects, then shows matching
CVEs, severity levels and any reported fixes. Vulscan highlights CVEs that
[CISA lists as exploited in the wild](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
to help you choose which findings to review first.

See the [changelog](CHANGELOGS.md) for what's new in each release.

## Supported Linux distributions

| Distribution | Package manager | Advisory sources |
| --- | --- | --- |
| Arch Linux | `pacman` | [Arch Security Tracker](https://security.archlinux.org/) and [selected upstream advisories](#data-and-matching) |
| CachyOS | `pacman` | [Reviewed CachyOS builds](data/README.md#cachyos) and [selected upstream advisories](#data-and-matching) |

`vulscan start` reads the distribution's `ID` from
[`/etc/os-release`](https://www.freedesktop.org/software/systemd/man/latest/os-release.html).
It uses `/usr/lib/os-release` only if the first file is missing. The ID selects
a profile that specifies the package manager and advisory sources.

Vulscan recognizes `ID=arch` and `ID=cachyos`. If the ID is missing, invalid
or unsupported, the scan exits with code `1` before querying packages or
downloading advisories. Neither `ID_LIKE=arch` nor the presence of `pacman`
enables the Arch profile.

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

The report starts with the detected distribution, package manager and
advisory sources. By default, Vulscan lists every installed package and
shows actionable matches at the end of the report.

| Command | Output |
| --- | --- |
| `vulscan start` | All installed package versions, inconclusive advisories, actionable matches and coverage |
| `vulscan start --vulnerable-only` | Actionable version matches, with summary counts for all installed packages |
| `vulscan start --exploited-only` | Only actionable CVEs in CISA's Known Exploited Vulnerabilities (KEV) catalog |
| `vulscan start \| less` | A searchable report. Press `G` to jump to the summary. |
| `vulscan --help` | Usage, requirements and supported distributions |

Columns adapt to the displayed package names and versions. Severity colors
appear on a terminal. Set `NO_COLOR=1` for plain output. Pipes and files
receive plain text automatically.

### Prioritize known exploitation

Look for `[KEV]` next to a CVE and the date CISA added it to the catalog.
Vulscan puts packages with listed matches first in the actionable section,
then shows the relevant advisories first within each package. The catalog
records exploitation in the wild. It cannot tell you whether anyone has
exploited your machine. Unlisted CVEs may also have been exploited.

Use `--exploited-only` to show actionable CVEs in the KEV catalog. If an
advisory contains several CVEs, the filter keeps only the listed ones. You
can combine it with `--vulnerable-only` in either order. The summary still
covers the entire inventory and counts actionable and inconclusive KEV
matches separately. Check the full report for inconclusive findings.

### Interpret findings

**Actionable version matches** identify releases worth checking. Each entry
includes the source, severity, issue type or summary, CVEs and any listed fix.

- **Arch affected** flags versions from the affected build up to, but
  excluding, the listed fix. If the tracker lists no fix, only the exact
  affected build qualifies as an actionable match. A tracker status of
  `Fixed` means a fix exists, even if you still have an older version installed.
- **CachyOS affected** identifies an exact package build from a matching
  repository. The report links to the packaging change and lists the build
  with the fix. The full report also lists fixes found in installed builds.
- **Upstream match** means the release falls inside a published upstream
  range. Your distribution may have backported the fix to an older release.
  Check the linked advisory and your distribution's package history to
  confirm whether the fix applies to your installed build.
- **Kernel match** on Arch and **Upstream kernel match** on CachyOS group
  CVEs with a listed fix by installed kernel. Each entry shows the count,
  severities, the first later release that clears them and up to 12 CVE IDs.
  KEV-listed CVEs appear first, with severity determining the order within
  each group. If more than 12 CVEs are in KEV, the report shows how many
  listed IDs are hidden. In `--exploited-only` mode, the kernel counts and
  fix versions apply only to the listed CVEs. The first release that clears
  them can be a mainline version that isn't out yet.
  Many kernel CVEs affect drivers or features you may not use.

**Inconclusive advisories** include unknown tracker status, newer builds
without a recorded fix, incomplete upstream ranges and conflicting evidence.
On Arch, they also include upstream matches that Arch has fixed or marked
`Not affected` in its own build. These entries show both sources.
Kernel CVEs with no later fix recorded are grouped into one inconclusive entry.
They remain visible in the full report. A package can have both actionable
and inconclusive CVEs. Both filters hide inconclusive details while
retaining the summary.

**Coverage** measures how many installed names appear in each source or their
union. Sources can be incomplete or out of date, and a matching name may
have only historical advisories. A missing entry or a scan with zero matches
gives no assurance that the system is safe. A CVE affecting two packages
counts once in the unique CVE count and twice in the package-CVE count.

## Data and matching

Both profiles use `pacman` for inventory and `curl` for HTTPS downloads.
Live feeds require an internet connection. Vulscan requests the same fixed
URLs for every scan of a given distribution. Package names, versions,
repository information and the CVEs found stay on your machine. Scans make
no system changes.

Vulscan always runs `/usr/bin/pacman` and `/usr/bin/curl`, regardless of `PATH`.
Other environment variables still apply, including curl's proxy and certificate
settings.

- The [curl project](https://curl.se/docs/vuln.json) supplies version ranges
  for curl and libcurl, including fixes in separate release branches. The
  `curl` package on [Arch](https://archlinux.org/packages/core/x86_64/curl/files/)
  and [CachyOS](https://packages.cachyos.org/package/cachyos-core-v3/x86_64_v3/curl)
  contains the command and the shared library. Library-only packages
  such as [lib32-curl](https://archlinux.org/packages/multilib/x86_64/lib32-curl/files/)
  receive only advisories that affect the library.
- A [dated snapshot](data/README.md) compiled into the binary supplies OpenSSL
  and selected Python package ranges plus individually reviewed fixes. The
  report prints the snapshot date. Update the binary for a newer snapshot.
  The report warns if this snapshot or the kernel snapshot below is more than
  30 days old or dated more than a day in the future.
- A second [bundled snapshot](data/README.md#linux-kernel) supplies the Linux
  kernel CVE team's release ranges. Both profiles check `linux` and `linux-lts`.
  The [CachyOS profile](#cachyos) checks four additional kernels. Vulscan checks
  installed packages, so the running kernel may differ until you reboot.
  A kernel newer than the last release the snapshot lists for its series is
  reported as an incomplete check.

Vulscan uses exact package names and normalizes known stable release formats
only for upstream comparisons. It counts unrecognized upstream versions as
skipped. A failed inventory query stops the scan. So does any `pacman` error
that could mean it skipped a damaged package entry, even if the query succeeds.
Other `pacman` messages appear near the top of the report in every mode, limited
to five lines and a count of the rest. They include signature errors for
repository databases, which don't affect the list of installed packages. An
unavailable or malformed curl advisory feed triggers a reduced-coverage warning.

Vulscan reads up to 64 MiB of inventory output, 8 MiB per feed and 8 MiB of
error messages per command. It stops a command that exceeds a limit and treats
it as a failed query or download. It never uses partial output.

### CISA KEV catalog

Each scan downloads the [full KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)
once alongside the advisory feeds. The report shows its version and release
time. Vulscan matches CVE IDs locally after resolving version ranges,
distribution fixes and conflicts. A KEV listing does not create a finding,
override a fix, change severity or turn an inconclusive advisory into an
actionable match.

If the catalog is unavailable or invalid, regular and `--vulnerable-only`
scans still report their findings with a warning that exploitation status
is unavailable. A scan requesting `--exploited-only` exits with code `1`
because the filter requires a valid catalog.

The report warns if the catalog is more than 30 days old, since recently listed
CVEs may be missing, or dated more than a day in the future. `--exploited-only`
still works with such a catalog.

### Arch Linux

Vulscan runs [`pacman -Q`](https://man.archlinux.org/man/pacman.8) once and
downloads the [Arch Security Tracker](https://security.archlinux.org/issues/all.json),
curl and KEV feeds in parallel. An unavailable or invalid Arch feed stops
the scan. So does a feed with more than 250,000 package-CVE pairs in total,
about 30 times the size of the current one, or a text field over 256 bytes.

Arch comparisons use [pacman ordering](https://man.archlinux.org/man/vercmp.8)
for epochs and package releases. Vulscan resolves individual CVEs, so resolving
one issue in a group keeps the others visible.

An explicit Arch fix or `Not affected` decision hides a CVE unless other evidence
contradicts it. The decision covers only Arch's own build, so a clear upstream
match stays visible as inconclusive, never as actionable. A match isn't clear if
upstream sources disagree, lack a starting version or list no later kernel fix.
If another Arch advisory still lists the installed build as affected, the report
shows conflicting sources.

The exception is a fix that came before the other advisory. It doesn't apply if
that advisory's affected build is the fixed build or newer, so the advisory is
reported as usual. If it is unresolved, it stays visible as inconclusive unless
upstream ranges settle it. If several are unresolved for one CVE, the report
shows the one with the latest affected build.
An upstream range can identify an earlier vulnerable version than the one
Arch recorded. A known upper bound alone can rule out a stale warning,
but cannot establish which earlier releases were affected.

The Arch profile checks package names and versions without identifying the
repository each package came from. Arch advisories may be inaccurate for
AUR packages, local builds or packages from other repositories, including
CachyOS repositories enabled on Arch Linux. An Arch decision can still hide a
CVE in such a package if there is no clear upstream match, for example because
upstream sources disagree, lack a starting version or don't cover the CVE.

### CachyOS

**CachyOS scans never contact the Arch Security Tracker or use its advisories**,
even for packages from Arch repositories. They download the curl and KEV
feeds in parallel. Vulscan checks upstream advisories and a small set of
[reviewed CachyOS builds](data/README.md#cachyos) for `glibc` and `lib32-glibc`.

Vulscan runs `pacman -Qi` once. The repository column uses the
[`Installed From` field](https://github.com/CachyOS/pacman/blob/663941f641595667f4e21052ea54060414bfeec3/src/pacman/package.c#L252-L255)
recorded by CachyOS pacman. All report modes summarize the entire inventory
by origin. Vulscan relies on this local record and does not authenticate the
package or repository.

| Recorded repository | Checks |
| --- | --- |
| `cachyos`, `cachyos-v3`, `cachyos-v4`, `cachyos-znver4` | Applicable upstream advisories and exact reviewed builds |
| `cachyos-core-*` and `cachyos-extra-*` with suffix `v3`, `v4` or `znver4` | Upstream advisories for the [optimized rebuilds](https://wiki.cachyos.org/features/optimized_repos/) |
| Arch, third-party or missing repository | Applicable upstream advisories only |

Stock pacman and older entries may omit the repository. Vulscan reports
these packages as local or unknown. It never guesses their origin from a
version suffix or the repositories currently enabled.

The additional kernel packages are `linux-cachyos`, `linux-cachyos-lts`,
`linux-cachyos-gcc` and `linux-cachyos-hardened`. Headers, driver modules
and other variants are excluded from these kernel checks. Findings compare
the stable base release with upstream CVE ranges.
[CachyOS kernel patches](https://wiki.cachyos.org/features/kernel/) can
change which CVEs apply, so verify the installed build before acting.

## Exit codes and tests

The exit code is `0` for a completed scan, including scans with findings or
warnings about reduced coverage or old data, `1` for a failed scan and `2` for
invalid arguments.
A scan also fails if `pacman` reports an error that may leave packages out of
the inventory.

```sh
cargo test --locked --all-targets
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

Tests use local fixtures and do not query your system packages or the network.
