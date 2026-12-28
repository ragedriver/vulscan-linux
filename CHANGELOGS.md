# Vulscan changelog

## v0.2.1

### Added

- Scans now check `linux` and `linux-lts` against a
  [bundled snapshot](data/README.md#linux-kernel) of 21,901 CVE records from
  the Linux kernel CVE team.
- Kernel matches appear as one entry per package with the number of CVEs,
  their severities and the first later release that clears them. The report
  says how many are fixed in the installed release series, and when no release
  clears every CVE.
- Kernel CVEs with no later fix recorded appear as one inconclusive entry.
- The report says when an installed kernel is newer than the last release the
  bundled kernel data lists for its series.
- Kernel ranges can rule out stale Arch advisories for these packages. An
  explicit Arch fix or `Not affected` decision still takes precedence.

## v0.2.0

### Added

- `vulscan start --vulnerable-only` shows actionable matches while keeping
  the summary and coverage counts for all installed packages.
- Scans now check the curl project's live advisories and a
  [bundled snapshot](data/README.md) covering OpenSSL, selected Python
  packages and individually reviewed fixes.
- The summary compares package name coverage for Arch alone and all sources
  combined. It also shows how many matches upstream ranges ruled out and
  how many unique CVEs remain.
- Severity labels now use color in supported terminals. Set `NO_COLOR=1` to
  disable color. Piped output and saved reports use plain text automatically.

### Changed

- The report separates actionable matches from inconclusive advisories and
  identifies whether each actionable match came from Arch or upstream.
- Vulscan checks each CVE in an advisory group individually. An Arch fix,
  including a backport, takes precedence over an upstream version match.
  Conflicting evidence appears in the inconclusive section.
- Vulscan downloads the Arch and curl feeds in parallel. If the curl advisory
  feed fails, the scan continues with a reduced coverage warning.

### Fixed

- Stale Arch advisories could flag newer releases long after an upstream fix.
  Vulscan now rules out those warnings when published version ranges exclude
  the installed release.
- Multiple advisories for the same package and CVE could repeat a finding.
  The report now lists each CVE once per package and counts distinct CVEs
  separately from package–CVE matches.
- Long package names and versions could shift the result column. Column widths
  now adapt to the rows shown in each report.

## v0.1.0

Initial release with Arch Linux support.

### Added

- `vulscan start` lists installed packages and versions using `pacman -Q` and
  checks them against the Arch Security Tracker. Package details stay local.
- Version comparisons follow pacman ordering, including epochs and package
  releases.
- Reports distinguish `Affected` and `Possible` findings and include severity,
  issue type, CVE IDs, advisory links and any recorded fix.
- The scan summary counts packages scanned, packages with findings and
  advisory matches by status.
- `vulscan --help` and `vulscan -h` show usage and requirements.
