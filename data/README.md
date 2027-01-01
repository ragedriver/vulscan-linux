# Bundled advisory data

`upstream.json` is compiled into Vulscan. The 2026-12-27 snapshot contains
224 OpenSSL records, 1,375 Python Packaging Advisory Database records and
18 manually reviewed records. Neither a Python installation nor this directory
is needed to run the installed binary.

## Sources and scope

- The [OpenSSL project](https://openssl-library.org/news/vulnerabilities/index.html)
  supplies published CVE IDs, severity and release intervals. Vulscan uses
  compact issue categories and maps Moderate to Medium. Import only complete
  bounded release sets for supported version formats. An empty interval
  contributes no affected releases.
- [Python Packaging Advisory Database contributors](https://github.com/pypa/advisory-database/tree/af6b4aec6d2febe99de3ed41c0169dbe03ae56c6)
  publish PYSEC under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  Vulscan selects a subset, maps reviewed project names to Arch packages,
  normalizes headings, and retains bounded numeric PyPI release ranges, CVEs
  and links. Severity is marked unknown. The importer skips withdrawn records,
  ambiguous aliases, unsupported release formats and incomplete ranges.
  OSV's `introduced: "0"` denotes the beginning of the version history.
- [reviewed.json](reviewed.json) links to the evidence for each additional
  rule. It uses upstream release numbers only. A null introduction means an
  unknown starting version. The `fixed` boundary is exclusive and
  `last_affected` is inclusive. These conservative limits may be later than
  the first backport. Keep distribution-specific package revisions in the
  corresponding distribution source.

The Perl 5.36 threshold uses the [bundled module versions](https://perldoc.perl.org/5.36.0/perldelta)
for [Encode](https://security-tracker.debian.org/tracker/CVE-2021-36770)
and [CPAN](https://security-tracker.debian.org/tracker/CVE-2020-16156).
For LibTIFF, match the issue numbers linked in
[4.4.0](https://libtiff.gitlab.io/libtiff/releases/v4.4.0.html) and
[4.5.0](https://libtiff.gitlab.io/libtiff/releases/v4.5.0.html) with the
[CVE records](https://security-tracker.debian.org/tracker/source-package/tiff).

The reviewed kernel bounds cover the mainline Arch `linux` package only and
apply to CVEs missing from the kernel snapshot below. The scanner
checks the installed package version, which may differ from the running kernel.
For [CVE-2021-43976](https://ubuntu.com/security/CVE-2021-43976), the
[5.16.3 changelog](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.16.3)
records the backport of upstream commit `04d80663`. The
[5.15.3 changelog](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.15.3)
records the Bluetooth fix for CVE-2021-3752 in commit `7e22e4db`.

## CachyOS

[`cachyos.json`](cachyos.json) contains six manually reviewed package and CVE
pairs. Each of the following changes covers both `glibc` and `lib32-glibc`,
which share a source revision in the CachyOS packaging recipe.

| Upstream advisory | Affected build | Fixed build | CachyOS packaging change |
| --- | --- | --- | --- |
| [CVE-2026-0861](https://sourceware.org/pipermail/libc-announce/2026/000049.html) | `2.42+r47+ga1d3294a5bed-2` | `2.42+r50+g453e6b8dbab-2` | [c75d6d3](https://github.com/CachyOS/CachyOS-PKGBUILDS/commit/c75d6d3761a0e39922e5a1628c2186c359f44a1c) |
| [CVE-2026-0915](https://sourceware.org/pipermail/libc-announce/2026/000050.html) | `2.42+r47+ga1d3294a5bed-2` | `2.42+r50+g453e6b8dbab-2` | [c75d6d3](https://github.com/CachyOS/CachyOS-PKGBUILDS/commit/c75d6d3761a0e39922e5a1628c2186c359f44a1c) |
| [CVE-2025-15281](https://sourceware.org/pipermail/libc-alpha/2026-January/174306.html) | `2.42+r50+g453e6b8dbab-2` | `2.42+r51+gcbf39c26b258-2` | [22aad20](https://github.com/CachyOS/CachyOS-PKGBUILDS/commit/22aad20347b040206e5cb0c0d65c43caabb7f02e) |

The GNU libc 2.42 branch received the three fixes in revisions
[49](https://github.com/bminor/glibc/commit/b0ec8fb689df862171f0f78994a3bdeb51313545),
[50](https://github.com/bminor/glibc/commit/453e6b8dbab935257eb0802b0c97bca6b67ba30e)
and [51](https://github.com/bminor/glibc/commit/cbf39c26b25801e9bc88499b4fd361ac172d4125).
The CachyOS recipe moved from revision 47 to 50, then to 51. The middle
build therefore has two reviewed fixes and one affected CVE. The records
make no determination about other versions.

Only the custom repositories
[`cachyos`](https://packages.cachyos.org/package/cachyos/x86_64/glibc),
[`cachyos-v3`](https://packages.cachyos.org/package/cachyos-v3/x86_64_v3/glibc),
[`cachyos-v4`](https://packages.cachyos.org/package/cachyos-v4/x86_64_v4/glibc)
and [`cachyos-znver4`](https://packages.cachyos.org/package/cachyos-znver4/x86_64_v4/glibc)
qualify for these records. The optimized core and extra repositories carry
separate rebuilds. An exact fixed build can clear only the same package and
CVE. No version range or repository fallback is inferred.

When adding records, check both revisions of the packaging recipe against
the upstream advisory. Retain the full package version, including any epoch
and package release. Summarize the upstream issue in `summary` and cite
the packaging change in `source`. The report shows severity as Unknown
because these packaging changes supply no severity rating. Keep the records
separate from `reviewed.json`, which uses upstream version ranges.
The refresh script leaves `cachyos.json` untouched. Run the tests and
rebuild Vulscan after editing it.

## Linux kernel

`kernel.txt` holds release ranges for 21,901 CVEs published by the
[Linux kernel CVE team](https://git.kernel.org/pub/scm/linux/security/vulns.git),
taken from the CVE JSON records at commit
[e4c0ecd4](https://git.kernel.org/pub/scm/linux/security/vulns.git/commit/?id=e4c0ecd483e8866ed1f82e9bd7e5e3dc6aeec649).
The first line is the commit date. Each later line holds a CVE, a severity
initial and its affected ranges. The end of a range is exclusive. A range
without an end has no later fix recorded, which applies to five records.

- The records are covered by the [CVE terms of use](kernel-license.txt).
  Include `kernel-license.txt` with every binary release, since the binary
  contains this data.
- Vulscan keeps IDs, ranges and the published severity. The 14,709 records
  without a severity are marked Unknown.
- The importer combines the affected ranges on stable branches with the gaps
  between fixed branches. It stops if any published record can't be
  represented.
- Records affected since the first release also list a range from 0 to each
  fix. These ignore fixes on older branches, so the importer uses the branch
  fixes instead.
- The ranges were checked against the `.dyad` files in the same repository.
  Where a branch has several vulnerable commits, those files can be read two
  ways: any listed fix is enough, or each commit needs its own. Each reading
  differs from the JSON for 30 records, and seven differ under both. Vulscan
  follows the JSON records. Under the stricter reading, nine more CVEs, such as
  CVE-2026-89639, would affect `linux-lts` 6.18.71.
- The JSON records rarely include Medium or Low scores. Unknown severity does
  not mean that a flaw is minor.
- The data says nothing about flaws or fixes published after its commit.

## Refreshing a release

This optional maintainer step uses Git and Python 3.9+ with PyYAML. Run it at the
project root. Save the downloads if the release needs to be reproduced.
The script processes local files and does not extract the archives.

```sh
work=$(mktemp -d)
curl -qfsS --proto '=https' --max-time 60 --max-filesize 5000000 \
  https://openssl-library.org/news/vulnerabilities/index.html -o "$work/openssl.html"
curl -qfsS --proto '=https' --max-time 60 --max-filesize 30000000 \
  https://codeload.github.com/pypa/advisory-database/tar.gz/refs/heads/main -o "$work/pypa.tar.gz"
git clone --bare --depth 1 \
  https://git.kernel.org/pub/scm/linux/security/vulns.git "$work/vulns.git"
git -C "$work/vulns.git" archive -o "$work/kernel.tar" HEAD -- 'cve/published/*.json'
python3 tools/refresh.py "$work/openssl.html" "$work/pypa.tar.gz" --date "$(date -u +%F)" \
  --kernel "$work/kernel.tar"
cargo test --locked --all-targets
```

Review the inputs, the explicit project mappings in `tools/refresh.py`, the
manual rules and the resulting diff before releasing. Update the attribution,
record counts and source revision above. The refresh script regenerates
`upstream.json`, `snapshot-date.txt` and `kernel.txt` only. To refresh the
kernel data alone, pass only `--kernel`. If the kernel data gains a CVE that has
a reviewed `linux` rule, the script stops until that rule is removed. No file
changes unless every source passes validation. Rebuild the binary to use the
new files. Reports warn once a snapshot is more than 30 days old.

The script writes every new file to a temporary file in `data/` before it
replaces the first one. Replaced files keep their permissions. Errors and Ctrl+C
remove the temporary files, but a forced stop can leave some behind, such as
`kernel.txt.x2v9q1ab.tmp`. These are safe to delete. If the script stops between
two replacements, restore the files with Git and run it again.

The script prints how many OpenSSL and PyPA records it skipped and why. Before
writing, it compares the new data with the files in this directory by package
and CVE. It prints the number of entries removed and added for each source and
lists every removed entry. An entry that only moves to another source doesn't
count as removed. Version ranges aren't compared, so check them in the diff.

The script stops without changing any file if any of these applies:

- OpenSSL, PyPA or the kernel data loses more than 1% of its previous entries.
- A package with OpenSSL or PyPA entries loses all its entries.
- OpenSSL, PyPA or the kernel data has no previous entries to compare. This also
  happens after a source link changes in the script, because the links identify
  the old entries. Those entries are then counted as reviewed rules.

Check the listed removals against the source, for example for withdrawn
advisories. If they are correct, run the same command again with
`--accept-removals`. Removed rules from `reviewed.json` are listed but never
need the flag.

After changing the script, run its tests. They need only Python and use
temporary files.

```sh
python3 tools/test_refresh.py
```
