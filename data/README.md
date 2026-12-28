# Bundled upstream data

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
  the first backport. Platform-specific revision numbers must stay in the
  Arch feed.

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
new files.
