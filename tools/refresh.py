"""Rebuild the bundled range index from local vendor snapshots. See data/README.md."""

import argparse
from collections import Counter
import datetime
import html
from itertools import groupby
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import textwrap

import yaml


DATA = Path(__file__).resolve().parents[1] / "data"
# These links also identify the source of each row in the previous snapshot. If one
# changes, compare() finds no previous entries and the refresh needs --accept-removals.
OPENSSL = "https://openssl-library.org/news/vulnerabilities/index.html"
OSV = "https://osv.dev/vulnerability/"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

# Explicit project identities. Do not infer identity for an arbitrary package
# from a similar name, a partial match, or a transitive dependency.
PYPI = {p: "python-" + p for p in """
aiohttp aiomysql aiosmtpd anyio astropy asyncpg asyncssh authlib autobahn
babel bleach bottle brotli brotlicffi cairosvg cbor2 certifi cherrypy click
configobj cookiecutter cryptography dask deepdiff diskcache distributed django
django-allauth django-debug-toolbar django-filter dnslib dnspython docutils
dulwich ecdsa eventlet fastapi feedparser filelock flask flask-caching flask-cors
fonttools fsspec geopandas geopy gevent gitpython grpcio h11 h2 hpack html5lib
httplib2 httpx icalendar idna joblib jsonpickle jupyter-core jwcrypto keyring
langchain langchain-core lxml lxml-html-clean mako markdown markdown-it-py
markdown2 markdownify marshmallow mistune mpmath msgpack multidict nltk numpy
oauthlib openpyxl orjson pandas paramiko pikepdf pillow pillow-heif pip pipenv
poetry psutil py7zr pyasn1 pycryptodome pycryptodomex pydantic pydicom pyftpdlib
pygments pyjwt pymongo pymysql pynacl pyopenssl pypdf pysaml2 pytest
python-multipart pyxdg quart redis rencode reportlab requests requests-kerberos
rope rpyc rsa sanic scapy scikit-learn scipy setuptools simplejson sqlalchemy
sqlparse starlette tensorflow tornado tqdm treq twisted ujson urllib3 validators
virtualenv waitress weasyprint webob websockets werkzeug wheel zeep zeroconf zipp
""".split()}
PYPI.update({"pyyaml": "python-yaml", "jinja2": "python-jinja",
             "python-dotenv": "python-dotenv", "python-jose": "python-jose"})


def label(text, fallback):
    # Only use a short plain-text heading, never untrusted terminal controls,
    # advisory prose, URLs from the body, or formatting instructions.
    text = " ".join(html.unescape(text or "").split())
    return text if text and text.isascii() and text.isprintable() and len(text) <= 120 else fallback


def openssl_label(title):
    # Keep a compact category. The per-CVE link carries the full vendor description.
    for pattern, category in [
        ("use.after.free", "Use after free"),
        ("double.free", "Double free"),
        ("buffer (over|under)flow", "Buffer bounds error"),
        ("integer overflow", "Integer overflow"),
        ("out.of.bounds read", "Out-of-bounds read"),
        ("null (pointer )?dereference", "Null pointer dereference"),
        ("command injection", "Command injection"),
        ("memory (allocation|growth|retention|leak)", "Excessive memory use"),
        ("quadratic|infinite loop|denial of service|\\bDoS\\b", "Resource exhaustion"),
        ("certificate|X\\.509|x509", "Certificate handling"),
        ("verification|validation", "Input verification"),
    ]:
        if re.search(pattern, title, re.I):
            return category
    return "OpenSSL security advisory"


def openssl(path, skipped):
    sections = re.split(r'<h3 id="(CVE-[0-9-]+)">', path.read_text(encoding="utf-8"))
    version = r"([1-9][0-9]*\.[0-9]+\.[0-9]+(?:z?[a-z])?)"
    for issue, body in zip(sections[1::2], sections[2::2]):
        def field(name):
            match = re.search(name + r'</span></div>\s*<div[^>]*>([^<]*)<', body)
            return match[1].strip() if match else ""

        if "Affected</span>" not in body or not CVE.fullmatch(issue):
            raise ValueError(f"Unknown OpenSSL format for {issue}")
        section = body.split("Affected</span>", 1)[1].split("</ul>", 1)[0]
        rows = re.findall(r"<li>(.*?)</li>", section, re.S)
        pairs = [re.fullmatch(f"from {version} before {version}", line.strip()) for line in rows]
        # Never construct a partial union from an unsupported version or open interval.
        if not pairs or not all(pairs):
            skipped["without a supported range"] += 1
            continue
        # A branch introduced and fixed at the same release has no affected version.
        pairs = [p for p in pairs if p[1] != p[2]]
        if not pairs:
            skipped["without an affected release"] += 1
            continue
        severity = field("Severity").capitalize() or "Unknown"
        yield dict(packages=["openssl", "openssl-3", "lib32-openssl", "openssl-1.1",
                             "lib32-openssl-1.1"],
                   issues=[issue], source=f"{OPENSSL}#{issue}",
                   severity="Medium" if severity == "Moderate" else severity,
                   summary=openssl_label(field("Title")),
                   ranges=[dict(introduced=p[1], fixed=p[2]) for p in pairs])


def intervals(affected):
    # Only stable numeric releases and complete, bounded OSV event pairs.
    # An OSV introduced value of "0" means all earlier versions.
    ranges = []
    for r in affected.get("ranges", []):
        if r["type"] == "GIT":
            continue
        events = r["events"]
        if r["type"] != "ECOSYSTEM" or not events or len(events) % 2:
            return []
        for start, end in zip(events[::2], events[1::2]):
            if set(start) != {"introduced"} or set(end) not in ({"fixed"}, {"last_affected"}):
                return []
            pair = {**start, **end}
            if not all(isinstance(v, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", v)
                       for v in pair.values()):
                return []
            ranges.append(pair)
    return ranges


def pypa(path, skipped):
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if (len(parts) != 4 or parts[1] != "vulns" or parts[2] not in PYPI
                    or not parts[3].endswith(".yaml")):
                continue
            if not member.isfile() or member.size > 2_000_000:
                skipped["not a regular file under 2 MB"] += 1
                continue
            data = yaml.safe_load(archive.extractfile(member))
            ids = [aid for aid in data.get("aliases", []) if CVE.fullmatch(aid)]
            if data.get("withdrawn"):
                skipped["withdrawn"] += 1
                continue
            if len(ids) != 1:
                skipped["with several CVEs" if ids else "without a CVE"] += 1
                continue
            affected = data.get("affected", [])
            if len(affected) != 1:
                skipped[f"{'with several' if affected else 'without'} affected packages"] += 1
                continue
            item = affected[0]
            pkg = item["package"]
            if pkg["ecosystem"] != "PyPI" or re.sub(r"[-_.]+", "-", pkg["name"].lower()) != parts[2]:
                skipped["for a different package"] += 1
                continue
            ranges = intervals(item)
            identifier = data["id"]
            if not ranges:
                skipped["without a supported range"] += 1
                continue
            if not re.fullmatch(r"PYSEC-[0-9]{4}-[0-9]+", identifier):
                skipped["without a PYSEC ID"] += 1
                continue
            yield dict(packages=[PYPI[parts[2]]], issues=ids,
                       source=f"{OSV}{identifier}",
                       severity="Unknown", summary=label(data.get("summary"), identifier),
                       ranges=ranges)


def cvss_severity(vector):
    # Base score from the CVSS 3.x specification, reduced to its severity band.
    metrics = dict(part.split(":") for part in vector.split("/")[1:])
    changed = metrics["S"] == "C"
    impact = {"N": 0, "L": 0.22, "H": 0.56}
    privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}
    base = 1 - (1 - impact[metrics["C"]]) * (1 - impact[metrics["I"]]) * (1 - impact[metrics["A"]])
    if changed:
        base = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15
    else:
        base *= 6.42
    if base <= 0:
        return "U"
    base += (8.22 * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
             * {"L": 0.77, "H": 0.44}[metrics["AC"]]
             * privileges[metrics["PR"]] * {"N": 0.85, "R": 0.62}[metrics["UI"]])
    # The specification rounds up to one decimal after removing float noise.
    score = -(-round(min(base * (1.08 if changed else 1), 10) * 100_000) // 10_000) / 10
    return "C" if score >= 9 else "H" if score >= 7 else "M" if score >= 4 else "L"


def kernel_version(text):
    if not re.fullmatch(r"0|[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}", text):
        raise ValueError(f"Unsupported kernel version {text!r}")
    parts = [int(n) for n in text.split(".")]
    if max(parts) > 65535:
        raise ValueError(f"Unsupported kernel version {text!r}")
    return tuple(parts + [0] * (4 - len(parts)))


def kernel_span(item):
    # Half-open bounds. A missing end means every later release.
    start = kernel_version(item["version"])
    if "lessThan" in item:
        end = kernel_version(item["lessThan"])
    elif item["lessThanOrEqual"] == "*":
        return start, None
    else:
        branch = item["lessThanOrEqual"]
        if not branch.endswith(".*"):
            raise ValueError(f"Unsupported kernel bound {branch!r}")
        parts = branch[:-2].split(".")
        end = kernel_version(".".join([*parts[:-1], str(int(parts[-1]) + 1)]))
    if start >= end:
        raise ValueError(f"Empty kernel range {item}")
    return start, end


def merge(spans):
    merged = []
    for start, end in sorted(spans, key=lambda s: s[0]):
        if merged and (merged[-1][1] is None or start <= merged[-1][1]):
            last = merged[-1][1]
            merged[-1][1] = None if last is None or end is None else max(last, end)
        else:
            merged.append([start, end])
    return merged


def kernel_ranges(affected):
    # One entry lists affected spans on stable branches. The other starts from
    # "affected" and lists the unaffected spans, so take the gaps between them.
    origin = kernel_version("0")
    ranges, since_origin = [], []
    for entry in affected:
        if (entry["vendor"], entry["product"]) != ("Linux", "Linux"):
            raise ValueError("Unexpected kernel product")
        items = [v for v in entry.get("versions", []) if v.get("versionType") != "git"]
        spans, points = [], []
        for item in items:
            if item["status"] not in ("affected", "unaffected"):
                raise ValueError("Unexpected kernel version status")
            if set(item) & {"lessThan", "lessThanOrEqual"}:
                if item["status"] == entry["defaultStatus"]:
                    raise ValueError("Unexpected kernel version status")
                spans.append(kernel_span(item))
            elif item["status"] == "affected" == entry["defaultStatus"]:
                points.append(kernel_version(item["version"]))
            else:
                raise ValueError("Unexpected kernel version entry")
        if entry["defaultStatus"] == "unaffected":
            # A flaw older than the first release gets a span from 0 to each fix.
            # Those ignore fixes on older branches, which the other entry lists.
            since_origin += [s for s in spans if s[0] == origin]
            spans = [s for s in spans if s[0] != origin]
        spans = merge(spans)
        if entry["defaultStatus"] == "affected":
            if not spans:
                raise ValueError("Kernel entry without a bound")
            start, gaps = origin, []
            for low, high in spans:
                if start is not None and start < low:
                    gaps.append([start, low])
                start = high
            if start is not None:
                gaps.append([start, None])
            spans = gaps
        elif entry["defaultStatus"] != "unaffected":
            raise ValueError("Unexpected kernel default status")
        if any(not any(low <= p and (high is None or p < high) for low, high in spans)
               for p in points):
            raise ValueError("Contradictory kernel version entry")
        ranges += spans
    if not ranges:
        raise ValueError("No affected kernel releases")
    ranges = merge(ranges)
    ends = {high for _, high in ranges}
    if since_origin and (ranges[0][0] != origin or any(high not in ends for _, high in since_origin)):
        raise ValueError("Unsupported kernel range from 0")
    return ranges


def kernel_severity(metrics):
    for metric in metrics:
        if "cvssV3_1" in metric:
            cvss = metric["cvssV3_1"]
            if "baseSeverity" not in cvss:
                return cvss_severity(cvss["vectorString"])
            return {"CRITICAL": "C", "HIGH": "H", "MEDIUM": "M", "LOW": "L",
                    "NONE": "U"}[cvss["baseSeverity"]]
    return "U"


def kernel(path):
    def show(version):
        if version is None:
            return ""
        parts = list(version)
        while len(parts) > 2 and parts[-1] == 0:
            parts.pop()
        return ".".join(map(str, parts))

    rows, dates = {}, set()
    with tarfile.open(path) as archive:
        commit = archive.pax_headers.get("comment", "")
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
            raise ValueError("Create the kernel archive with git archive")
        for member in archive:
            dates.add(member.mtime)
            if not member.name.endswith(".json"):
                continue
            match = re.fullmatch(r"cve/published/([0-9]{4})/(CVE-\1-[0-9]{4,})\.json", member.name)
            if not match or not member.isfile() or member.size > 2_000_000 or match[2] in rows:
                raise ValueError(f"Unexpected kernel archive member {member.name!r}")
            issue = match[2]
            try:
                data = json.loads(archive.extractfile(member).read())
                meta, cna = data["cveMetadata"], data["containers"]["cna"]
                if meta["state"] != "PUBLISHED" or meta.get("cveId", meta.get("cveID")) != issue:
                    raise ValueError("Mismatched kernel record")
                ranges = kernel_ranges(cna["affected"])
                severity = kernel_severity(cna.get("metrics", []))
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise ValueError(f"Cannot represent {issue}: {error!r}") from error
            rows[issue] = " ".join([issue, severity,
                                    *(f"{show(low)}-{show(high)}" for low, high in ranges)])
    if len(rows) < 20_000 or len(dates) != 1:
        raise ValueError("Unexpected kernel archive. Check the source file and format.")
    # git archive stamps every member with the commit time.
    date = datetime.datetime.fromtimestamp(dates.pop(), datetime.timezone.utc)
    if date > datetime.datetime.now(datetime.timezone.utc):
        raise ValueError(f"Kernel commit date {date} is in the future")
    reviewed = {cve for row in json.loads((DATA / "reviewed.json").read_text())
                if "linux" in row["packages"] for cve in row["issues"]}
    if both := sorted(reviewed & rows.keys()):
        raise ValueError(f"Remove reviewed rules now covered by the kernel records: {both}")
    print(f"{len(rows)} kernel records from commit {commit}")
    return "\n".join([f"# {date:%Y-%m-%d}", *(rows[issue] for issue in sorted(rows))]) + "\n"


def catalog(args):
    skipped = {"OpenSSL": Counter(), "PyPA": Counter()}
    ssl = list(openssl(args.openssl_html, skipped["OpenSSL"]))
    py = list(pypa(args.pypa_tar_gz, skipped["PyPA"]))
    for source, reasons in skipped.items():
        counts = ", ".join(f"{n} {reason}" for reason, n in reasons.most_common())
        print(f"Skipped {source} records: {counts or 'none'}")
    if len(ssl) < 100 or len(py) < 200:
        raise ValueError("Unexpectedly small catalog. Check the source files and formats.")
    rows = json.loads((DATA / "reviewed.json").read_text()) + ssl + py
    rows.sort(key=lambda row: (row["packages"][0], row["issues"][0]))
    seen = set()
    for row in rows:
        for name in row["packages"]:
            for cve in row["issues"]:
                if (name, cve) in seen:
                    raise ValueError(f"Conflicting rows for {name} {cve}")
                seen.add((name, cve))
    print(f"{len(ssl)} OpenSSL, {len(py)} PyPA, {len(rows)} total advisory records")
    content = ",\n".join(json.dumps(row, separators=(",", ":")) for row in rows)
    return {"upstream.json": "[\n" + content + "\n]\n", "snapshot-date.txt": f"{args.date}\n"}


def entries(name, text):
    # Map each package and CVE to the source that supplied the pair.
    if name == "kernel.txt":
        return {("kernel packages", line.split(" ", 1)[0]): "kernel"
                for line in text.splitlines()[1:]}
    pairs = {}
    for row in json.loads(text):
        source = ("OpenSSL" if row["source"].startswith(f"{OPENSSL}#") else
                  "PyPA" if row["source"].startswith(f"{OSV}PYSEC-") else "reviewed")
        pairs.update({(name, cve): source for name in row["packages"] for cve in row["issues"]})
    return pairs


def compare(files):
    # Print what each refreshed file gains and loses, and return any reasons to stop.
    # Maintainers remove reviewed rules by hand, so those are never a reason.
    lines, problems = [], []
    for file, sources in {"upstream.json": ("OpenSSL", "PyPA", "reviewed"),
                          "kernel.txt": ("kernel",)}.items():
        if file not in files:
            continue
        old, new = entries(file, (DATA / file).read_text()), entries(file, files[file])
        remaining = {package for package, _ in new}
        for source in sources:
            previous = [pair for pair in old if old[pair] == source]
            removed = sorted(pair for pair in previous if pair not in new)
            added = sum(new[pair] == source for pair in new.keys() - old.keys())
            lines.append(f"{source}: {len(removed)} removed, {added} added")
            for package, pairs in groupby(removed, key=lambda pair: pair[0]):
                note = "" if package in remaining else " (no entries left)"
                cves = ", ".join(cve for _, cve in pairs)
                lines.append(textwrap.fill(f"{package}{note}: {cves}", 100, initial_indent="  ",
                                           subsequent_indent="    "))
            if source == "reviewed":
                continue
            if not previous:
                problems.append(f"{source} has no previous entries to compare")
            if len(removed) * 100 > len(previous):
                problems.append(f"{source} loses {len(removed)} of {len(previous)} entries")
            if lost := {package for package, _ in removed} - remaining:
                problems.append(f"{source} packages with no entries left: {len(lost)}")
    print("Changes to the bundled entries:", *lines, sep="\n", flush=True)
    return problems


def replace(files):
    # tempfile only creates new files, so nothing that already exists is overwritten. Write
    # and set the mode through the open file, because its path could be swapped for a link.
    staged = {}
    try:
        for name, content in files.items():
            target = DATA / name
            mode = stat.S_IMODE(target.stat().st_mode) if target.exists() else 0o644
            with tempfile.NamedTemporaryFile("w", dir=DATA, prefix=f"{name}.", suffix=".tmp",
                                             delete=False) as file:
                staged[name] = file.name
                file.write(content)
                os.fchmod(file.fileno(), mode)
        for name, path in staged.items():
            os.replace(path, DATA / name)
    finally:
        for path in staged.values():
            Path(path).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("openssl_html", type=Path, nargs="?")
    parser.add_argument("pypa_tar_gz", type=Path, nargs="?")
    parser.add_argument("--date", type=datetime.date.fromisoformat)
    parser.add_argument("--kernel", type=Path, metavar="TAR",
                        help="git archive of the kernel CVE records; may be refreshed on its own")
    parser.add_argument("--accept-removals", action="store_true",
                        help="write the files even if the comparison finds a problem")
    args = parser.parse_args()
    catalogs = (args.openssl_html, args.pypa_tar_gz, args.date)
    if any(catalogs) and not all(catalogs):
        parser.error("openssl_html, pypa_tar_gz and --date must be given together")
    if not any(catalogs) and not args.kernel:
        parser.error("nothing to refresh")
    files = catalog(args) if all(catalogs) else {}
    if args.kernel:
        files["kernel.txt"] = kernel(args.kernel)
    if (problems := compare(files)) and not args.accept_removals:
        raise SystemExit(f"Stopped for review, so no file was changed. {'. '.join(problems)}.\n"
                         "Check the changes above, then add --accept-removals to accept them.")
    # Replace the bundled files only after every source has been validated.
    replace(files)


if __name__ == "__main__":
    main()
