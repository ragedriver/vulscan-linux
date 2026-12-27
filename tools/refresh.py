"""Rebuild the bundled range index from local vendor snapshots. See data/README.md."""

import argparse
import datetime
import html
import json
from pathlib import Path
import re
import tarfile

import yaml


DATA = Path(__file__).resolve().parents[1] / "data"
OPENSSL = "https://openssl-library.org/news/vulnerabilities/index.html"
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


def openssl(path):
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
            continue
        # A branch introduced and fixed at the same release has no affected version.
        pairs = [p for p in pairs if p[1] != p[2]]
        if not pairs:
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


def pypa(path):
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) != 4 or parts[1] != "vulns" or parts[2] not in PYPI:
                continue
            if not member.isfile() or not parts[3].endswith(".yaml") or member.size > 2_000_000:
                continue
            data = yaml.safe_load(archive.extractfile(member))
            ids = [aid for aid in data.get("aliases", []) if CVE.fullmatch(aid)]
            if data.get("withdrawn") or len(ids) != 1 or len(data.get("affected", [])) != 1:
                continue
            item = data["affected"][0]
            pkg = item["package"]
            if pkg["ecosystem"] != "PyPI" or re.sub(r"[-_.]+", "-", pkg["name"].lower()) != parts[2]:
                continue
            ranges = intervals(item)
            identifier = data["id"]
            if not ranges or not re.fullmatch(r"PYSEC-[0-9]{4}-[0-9]+", identifier):
                continue
            yield dict(packages=[PYPI[parts[2]]], issues=ids,
                       source=f"https://osv.dev/vulnerability/{identifier}",
                       severity="Unknown", summary=label(data.get("summary"), identifier),
                       ranges=ranges)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("openssl_html", type=Path)
    parser.add_argument("pypa_tar_gz", type=Path)
    parser.add_argument("--date", type=datetime.date.fromisoformat, required=True)
    args = parser.parse_args()
    ssl = list(openssl(args.openssl_html))
    py = list(pypa(args.pypa_tar_gz))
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
    (DATA / "upstream.json").write_text("[\n" + content + "\n]\n")
    (DATA / "snapshot-date.txt").write_text(f"{args.date}\n")


if __name__ == "__main__":
    main()
