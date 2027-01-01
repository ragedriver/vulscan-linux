"""Tests for refresh.py. They need neither PyYAML nor the network."""

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
# The test advisories are JSON, so the standard library can stand in for PyYAML.
sys.modules["yaml"] = types.SimpleNamespace(safe_load=json.load)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import refresh

# Never touch the bundled data. Each test sets its own temporary directory.
refresh.DATA = None

SSL_PACKAGES = ["openssl", "openssl-3", "lib32-openssl", "openssl-1.1", "lib32-openssl-1.1"]
SSL_RANGE = "from 3.0.0 before 3.0.5"


def cves(count, start=1000):
    return [f"CVE-2020-{n}" for n in range(start, start + count)]


def row(packages, cve, source):
    return dict(packages=packages, issues=[cve], source=source, severity="High",
                summary="Example", ranges=[dict(introduced=None, fixed="2.0")])


def advisory(project, cve, **changes):
    events = [{"introduced": "0"}, {"fixed": "1.1"}]
    return {"id": f"PYSEC-2020-{cve[9:]}", "aliases": ["GHSA-example", cve],
            "affected": [{"package": {"ecosystem": "PyPI", "name": project},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}], **changes}


class RefreshTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.data = self.work / "data"
        self.data.mkdir()
        patch = mock.patch.object(refresh, "DATA", self.data)
        patch.start()
        self.addCleanup(patch.stop)
        self.reset()

    def reset(self):
        # Start with enough entries to pass the minimum counts.
        self.ssl = cves(200)
        self.pypa = [("django", cve) for cve in cves(299)] + [("flask", "CVE-2020-5000")]
        self.reviewed = [("pam", "CVE-2020-9000"), ("cpio", "CVE-2020-9001")]
        self.kernel = cves(300)
        self.save_snapshot()

    def save_snapshot(self):
        """Use the current entries as the previous snapshot."""
        rows = [row(SSL_PACKAGES, cve, f"{refresh.OPENSSL}#{cve}") for cve in self.ssl]
        rows += [row([f"python-{project}"], cve, f"{refresh.OSV}PYSEC-2020-{cve[9:]}")
                 for project, cve in self.pypa]
        (self.data / "upstream.json").write_text(json.dumps(rows + self.reviewed_rows()))
        (self.data / "kernel.txt").write_text(self.kernel_text())
        (self.data / "snapshot-date.txt").write_text("2026-12-01\n")

    def reviewed_rows(self):
        return [row([package], cve, "https://example.org/fix") for package, cve in self.reviewed]

    def kernel_text(self):
        return "\n".join(["# 2026-12-31", *(f"{cve} U 6.1-6.2" for cve in self.kernel)]) + "\n"

    def files(self):
        return {path.name: path.read_bytes() for path in self.data.iterdir()}

    def changed(self):
        """Names of new, changed and missing files. A diff of their contents takes minutes."""
        files = self.files()
        return sorted(name for name in files.keys() | self.before.keys()
                      if files.get(name) != self.before.get(name))

    def write_sources(self, sections, members):
        page, archive = self.work / "openssl.html", self.work / "pypa.tar.gz"
        sections = [*((cve, [SSL_RANGE]) for cve in self.ssl), *sections]
        page.write_text("".join(
            f'<h3 id="{cve}">{cve}</h3><span>Affected</span><ul>'
            + "".join(f"<li>{line}</li>" for line in lines) + "</ul>" for cve, lines in sections))
        members = [*((f"main/vulns/{project}/{cve}.yaml", advisory(project, cve))
                     for project, cve in self.pypa), *members]
        with tarfile.open(archive, "w:gz") as tar:
            for name, content in members:
                member = tarfile.TarInfo(name)
                if content is None:
                    member.type, member.linkname, content = tarfile.SYMTYPE, "elsewhere", b""
                elif isinstance(content, dict):
                    content = json.dumps(content).encode()
                member.size = len(content)
                tar.addfile(member, io.BytesIO(content))
        return str(page), str(archive), "--date", "2027-01-01"

    def refresh(self, *flags, catalogs=True, kernel=False, sections=(), members=()):
        """Import the current entries. Return the output and the exit message."""
        (self.data / "reviewed.json").write_text(json.dumps(self.reviewed_rows()))
        arguments = ["refresh.py", *flags]
        if catalogs:
            arguments += self.write_sources(sections, members)
        if kernel:
            arguments += ["--kernel", "kernel.tar"]
        self.before = self.files()
        self.output = output = io.StringIO()
        # A kernel archive needs 20,000 records, so replace only its importer.
        with mock.patch.object(refresh, "kernel", lambda path: self.kernel_text()), \
                mock.patch.object(sys, "argv", arguments), contextlib.redirect_stdout(output):
            try:
                refresh.main()
            except SystemExit as stop:
                return output.getvalue(), stop.code
        return output.getvalue(), None

    def assert_written(self, error):
        self.assertIsNone(error)
        files = self.files()
        self.assertEqual(files.keys(), self.before.keys())
        self.assertEqual(files["snapshot-date.txt"], b"2027-01-01\n")
        self.assertEqual(len(json.loads(files["upstream.json"])),
                         len(self.ssl) + len(self.pypa) + len(self.reviewed))

    def assert_refused(self, error, problems):
        # A string exit code is printed to standard error with exit status 1.
        self.assertEqual(error, f"Stopped for review, so no file was changed. {problems}.\nCheck "
                                "the changes above, then add --accept-removals to accept them.")
        # Also rules out new files, such as leftover temporary ones.
        self.assertEqual(self.files(), self.before)

    def test_skipped_records_are_counted_by_reason(self):
        package = advisory("flask", "CVE-2020-7000")["affected"][0]
        open_range = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
        advisories = [
            b" " * 2_000_001,
            None,  # a symbolic link
            advisory("flask", "CVE-2020-7001", withdrawn="2026-01-01T00:00:00Z"),
            advisory("flask", "CVE-2020-7002", aliases=["GHSA-example"]),
            advisory("flask", "CVE-2020-7003", aliases=cves(2, 7003)),
            advisory("flask", "CVE-2020-7005", affected=[]),
            advisory("flask", "CVE-2020-7006", affected=[package, package]),
            advisory("django", "CVE-2020-7007"),
            advisory("flask", "CVE-2020-7008", affected=[{**package, "ranges": open_range}]),
            advisory("flask", "CVE-2020-7009", affected=[{**package, "ranges": []}]),
            advisory("flask", "CVE-2020-7010", id="GHSA-example"),
        ]
        members = [(f"main/vulns/flask/{n}.yaml", item) for n, item in enumerate(advisories)]
        # None of these is an advisory for a mapped project.
        members += [(name, b"ignored") for name in (
            "main/README.yaml", "main/vulns/flask/notes.txt", "main/vulns/unmapped/1.yaml",
            "main/other/flask/1.yaml", "main/vulns/flask/old/1.yaml")]
        sections = [
            ("CVE-2020-8000", []),
            ("CVE-2020-8001", ["from 3.0.0"]),
            ("CVE-2020-8002", [SSL_RANGE, "from 1.0 before 1.1"]),
            ("CVE-2020-8003", ["from 3.0.5 before 3.0.5"]),
        ]
        output, error = self.refresh(sections=sections, members=members)
        self.assert_written(error)
        self.assertEqual(output.splitlines()[:3], [
            "Skipped OpenSSL records: 3 without a supported range, 1 without an affected release",
            "Skipped PyPA records: 2 not a regular file under 2 MB, 2 without a supported range, "
            "1 withdrawn, 1 without a CVE, 1 with several CVEs, 1 without affected packages, "
            "1 with several affected packages, 1 for a different package, 1 without a PYSEC ID",
            "200 OpenSSL, 300 PyPA, 502 total advisory records",
        ])

    def test_growing_data_prints_only_totals(self):
        self.ssl += cves(1, 3000)
        self.pypa.append(("numpy", "CVE-2020-3000"))
        self.kernel += cves(2, 3000)
        output, error = self.refresh(kernel=True)
        self.assert_written(error)
        self.assertEqual(self.files()["kernel.txt"].decode(), self.kernel_text())
        self.assertEqual(output, """Skipped OpenSSL records: none
Skipped PyPA records: none
201 OpenSSL, 301 PyPA, 504 total advisory records
Changes to the bundled entries:
OpenSSL: 0 removed, 5 added
PyPA: 0 removed, 1 added
reviewed: 0 removed, 0 added
kernel: 0 removed, 2 added
""")

    def test_small_removals_are_listed_by_package(self):
        del self.ssl[1], self.pypa[2:4]
        output, error = self.refresh()
        self.assert_written(error)
        listed = "".join(f"  {package}: CVE-2020-1001\n" for package in sorted(SSL_PACKAGES))
        self.assertEqual(output.split("entries:\n")[1], f"""OpenSSL: 5 removed, 0 added
{listed}PyPA: 2 removed, 0 added
  python-django: CVE-2020-1002, CVE-2020-1003
reviewed: 0 removed, 0 added
""")

    def test_losing_over_one_percent_of_a_source_needs_the_flag(self):
        for source, name, count, problem in [
            ("OpenSSL", "ssl", 2, None),
            ("OpenSSL", "ssl", 3, "OpenSSL loses 15 of 1000 entries"),
            ("PyPA", "pypa", 3, None),
            ("PyPA", "pypa", 4, "PyPA loses 4 of 300 entries"),
            ("kernel", "kernel", 3, None),
            ("kernel", "kernel", 4, "kernel loses 4 of 300 entries"),
        ]:
            with self.subTest(source=source, count=count):
                self.reset()
                del getattr(self, name)[:count]
                output, error = self.refresh(kernel=True)
                self.assertRegex(output, f"(?m)^{source}: [1-9][0-9]* removed, 0 added$")
                if problem:
                    self.assert_refused(error, problem)
                    output, error = self.refresh("--accept-removals", kernel=True)
                    self.assertRegex(output, f"(?m)^{source}: [1-9][0-9]* removed, 0 added$")
                self.assert_written(error)
                self.assertEqual(self.files()["kernel.txt"].decode(), self.kernel_text())

    def test_losing_a_whole_package_needs_the_flag(self):
        self.pypa.pop()
        output, error = self.refresh()
        self.assertIn("PyPA: 1 removed, 0 added\n"
                      "  python-flask (no entries left): CVE-2020-5000\n", output)
        self.assert_refused(error, "PyPA packages with no entries left: 1")
        self.assert_written(self.refresh("--accept-removals")[1])

        # A reviewed rule can still cover the package.
        self.reset()
        self.reviewed.append(("python-flask", "CVE-2020-5001"))
        self.save_snapshot()
        self.pypa.pop()
        output, error = self.refresh()
        self.assertIn("  python-flask: CVE-2020-5000\n", output)
        self.assert_written(error)

    def test_a_source_without_previous_entries_needs_the_flag(self):
        # After a link change, the old rows look like reviewed rules.
        for source, link, name, removed in [("OpenSSL", "OPENSSL", "ssl", 450),
                                            ("PyPA", "OSV", "pypa", 90)]:
            with self.subTest(source=source), \
                    mock.patch.object(refresh, link, "https://example.org/new/"):
                del getattr(self, name)[:90]
                output, error = self.refresh()
                self.assertIn(f"\n{source}: 0 removed, 0 added\n", output)
                self.assertIn(f"\nreviewed: {removed} removed, 0 added\n", output)
                self.assert_refused(error, f"{source} has no previous entries to compare")
                self.assert_written(self.refresh("--accept-removals")[1])
                # The new snapshot has the new links.
                self.assert_written(self.refresh()[1])
            self.reset()

        (self.data / "kernel.txt").write_text("# 2026-12-31\n")
        output, error = self.refresh(catalogs=False, kernel=True)
        self.assertIn("\nkernel: 0 removed, 300 added\n", output)
        self.assert_refused(error, "kernel has no previous entries to compare")
        self.assertIsNone(self.refresh("--accept-removals", catalogs=False, kernel=True)[1])

    def test_entries_can_move_between_sources(self):
        moved = [self.pypa.pop() for _ in range(10)]
        self.reviewed += [(f"python-{project}", cve) for project, cve in moved]
        output, error = self.refresh()
        self.assert_written(error)
        self.assertTrue(output.endswith("""entries:
OpenSSL: 0 removed, 0 added
PyPA: 0 removed, 0 added
reviewed: 0 removed, 0 added
"""))

    def test_reviewed_removals_are_listed_but_never_need_the_flag(self):
        # Also drop the second CVE of a rule that stays.
        previous = json.loads((self.data / "upstream.json").read_text())
        previous[-2]["issues"].append("CVE-2020-9002")
        (self.data / "upstream.json").write_text(json.dumps(previous))
        self.reviewed.pop()
        output, error = self.refresh()
        self.assert_written(error)
        self.assertTrue(output.endswith("reviewed: 2 removed, 0 added\n"
                                        "  cpio (no entries left): CVE-2020-9001\n"
                                        "  pam: CVE-2020-9002\n"))

    def test_kernel_only_refresh_compares_only_the_kernel(self):
        self.kernel[:2] = cves(1, 3000)
        output, error = self.refresh(catalogs=False, kernel=True)
        self.assertIsNone(error)
        self.assertEqual(output, "Changes to the bundled entries:\nkernel: 2 removed, 1 added\n"
                                 "  kernel packages: CVE-2020-1000, CVE-2020-1001\n")
        self.assertEqual(self.files(),
                         {**self.before, "kernel.txt": self.kernel_text().encode()})

    def test_a_refused_refresh_lists_every_source_and_changes_no_file(self):
        del self.ssl[:3], self.pypa[-5:], self.kernel[100:200]
        output, error = self.refresh(kernel=True)
        for expected in ("OpenSSL: 15 removed", "PyPA: 5 removed", "reviewed: 0 removed",
                         "kernel: 100 removed", "  python-flask (no entries left): CVE-2020-5000"):
            self.assertIn(f"\n{expected}", output)
        # Long lists wrap without losing or splitting an ID.
        listed = output.split("kernel packages: ")[1].replace(",", "").split()
        self.assertEqual(listed, cves(100, 1100))
        self.assertLessEqual(max(map(len, output.splitlines())), 100)
        self.assert_refused(error, "OpenSSL loses 15 of 1000 entries. PyPA loses 5 of 300 entries. "
                                   "PyPA packages with no entries left: 1. "
                                   "kernel loses 100 of 300 entries")
        output, error = self.refresh("--accept-removals", kernel=True)
        self.assert_written(error)
        self.assertIn("\nkernel: 100 removed", output)

    def test_minimum_counts_still_apply_with_the_flag(self):
        del self.ssl[99:]
        with self.assertRaisesRegex(ValueError, "Unexpectedly small catalog"):
            self.refresh("--accept-removals", kernel=True, sections=[("CVE-2020-8000", [])])
        self.assertEqual(self.files(), self.before)
        # The skipped records can explain a small catalog.
        self.assertEqual(self.output.getvalue(), "Skipped OpenSSL records: 1 without a supported "
                                                 "range\nSkipped PyPA records: none\n")

    def test_existing_files_and_links_at_the_old_temporary_paths_are_untouched(self):
        victim = self.work / "victim"
        victim.write_text("unrelated")
        names = ["upstream.json", "snapshot-date.txt", "kernel.txt"]
        for name in names[:2]:
            (self.data / f"{name}.tmp").symlink_to(victim)
        (self.data / "kernel.txt.tmp").write_text("unrelated")
        self.ssl += cves(1, 3000)
        self.assert_written(self.refresh(kernel=True)[1])
        self.assertEqual(victim.read_text(), "unrelated")
        for name in names:
            self.assertEqual((self.data / f"{name}.tmp").read_text(), "unrelated")
            self.assertFalse((self.data / name).is_symlink())

    def test_replaced_files_keep_their_mode_and_new_files_are_readable(self):
        self.addCleanup(os.umask, os.umask(0o077))
        (self.data / "upstream.json").chmod(0o664)
        (self.data / "kernel.txt").chmod(0o600)
        (self.data / "snapshot-date.txt").unlink()
        self.assertIsNone(self.refresh(kernel=True)[1])
        modes = {path.name: stat.S_IMODE(path.stat().st_mode) for path in self.data.iterdir()}
        self.assertEqual(modes, {"upstream.json": 0o664, "kernel.txt": 0o600,
                                 "snapshot-date.txt": 0o644, "reviewed.json": 0o600})

    def test_a_failed_write_changes_no_file_and_leaves_none_behind(self):
        # The last file can't be encoded, so both others are already written.
        text = self.kernel_text() + "CVE-2020-3000 U \ud800\n"
        with mock.patch.object(self, "kernel_text", lambda: text), \
                self.assertRaises(UnicodeEncodeError):
            self.refresh(kernel=True)
        self.assertEqual(self.changed(), [])

    def test_an_interrupted_replacement_leaves_no_temporary_files(self):
        replace = os.replace

        def interrupt(source, target):
            # Another directory could be on a different file system, where this fails.
            self.assertEqual(Path(source).parent, self.data)
            if target.name != "upstream.json":
                raise KeyboardInterrupt
            replace(source, target)

        self.ssl += cves(1, 3000)
        with mock.patch.object(os, "replace", interrupt), self.assertRaises(KeyboardInterrupt):
            self.refresh(kernel=True)
        self.assertEqual(self.changed(), ["upstream.json"])

    def test_a_link_swapped_in_for_a_temporary_file_is_never_followed(self):
        victim = self.work / "victim"
        victim.write_text("unrelated")
        victim.chmod(0o600)
        create, swapped = tempfile.NamedTemporaryFile, []

        def swap(*args, **kwargs):
            file = create(*args, **kwargs)
            os.rename(file.name, self.work / f"moved-{len(swapped)}")
            os.symlink(victim, file.name)
            swapped.append(file.name)
            return file

        with mock.patch.object(tempfile, "NamedTemporaryFile", swap):
            self.assertIsNone(self.refresh(kernel=True)[1])
        self.assertEqual(len(swapped), 3)
        self.assertEqual(victim.read_text(), "unrelated")
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
