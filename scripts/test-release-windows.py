# Exercises Windows archive metadata and target hashes without creating Git history.

from hashlib import sha256
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from zipfile import ZipFile, ZipInfo


SCRIPTS = Path(__file__).resolve().parent
ROOT = "gruff-rs-candidate"
BINARY = "gruff-rs.exe"
FILES = (BINARY, "README.md", "LICENSE-MIT", "LICENSE-APACHE", "CHANGELOG.md")


class WindowsReleaseChecks(TestCase):
    def write_zip(self, path, creator, *, attributes=None, additional=()):
        attributes = attributes or {}
        with ZipFile(path, "w") as archive:
            for name in ("", *FILES, *additional):
                member = ZipInfo(ROOT + "/" + name)
                member.create_system = creator
                if creator == 0:
                    default = 0x20 if name else 0x10
                else:
                    default = ((stat.S_IFREG | 0o644) if name else (stat.S_IFDIR | 0o755)) << 16
                member.external_attr = attributes.get(name, default)
                archive.writestr(member, b"data" if name else b"")

    def inspect(self, archive):
        return subprocess.run(
            [sys.executable, "-I", SCRIPTS / "validate-release-zip.py", archive, ROOT, BINARY],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_dos_and_unix_regular_members_pass(self):
        with TemporaryDirectory() as scratch:
            archive = Path(scratch) / "release.zip"
            for creator in (0, 3):
                with self.subTest(creator=creator):
                    self.write_zip(archive, creator)
                    result = self.inspect(archive)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_unknown_members_and_special_types_stop_verification(self):
        cases = (
            (0, {BINARY: 0x10}, ()),
            (0, {BINARY: (stat.S_IFLNK | 0o777) << 16 | 0x20}, ()),
            (0, {BINARY: 0x420}, ()),
            (3, {BINARY: (stat.S_IFLNK | 0o777) << 16}, ()),
            (3, {BINARY: (stat.S_IFIFO | 0o600) << 16}, ()),
            (3, {"": (stat.S_IFREG | 0o644) << 16}, ()),
            (10, {}, ()),
            (0, {}, ("unexpected.txt",)),
            (0, {}, ("../README.md",)),
        )
        with TemporaryDirectory() as scratch:
            archive = Path(scratch) / "release.zip"
            for creator, attributes, additional in cases:
                with self.subTest(creator=creator, attributes=attributes, additional=additional):
                    self.write_zip(archive, creator, attributes=attributes, additional=additional)
                    self.assertNotEqual(self.inspect(archive).returncode, 0)

    def test_duplicate_member_stops_verification(self):
        with TemporaryDirectory() as scratch:
            archive = Path(scratch) / "release.zip"
            with self.assertWarnsRegex(UserWarning, "Duplicate name"):
                self.write_zip(archive, 0, additional=(BINARY,))
            self.assertIn("duplicate member", self.inspect(archive).stderr)

    def test_target_digest_normalizes_only_crlf(self):
        contract = (SCRIPTS / "release-contract.sh").read_text()
        functions, dispatch = contract.rsplit("\n", 2)[:2]
        self.assertEqual(dispatch, 'dispatch_release_contract_command "$@"')
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            library = root / "contract.sh"
            library.write_text(functions + "\n")
            target = root / "targets.sh"
            original = b"first line\nsecond line\n"
            for data in (original, original.replace(b"\n", b"\r\n"), b"first\r line\nsecond line\n",
                         b"first line\nchanged line\n", original[:-1]):
                with self.subTest(data=data):
                    target.write_bytes(data)
                    result = subprocess.check_output(
                        ["bash", "-c", 'source "$1"; TARGET_CONTRACT=$2; hash_target_contract',
                         "release-test", library, target],
                        text=True,
                    ).strip()
                    self.assertEqual(result, sha256(data.replace(b"\r\n", b"\n")).hexdigest())


if __name__ == "__main__":
    main()
