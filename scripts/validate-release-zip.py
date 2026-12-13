# Verifies the release ZIP member names and types without extracting its contents.

import stat
import sys
from zipfile import BadZipFile, ZipFile


def validate_archive(path, root, binary):
    expected = {root + "/" + name for name in (binary, "README.md", "LICENSE-MIT", "LICENSE-APACHE", "CHANGELOG.md")}
    expected.add(root + "/")
    seen = set()
    with ZipFile(path) as archive:
        for member in archive.infolist():
            name = member.orig_filename.replace("\\", "/")
            if name == root:
                name += "/"
            if name not in expected or name in seen:
                raise ValueError("zip archive contains an unexpected or duplicate member")
            seen.add(name)

            directory = name == root + "/"
            attributes = member.external_attr
            if member.create_system == 0:
                # DOS defines read-only, hidden, system, directory and archive flags.
                valid_type = (attributes & ~0x37) == 0 and bool(attributes & 0x10) == directory
            elif member.create_system == 3:
                expected_type = stat.S_IFDIR if directory else stat.S_IFREG
                valid_type = stat.S_IFMT(attributes >> 16) == expected_type
            else:
                valid_type = False
            if not valid_type:
                raise ValueError("zip archive contains an unrecognized, linked, or special member")
    if seen != expected:
        raise ValueError("zip archive member set is incomplete")


if __name__ == "__main__":
    try:
        validate_archive(*sys.argv[1:])
    except (BadZipFile, OSError, ValueError) as error:
        sys.exit(str(error))
