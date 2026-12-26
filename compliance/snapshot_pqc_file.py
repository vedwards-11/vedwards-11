#!/usr/bin/env python3
"""Copy a regular snapshot source without following its final symlink."""

import os
import shutil
import stat
import sys


def snapshot_file(source, destination):
    if not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_NONBLOCK")):
        raise ValueError("snapshot no-follow support is unavailable")

    try:
        source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ValueError("snapshot source is not a regular non-symlink file") from None

    with os.fdopen(source_fd, "rb") as source_file:
        if not stat.S_ISREG(os.fstat(source_file.fileno()).st_mode):
            raise ValueError("snapshot source is not a regular non-symlink file")

        try:
            dest_fd = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
        except FileExistsError:
            raise ValueError("snapshot destination already exists") from None
        except OSError:
            raise ValueError("snapshot destination could not be created") from None

        dest_stat = None
        try:
            dest_stat = os.fstat(dest_fd)
            with os.fdopen(dest_fd, "wb") as dest_file:
                shutil.copyfileobj(source_file, dest_file)
        except Exception:
            if dest_stat is None:
                os.close(dest_fd)
            try:
                current = os.stat(destination, follow_symlinks=False)
                if dest_stat is None or (
                    current.st_dev, current.st_ino
                ) != (dest_stat.st_dev, dest_stat.st_ino):
                    raise OSError("destination changed")
                os.unlink(destination)
            except OSError:
                raise ValueError("snapshot copy failed; partial destination cleanup failed") from None
            raise ValueError("snapshot copy failed; partial destination removed") from None


def main():
    if len(sys.argv) != 3:
        print("snapshot copy requires a source and destination")
        return 2
    try:
        snapshot_file(sys.argv[1], sys.argv[2])
    except (OSError, ValueError) as exc:
        print(str(exc).replace("\t", " ").replace("\n", " "))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
