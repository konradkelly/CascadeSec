"""The BlobStore port in a directory (portable-runtime-spec §3, §5): the
local runtime's `blobs/`, one file per blob.

S3 keys are not file names, so each segment of a key is written as one that
is safe on every system the CLI supports:

- `main.tf` stays `main.tf`. Anything but lowercase letters, digits and
  `._-` becomes %XX, capitals included, because Windows and macOS would
  otherwise keep Main.tf and main.tf as one file.
- A directory's name ends in `+`, so a key can also be the start of another
  (`a` beside `a/b`), as in S3.
- A name Windows reserves (`aux.tf`) or drops the end of (`a.`) has that
  character written as %XX too.

    scans/gh-1-2/modules/Main.tf  ->  scans+/gh-1-2+/modules+/%4Dain.tf

A name starting with `+` is a write in progress, or one a crash cut short,
and is never listed.
"""

import os
import re
import tempfile
import time
from urllib.parse import unquote

from cascadesec_core.blobs import BlobStore, NotFound, check_data, check_key, check_max_bytes

UNSAFE = re.compile(rb"[^a-z0-9._-]")
RESERVED = re.compile(r"(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)")
# How long to wait for others to let go of a file (Windows only). Readers that
# overlap can keep a file open between them well past any one read, so this is
# far longer than a read takes.
BUSY_SECONDS = 10
BUSY_DELAY_SECONDS = 0.02


class DirectoryBlobStore(BlobStore):
    def __init__(self, root):
        root = os.path.abspath(root)
        # The \\?\ form has no 260-character limit, which a module path under
        # %LOCALAPPDATA% can pass.
        if os.name == "nt" and not root.startswith("\\\\"):
            root = "\\\\?\\" + root
        self.root = root

    def get(self, key):
        return self._read(key, -1)

    def get_range(self, key, max_bytes):
        return self._read(key, check_max_bytes(max_bytes))

    def put(self, key, data):
        path = self._path(key)
        check_data(data)
        # A snapshot can hold secrets, so the store is its owner's alone.
        # mkstemp makes the files 0600 to match.
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Written beside its place and then moved into it, so no reader ever
        # sees half a file.
        fd, temporary = tempfile.mkstemp(prefix="+", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            _unless_busy(lambda: os.replace(temporary, path))
        except BaseException:
            os.unlink(temporary)
            raise

    def list(self, prefix=""):
        # Only the directory the prefix is in, not the whole store.
        *directories, _ = prefix.split("/")
        top = os.path.join(self.root, *(_encode(d) + "+" for d in directories))
        found = []
        for folder, _, names in os.walk(top, onerror=_raise_unless_missing):
            relative = os.path.relpath(folder, self.root)
            parents = [] if relative == "." else [unquote(d[:-1]) for d in relative.split(os.sep)]
            found += ["/".join([*parents, unquote(name)]) for name in names if not name.startswith("+")]
        return sorted(key for key in found if key.startswith(prefix))

    def delete(self, key):
        # Empty directories are left: removing one could race a put into it.
        path = self._path(key)
        try:
            _unless_busy(lambda: os.unlink(path))
        except (FileNotFoundError, NotADirectoryError):
            pass

    def _path(self, key):
        *directories, name = check_key(key).split("/")
        return os.path.join(self.root, *(_encode(d) + "+" for d in directories), _encode(name))

    def _read(self, key, size):
        path = self._path(key)

        def read():
            with open(path, "rb") as fh:
                return fh.read(size)
        try:
            return _unless_busy(read)
        except FileNotFoundError:
            raise NotFound(key) from None


def _encode(segment):
    """One segment of a key as a file name; unquote undoes it."""
    name = UNSAFE.sub(lambda m: b"%%%02X" % m[0][0], segment.encode("utf-8")).decode("ascii")
    if RESERVED.match(name):
        name = f"%{ord(name[0]):02X}{name[1:]}"
    if name.endswith("."):
        name = name[:-1] + "%2E"
    return name


def _raise_unless_missing(error):
    """os.walk ignores errors unless told otherwise, and a listing that
    silently lacks a directory reads as files that are not there."""
    if not isinstance(error, FileNotFoundError):
        raise error


def _unless_busy(operation):
    """Windows refuses to replace or delete a file while something has it
    open (another thread's get, a virus scanner), for as long as that takes.
    It says the same of a file this user may not touch, so there the error
    comes only after BUSY_SECONDS. Elsewhere a PermissionError is about
    permissions, and is raised at once."""
    deadline = time.monotonic() + BUSY_SECONDS
    while True:
        try:
            return operation()
        except PermissionError:
            if os.name != "nt" or time.monotonic() >= deadline:
                raise
            time.sleep(BUSY_DELAY_SECONDS)
