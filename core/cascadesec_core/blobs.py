"""The BlobStore port (portable-runtime-spec §3): snapshots, corrected
files, the corpus and CDK source maps, as bytes under a key.

Keys keep the layout the handlers use today (`scans/<pr>/<path>`,
`fixes/<pr>/<finding>/<path>`, `corpus/<file>`), so a store other than S3
holds the same things under the same names. Every store runs the same tests
(tests/test_blobs_conformance.py).

  get(key) -> bytes                   NotFound when there is no such key
  get_range(key, max_bytes) -> bytes  the first max_bytes bytes, or all of
      a shorter blob; NotFound as for get. To refuse a blob over a limit,
      ask for one byte more than the limit
  put(key, data)                      creates or replaces, whole: a reader
      sees the old bytes or the new ones, never part of either
  list(prefix="") -> [key]            every key that starts with prefix,
      sorted, however many there are
  delete(key)                         no error when there is no such key

A prefix is a string, not a directory: "scans/gh-1" also lists
"scans/gh-12/main.tf". End it with a slash to mean one PR's files.

Text is the caller's: put takes bytes, and a str is a TypeError rather than
an encoding somebody guessed.
"""


class NotFound(Exception):
    """There is no blob with this key."""


class BlobStore:
    """What an adapter implements. Not a framework: five operations, each
    one the handlers already perform."""

    def get(self, key):
        raise NotImplementedError

    def get_range(self, key, max_bytes):
        raise NotImplementedError

    def put(self, key, data):
        raise NotImplementedError

    def list(self, prefix=""):
        raise NotImplementedError

    def delete(self, key):
        raise NotImplementedError


# ---------- what every adapter checks first ----------
#
# Here, not in each adapter, so that no store accepts what another refuses.

def check_key(key):
    """The key, or ValueError. Its segments must be names: S3 would keep
    "a/../b" as written and a filesystem would walk it, and no file in a
    repository has such a path."""
    if not isinstance(key, str):
        raise TypeError(f"a key is a str, not {type(key).__name__}")
    if any(segment in ("", ".", "..") for segment in key.split("/")) or "\0" in key:
        raise ValueError(f"not a blob key: {key!r}")
    return key


def check_data(data):
    if not isinstance(data, bytes):
        raise TypeError(f"a blob is bytes, not {type(data).__name__}")
    return data


def check_max_bytes(max_bytes):
    if max_bytes < 1:
        raise ValueError(f"max_bytes must be at least 1, not {max_bytes}")
    return max_bytes
