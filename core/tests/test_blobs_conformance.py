"""The BlobStore conformance suite (portable-runtime-spec §3). Every store
runs every test, so that code moved off S3 meets the same answers in a
directory: the same bytes, the same missing key, the same whole listing."""

import pytest

from cascadesec_core.blobs import NotFound

KEY = "scans/gh-1-2/main.tf"


# ---------- get and put ----------

def test_bytes_come_back_as_they_went_in(blobs):
    data = bytes(range(256)) + b"\r\n\n\x1a" + "é".encode()
    blobs.put(KEY, data)
    assert blobs.get(KEY) == data


def test_a_put_replaces_the_whole_blob(blobs):
    blobs.put(KEY, b"a longer first version")
    blobs.put(KEY, b"short")
    assert blobs.get(KEY) == b"short"
    assert blobs.list() == [KEY]


def test_a_missing_key_is_not_found(blobs):
    with pytest.raises(NotFound):
        blobs.get(KEY)
    blobs.put(KEY, b"x")
    for near in ("scans/gh-1-2", "scans/gh-1-2/main.tf.json", "scans/gh-1-2/main.tf/x", "scans/gh-1-2/Main.tf"):
        with pytest.raises(NotFound):
            blobs.get(near)


# ---------- get_range ----------

@pytest.mark.parametrize("max_bytes,expected", [(1, b"0"), (9, b"012345678"), (10, b"0123456789"),
                                                (11, b"0123456789"), (10**9, b"0123456789")])
def test_a_range_is_the_first_max_bytes_or_the_whole_blob(blobs, max_bytes, expected):
    blobs.put(KEY, b"0123456789")
    assert blobs.get_range(KEY, max_bytes) == expected


def test_a_range_of_an_empty_blob_is_empty(blobs):
    """S3 calls this range unsatisfiable. An empty file is still a file."""
    blobs.put(KEY, b"")
    assert blobs.get(KEY) == b""
    assert blobs.get_range(KEY, 100) == b""


def test_a_range_of_a_missing_key_is_not_found(blobs):
    with pytest.raises(NotFound):
        blobs.get_range(KEY, 100)


@pytest.mark.parametrize("max_bytes", [0, -1])
def test_a_range_of_nothing_is_refused(blobs, max_bytes):
    blobs.put(KEY, b"0123456789")
    with pytest.raises(ValueError):
        blobs.get_range(KEY, max_bytes)


# ---------- list ----------

def test_a_listing_returns_every_key_under_the_prefix_in_order(blobs):
    """Past S3's page of 1,000. A lost page is a file nobody scanned."""
    wanted = [f"scans/gh-1-2/m{n:04d}/main.tf" for n in range(1001)]
    for key in reversed(wanted):
        blobs.put(key, b"")
    blobs.put("scans/gh-1-3/main.tf", b"")
    blobs.put("fixes/gh-1-2/abc/main.tf", b"")
    assert blobs.list("scans/gh-1-2/") == wanted


def test_a_prefix_is_a_string_and_not_a_directory(blobs):
    for key in ("scans/gh-1/a.tf", "scans/gh-12/a.tf", "scans/gh-1/net/b.tf", "scans/gh-2/a.tf"):
        blobs.put(key, b"")
    assert blobs.list("scans/gh-1") == ["scans/gh-1/a.tf", "scans/gh-1/net/b.tf", "scans/gh-12/a.tf"]
    assert blobs.list("scans/gh-1/") == ["scans/gh-1/a.tf", "scans/gh-1/net/b.tf"]
    assert blobs.list("scans/gh-1/net/b.tf") == ["scans/gh-1/net/b.tf"]
    assert len(blobs.list()) == 4


def test_listing_what_is_not_there_is_empty(blobs):
    assert blobs.list() == [] and blobs.list("scans/") == []
    blobs.put(KEY, b"")
    for prefix in ("fixes/", "scans/gh-1-2/main.tf/", "scans//", "scans/../", "/"):
        assert blobs.list(prefix) == []


def test_keys_are_ordered_by_their_characters(blobs):
    keys = ["a", "a-b", "a.b", "a/b", "a0", "a_b", "B", "é", "\U0001f600", "\uffee"]
    for key in keys:
        blobs.put(key, b"")
    assert blobs.list() == sorted(keys)


# ---------- delete ----------

def test_a_deleted_blob_is_gone_and_its_neighbours_are_not(blobs):
    blobs.put(KEY, b"x")
    blobs.put("scans/gh-1-2/s3.tf", b"y")
    blobs.delete(KEY)
    with pytest.raises(NotFound):
        blobs.get(KEY)
    assert blobs.list() == ["scans/gh-1-2/s3.tf"]


def test_deleting_a_missing_key_is_not_an_error(blobs):
    blobs.delete(KEY)
    blobs.put(KEY, b"x")
    blobs.delete("scans/gh-1-2")
    blobs.delete("scans/gh-1-2/main.tf/x")
    assert blobs.list() == [KEY]


# ---------- keys ----------

@pytest.mark.parametrize("keys", [
    ["Main.tf", "main.tf", "MAIN.TF"],                         # one file on Windows and macOS
    ["a", "a/b", "a/b/c"],                                     # a key that is also a directory
    ["aux.tf", "con", "nul.json", "com1/main.tf", "console.tf"],   # reserved on Windows
    ["trailing.", "trailing", "space ", "space", "..a", "...", "a+", "+a", "+"],
    ["per%cent", "per%25cent", "%4Dain.tf", "co:lon", "st*r?", 'q"uote', "back\\slash", "<a|b>", "new\nline"],
    ["modules/réseau/main.tf", "modules/re\u0301seau/main.tf", "日本/main.tf"],   # two spellings of é
    ["scans/gh-1-2/" + "deeply-nested-module/" * 15 + "main.tf"],   # past 260 characters
], ids=["case", "file-and-directory", "reserved", "ends", "punctuation", "unicode", "long"])
def test_every_key_s3_can_hold_is_its_own_blob(blobs, keys):
    for key in keys:
        blobs.put(key, key.encode())
    assert [blobs.get(key) for key in keys] == [key.encode() for key in keys]
    assert blobs.list() == sorted(keys)
    for key in keys:
        blobs.delete(key)
    assert blobs.list() == []


@pytest.mark.parametrize("key", ["", "/", "/etc/passwd", "a//b", "a/", ".", "..", "a/../b", "../../x", "a/./b", "a\0b"])
def test_a_key_whose_segments_are_not_names_is_refused(blobs, key):
    for operation in (lambda: blobs.put(key, b"x"), lambda: blobs.get(key),
                      lambda: blobs.get_range(key, 1), lambda: blobs.delete(key)):
        with pytest.raises(ValueError):
            operation()
    assert blobs.list() == []


def test_a_blob_is_bytes(blobs):
    with pytest.raises(TypeError):
        blobs.put(KEY, "text")
    assert blobs.list() == []
