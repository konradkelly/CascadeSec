"""What each BlobStore adapter does beyond the port: the errors only S3 has,
and the files only a directory leaves."""

import os
import threading

import pytest
from botocore.exceptions import ClientError

from cascadesec_aws.blobs import S3BlobStore
from cascadesec_core.blobs import NotFound
from cascadesec_local.blobs import DirectoryBlobStore
from conftest import s3_bucket


class Refusing:
    """A client whose every get_object fails with this code."""

    def __init__(self, code):
        self.code = code

    def get_object(self, **kwargs):
        raise ClientError({"Error": {"Code": self.code, "Message": ""}}, "GetObject")


@pytest.mark.parametrize("code", ["AccessDenied", "NoSuchBucket", "SlowDown"])
def test_only_a_missing_key_is_not_found(code):
    """S3 answers AccessDenied for a missing key when the role may not list
    the bucket. Reading that as NotFound would hide a wrong policy."""
    store = S3BlobStore(Refusing(code), "b")
    for read in (lambda: store.get("k"), lambda: store.get_range("k", 5)):
        with pytest.raises(ClientError) as e:
            read()
        assert e.value.response["Error"]["Code"] == code


def test_a_range_asks_s3_for_no_more_than_it_returns():
    """The cap is there so an oversized object is never downloaded."""
    with s3_bucket() as (client, bucket):
        client.put_object(Bucket=bucket, Key="k", Body=b"x" * 1000)
        asked, get_object = [], client.get_object

        def recording(**kwargs):
            asked.append(kwargs.get("Range"))
            return get_object(**kwargs)

        client.get_object = recording
        assert S3BlobStore(client, bucket).get_range("k", 10) == b"x" * 10
        assert asked == ["bytes=0-9"]


def test_ordinary_paths_stay_readable_on_disk(tmp_path):
    DirectoryBlobStore(tmp_path).put("scans/gh-1-2/modules/Main.tf", b"")
    assert (tmp_path / "scans+" / "gh-1-2+" / "modules+" / "%4Dain.tf").is_file()


@pytest.mark.parametrize("key,name", [("aux.tf", "%61ux.tf"), ("con", "%63on"), ("console.tf", "console.tf"),
                                      ("a.", "a%2E"), ("a b", "a%20b")])
def test_names_windows_cannot_hold_are_written_as_ones_it_can(tmp_path, key, name):
    """Checked on the names themselves: the \\\\?\\ form would accept these as
    they are, and leave files Explorer cannot open or delete."""
    DirectoryBlobStore(tmp_path).put(key, b"")
    assert os.listdir(tmp_path) == [name]


@pytest.mark.skipif(os.name != "nt", reason="Windows' 260-character limit")
def test_paths_take_the_form_without_a_length_limit(tmp_path):
    """Checked on the form, since a machine with long paths switched on would
    pass without it."""
    assert DirectoryBlobStore(tmp_path).root == "\\\\?\\" + str(tmp_path)


def test_a_second_store_on_the_same_directory_reads_the_first_ones_blobs(tmp_path):
    DirectoryBlobStore(tmp_path / "blobs").put("a/Main.tf", b"x")
    again = DirectoryBlobStore(tmp_path / "blobs")
    assert again.list() == ["a/Main.tf"] and again.get("a/Main.tf") == b"x"


def test_a_reader_never_sees_part_of_a_write(tmp_path):
    """The chain reads a fix's corrected file by key while a reviewer's edit
    may be replacing it. S3 promises this itself, and moto cannot stand in
    for it (it closes a replaced object under its reader), so it is tested
    here, where the promise is ours to keep."""
    store = DirectoryBlobStore(tmp_path)
    versions = [bytes([n]) * 200_000 for n in range(4)]
    store.put("main.tf", versions[0])
    stop, torn, failed = threading.Event(), [], []

    def read():
        try:
            while not stop.is_set():
                if store.get("main.tf") not in versions:
                    torn.append(True)
        except Exception as e:  # noqa: BLE001 -- a thread's exception is otherwise lost
            failed.append(e)

    readers = [threading.Thread(target=read) for _ in range(3)]
    for t in readers:
        t.start()
    try:
        for n in range(40):
            store.put("main.tf", versions[n % 4])
    finally:
        stop.set()
        for t in readers:
            t.join()
    assert (torn, failed) == ([], [])


def test_a_failed_write_keeps_the_old_blob_and_leaves_no_file(tmp_path, monkeypatch):
    store = DirectoryBlobStore(tmp_path)
    store.put("main.tf", b"old")

    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError):
        store.put("main.tf", b"new")
    assert store.get("main.tf") == b"old"
    assert os.listdir(tmp_path) == ["main.tf"]


def test_a_write_a_crash_cut_short_is_not_listed(tmp_path):
    store = DirectoryBlobStore(tmp_path)
    store.put("a/main.tf", b"x")
    (tmp_path / "a+" / "+tmp1234").write_bytes(b"half")
    assert store.list() == ["a/main.tf"]


def test_reading_an_empty_store_does_not_create_it(tmp_path):
    store = DirectoryBlobStore(tmp_path / "blobs")
    with pytest.raises(NotFound):
        store.get("main.tf")
    assert store.list() == [] and not (tmp_path / "blobs").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_the_store_is_readable_by_its_owner_only(tmp_path):
    DirectoryBlobStore(tmp_path / "blobs").put("a/terraform.tfvars", b"password")
    assert (tmp_path / "blobs").stat().st_mode & 0o077 == 0
    assert (tmp_path / "blobs" / "a+" / "terraform.tfvars").stat().st_mode & 0o077 == 0
