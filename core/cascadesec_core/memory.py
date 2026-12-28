"""A RecordStore and a BlobStore in memory: for tests, and the reference the
conformance suites hold every other store to. One lock around each read-check-write,
which is the shape the SQLite and Postgres adapters take with a
transaction (portable-runtime-spec §3)."""

import threading

from cascadesec_core.blobs import BlobStore, NotFound, check_data, check_key, check_max_bytes
from cascadesec_core.records import Conflict, RecordStore, _copy, apply_update, project


class MemoryRecordStore(RecordStore):
    def __init__(self):
        self._items = {}
        self._lock = threading.Lock()

    def get(self, pk, sk):
        with self._lock:
            item = self._items.get((pk, sk))
            return _copy(item) if item is not None else None

    def query(self, pk, sk_prefix="", attributes=None):
        with self._lock:
            found = [item for (p, s), item in self._items.items() if p == pk and s.startswith(sk_prefix)]
            return [project(_copy(item), attributes) for item in sorted(found, key=lambda i: i["sk"])]

    def put(self, item, unless_exists=False):
        key = (item["pk"], item["sk"])
        with self._lock:
            if unless_exists and key in self._items:
                raise Conflict(f"{key[0]} {key[1]} already exists")
            self._items[key] = _copy(item)

    def update(self, pk, sk, set=None, set_if_absent=None, remove=(), condition=None):
        with self._lock:
            current = self._items.get((pk, sk))
            if condition is not None and not condition.holds(current):
                raise Conflict(f"{pk} {sk}: {condition} does not hold")
            new = apply_update(current, pk, sk, set, set_if_absent, remove)
            self._items[(pk, sk)] = new
            return _copy(new)


class MemoryBlobStore(BlobStore):
    """No lock: each operation is one step on a dict, and bytes cannot be
    changed after they are stored."""

    def __init__(self):
        self._blobs = {}

    def get(self, key):
        try:
            return self._blobs[check_key(key)]
        except KeyError:
            raise NotFound(key) from None

    def get_range(self, key, max_bytes):
        check_max_bytes(max_bytes)
        return self.get(key)[:max_bytes]

    def put(self, key, data):
        self._blobs[check_key(key)] = check_data(data)

    def list(self, prefix=""):
        return sorted(key for key in tuple(self._blobs) if key.startswith(prefix))

    def delete(self, key):
        self._blobs.pop(check_key(key), None)
