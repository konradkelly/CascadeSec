"""The BlobStore port on S3: each operation is the request the handlers
make today (portable-runtime-spec §3)."""

from botocore.exceptions import ClientError

from cascadesec_core.blobs import BlobStore, NotFound, check_data, check_key, check_max_bytes


class S3BlobStore(BlobStore):
    """Over a boto3 S3 client, which the caller builds, as the handlers
    build theirs today (a client constructed at import)."""

    def __init__(self, client, bucket):
        self.client = client
        self.bucket = bucket

    def get(self, key):
        return self._read(check_key(key))

    def get_range(self, key, max_bytes):
        check_max_bytes(max_bytes)
        try:
            return self._read(check_key(key), Range=f"bytes=0-{max_bytes - 1}")
        except ClientError as e:
            # A range from byte 0 can only be unsatisfiable on an empty object.
            if _code(e) == "InvalidRange":
                return b""
            raise

    def put(self, key, data):
        self.client.put_object(Bucket=self.bucket, Key=check_key(key), Body=check_data(data))

    def list(self, prefix=""):
        # Every page: a listing stops at 1,000 keys. S3 orders by the key's
        # UTF-8 bytes, which is also how Python orders str.
        return [entry["Key"]
                for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix)
                for entry in page.get("Contents", [])]

    def delete(self, key):
        self.client.delete_object(Bucket=self.bucket, Key=check_key(key))

    def _read(self, key, **kwargs):
        try:
            return self.client.get_object(Bucket=self.bucket, Key=key, **kwargs)["Body"].read()
        except ClientError as e:
            # Only what S3 says is missing. To a role that may not list the
            # bucket it says AccessDenied instead, for a missing key and a
            # forbidden one alike, and that must not read as "no such file".
            if _code(e) == "NoSuchKey":
                raise NotFound(key) from None
            raise


def _code(error):
    return error.response.get("Error", {}).get("Code")
