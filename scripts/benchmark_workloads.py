"""Loopback HTTP workloads shared by both benchmark storage modes."""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
import itertools
import json
import threading
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlencode

ACCOUNT = "benchmark"
API_VERSION = "2023-11-03"
MIB = 1024 * 1024
BLOCK = bytes(range(256)) * 256
SMALL_BLOB = BLOCK[:1024]
DFS_BYTES = BLOCK[:4096]
SERVICES = ("blob", "dfs", "file", "queue", "table")
OPERATIONS = {
    "blob": ("put_small", "get_small", "list", "query_sql", "put_stream", "get_stream",
             "put_block_parallel", "commit_blocks_parallel", "put_mixed_parallel", "get_mixed_parallel"),
    "dfs": ("create", "append", "flush", "rename_directory"),
    "file": ("create", "put_range", "get_range", "list"),
    "queue": ("enqueue", "dequeue", "delete"),
    "table": ("insert", "query", "batch"),
    "admin": ("reset_reseed", "checkpoint_restore"),
}
STREAM_OPERATIONS = ("blob.put_stream", "blob.get_stream")
PARALLEL_OPERATIONS = ("blob.put_block_parallel", "blob.put_mixed_parallel", "blob.get_mixed_parallel")
ROWS = 2000
QUERY_CSV = ("id,name,score\n" + "".join(f"{n},user{n},{n % 100}\n" for n in range(ROWS))).encode("ascii")
QUERY_SQL = "SELECT id, name FROM BlobStorage WHERE CAST(score AS INT) >= 90 AND name LIKE 'user%'"
QUERY_RESULT = "".join(f"{n},user{n}\n" for n in range(ROWS) if n % 100 >= 90).encode("ascii")
QUERY_BODY = (
    "<QueryRequest><QueryType>SQL</QueryType>"
    f"<Expression>{QUERY_SQL.replace('>', '&gt;')}</Expression>"
    "<InputSerialization><Format><Type>delimited</Type><DelimitedTextConfiguration>"
    "<ColumnSeparator>,</ColumnSeparator><FieldQuote>\"</FieldQuote><RecordSeparator>\n</RecordSeparator>"
    "<HasHeaders>true</HasHeaders></DelimitedTextConfiguration></Format></InputSerialization>"
    "<OutputSerialization><Format><Type>delimited</Type><DelimitedTextConfiguration>"
    "<ColumnSeparator>,</ColumnSeparator><RecordSeparator>\n</RecordSeparator>"
    "</DelimitedTextConfiguration></Format></OutputSerialization></QueryRequest>"
).encode("ascii")
SEEDED = {"container": "seeded", "queue": "seeded", "table": "Seeded", "share": "seeded"}


def avro_long(data, at):
    shift = value = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return (value >> 1) ^ -(value & 1), at
        shift += 7


def avro_bytes(data, at):
    size, at = avro_long(data, at)
    require(0 <= size and at + size <= len(data), "truncated Avro value")
    return data[at:at + size], at + size


def query_result(stream):
    """Decodes the Query Blob Contents Avro container: returns the result bytes and total size."""
    require(stream[:4] == b"Obj\x01", "query response is not an Avro container")
    at = 4
    count, at = avro_long(stream, at)
    for _ in range(count):
        _, at = avro_bytes(stream, at)
        _, at = avro_bytes(stream, at)
    _, at = avro_long(stream, at)
    sync = stream[at:at + 16]
    at += 16
    data, total = [], None
    while at < len(stream):
        records, at = avro_long(stream, at)
        _, at = avro_long(stream, at)
        for _ in range(records):
            kind, at = avro_long(stream, at)
            if kind == 0:
                chunk, at = avro_bytes(stream, at)
                data.append(chunk)
            elif kind == 2:
                _, at = avro_long(stream, at)
                _, at = avro_long(stream, at)
            elif kind == 3:
                total, at = avro_long(stream, at)
            else:
                raise ValueError("query response carried an error record")
        require(stream[at:at + 16] == sync, "bad Avro sync marker")
        at += 16
    return b"".join(data), total


def require(condition, message):
    if not condition:
        raise ValueError(message)


def account_sas(key):
    fields = {
        "sp": "rwdlacup",
        "ss": "bfqt",  # DFS shares the Blob service signature.
        "srt": "sco",
        "se": "2100-01-01T00:00:00Z",
        "sv": API_VERSION,
    }
    signed = "\n".join((
        ACCOUNT, fields["sp"], fields["ss"], fields["srt"], "", fields["se"],
        "", "", API_VERSION, "", "",
    ))
    fields["sig"] = base64.b64encode(hmac.digest(key, signed.encode("ascii"), "sha256")).decode("ascii")
    return urlencode(fields)


class Workloads:
    def __init__(self, ports, key, stream_bytes, *, admin_token=None):
        self.ports = ports
        self.connections = {
            service: http.client.HTTPConnection("127.0.0.1", ports[service], timeout=30)
            for service in SERVICES
        }
        self.sas = account_sas(key)
        self.stream_bytes = stream_bytes
        self.blocks = stream_bytes // len(BLOCK)
        digest = hashlib.sha256()
        for block in itertools.repeat(BLOCK, self.blocks):
            digest.update(block)
        self.stream_digest = digest.digest()
        self.samples = {f"{service}.{op}": [] for service, ops in OPERATIONS.items() for op in ops}
        self.admin = http.client.HTTPConnection("127.0.0.1", ports["admin"], timeout=30)
        self.admin_token = admin_token
        self.measuring = False

    def close(self):
        for connection in (*self.connections.values(), self.admin):
            connection.close()

    def call(self, service, method, path, status, *, op=None, headers=None, body=None, stream=False,
             limit=MIB):
        label = f"{service}.{op}" if op else f"{service} {method} {path.split('?', 1)[0]}"
        connection = self.connections[service]
        target = f"/{ACCOUNT}{path}{'&' if '?' in path else '?'}{self.sas}"
        headers = {"x-ms-version": API_VERSION, **(headers or {})}
        if stream and method == "PUT":
            headers["Content-Length"] = str(self.stream_bytes)
            body = itertools.repeat(BLOCK, self.blocks)
        started = time.perf_counter_ns()
        connection.request(method, target, body, headers)
        with connection.getresponse() as response:
            if response.status != status:
                code = response.getheader("x-ms-error-code")
                raise ValueError(f"{label}: expected HTTP {status}, got {response.status} ({code or 'no error code'})")
            if stream and method == "GET":
                digest = hashlib.sha256()
                count = 0
                while block := response.read(len(BLOCK)):
                    count += len(block)
                    require(count <= self.stream_bytes, f"{label}: response exceeded expected size")
                    digest.update(block)
                require(count == self.stream_bytes and digest.digest() == self.stream_digest,
                        f"{label}: received incorrect streaming bytes")
                result = b""
            else:
                result = response.read(limit + 1)
                require(len(result) <= limit, f"{label}: unexpected large response")
        elapsed = time.perf_counter_ns() - started
        if self.measuring and op is not None:
            self.samples[label].append(elapsed)
        return result

    def setup(self):
        for service, path in (
            ("blob", "/small?restype=container"), ("blob", "/stream?restype=container"),
            ("blob", "/query?restype=container"),
            ("dfs", "/lake?resource=filesystem"), ("file", "/share?restype=share"),
            ("queue", "/messages"),
        ):
            self.call(service, "PUT", path, 201)
        self.call("table", "POST", "/Tables", 204,
                  headers=TABLE_JSON, body=b'{"TableName":"Benchmark"}')
        self.call("blob", "PUT", "/query/rows.csv", 201, headers=BLOB_TYPE, body=QUERY_CSV)

    def blob(self):
        self.call("blob", "PUT", "/small/data", 201, op="put_small",
                  headers=BLOB_TYPE, body=SMALL_BLOB)
        data = self.call("blob", "GET", "/small/data", 200, op="get_small")
        require(data == SMALL_BLOB, "Blob GET did not round-trip the payload")
        listing = self.call("blob", "GET", "/small?restype=container&comp=list", 200, op="list")
        require(ET.fromstring(listing).findtext("./Blobs/Blob/Name") == "data",
                "Blob list did not contain the stored blob")
        stream = self.call("blob", "POST", "/query/rows.csv?comp=query", 200, op="query_sql",
                           body=QUERY_BODY, headers={"Content-Type": "application/xml"}, limit=4 * MIB)
        rows, total = query_result(stream)
        require(rows == QUERY_RESULT and total == len(QUERY_CSV),
                "Query Blob Contents did not return the filtered rows")

    def stream(self):
        self.call("blob", "PUT", "/stream/data", 201, op="put_stream", headers=BLOB_TYPE, stream=True)
        self.call("blob", "GET", "/stream/data", 200, op="get_stream", stream=True)

    def dfs(self):
        self.call("dfs", "PUT", "/lake/before?resource=directory", 201)
        file = "/lake/before/data"
        self.call("dfs", "PUT", f"{file}?resource=file", 201, op="create")
        self.call("dfs", "PATCH", f"{file}?action=append&position=0", 202, op="append", body=DFS_BYTES)
        self.call("dfs", "PATCH", f"{file}?action=flush&position={len(DFS_BYTES)}", 200, op="flush")
        self.call("dfs", "PUT", "/lake/after?resource=directory", 201, op="rename_directory",
                  headers={"x-ms-rename-source": f"/{ACCOUNT}/lake/before"})
        self.call("dfs", "HEAD", file, 404)
        data = self.call("dfs", "GET", "/lake/after/data", 200)
        require(data == DFS_BYTES, "DFS directory rename did not preserve the file")
        self.call("dfs", "DELETE", "/lake/after?recursive=true", 200)

    def file(self):
        file = "/share/data"
        self.call("file", "PUT", file, 201, op="create",
                  headers={"x-ms-type": "file", "x-ms-content-length": str(2 * len(BLOCK))})
        byte_range = {"x-ms-range": f"bytes={len(BLOCK)}-{2 * len(BLOCK) - 1}"}
        self.call("file", "PUT", f"{file}?comp=range", 201, op="put_range",
                  headers={**byte_range, "x-ms-write": "update"}, body=BLOCK)
        data = self.call("file", "GET", file, 206, op="get_range", headers=byte_range)
        require(data == BLOCK, "FileREST range did not round-trip the payload")
        listing = self.call("file", "GET", "/share?restype=directory&comp=list", 200, op="list")
        require(ET.fromstring(listing).findtext("./Entries/File/Name") == "data",
                "FileREST list did not contain the stored file")

    def queue(self):
        messages = "/messages/messages"
        enqueued = self.call(
            "queue", "POST", messages, 201, op="enqueue", headers={"Content-Type": "application/xml"},
            body=b"<QueueMessage><MessageText>benchmark message</MessageText></QueueMessage>",
        )
        retrieved = self.call("queue", "GET", f"{messages}?numofmessages=1", 200, op="dequeue")
        enqueued = ET.fromstring(enqueued).findtext("./QueueMessage/MessageId")
        message = ET.fromstring(retrieved).find("QueueMessage")
        require(message is not None, "Queue did not return an enqueued message")
        receipt = message.findtext("PopReceipt")
        require(enqueued and receipt and message.findtext("MessageId") == enqueued
                and message.findtext("MessageText") == "benchmark message",
                "Queue did not round-trip the enqueued message")
        self.call("queue", "DELETE", f"{messages}/{enqueued}?{urlencode({'popreceipt': receipt})}",
                  204, op="delete")

    def table(self):
        def entity(row):
            return json.dumps({"PartitionKey": "p", "RowKey": row, "Value": row}).encode("ascii")

        def rows(op=None):
            query = urlencode({"$filter": "PartitionKey eq 'p'"})
            data = self.call("table", "GET", f"/Benchmark()?{query}", 200, op=op, headers=TABLE_JSON)
            return {row["RowKey"]: row["Value"] for row in json.loads(data)["value"]}

        self.call("table", "POST", "/Benchmark", 204, op="insert",
                  headers=TABLE_JSON, body=entity("single"))
        require(rows("query") == {"single": "single"}, "Table query did not find the inserted entity")
        batch = [b"--batch\r\nContent-Type: multipart/mixed; boundary=changeset\r\n\r\n"]
        endpoint = f"http://127.0.0.1:{self.ports['table']}/{ACCOUNT}/Benchmark"
        for row in ("left", "right"):
            batch.extend((
                b"--changeset\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\n",
                f"POST {endpoint} HTTP/1.1\r\n".encode("ascii"),
                b"Content-Type: application/json\r\nPrefer: return-no-content\r\n\r\n",
                entity(row), b"\r\n",
            ))
        batch.append(b"--changeset--\r\n--batch--\r\n")
        response = self.call("table", "POST", "/$batch", 202, op="batch",
                             headers={"Content-Type": "multipart/mixed; boundary=batch"},
                             body=b"".join(batch))
        statuses = [line.split()[1] for line in response.splitlines() if line.startswith(b"HTTP/1.1 ")]
        expected = {"single": "single", "left": "left", "right": "right"}
        require(statuses == [b"204", b"204"] and rows() == expected,
                "Table changeset did not commit both entities")
        for row in expected:
            self.call("table", "DELETE", f"/Benchmark(PartitionKey='p',RowKey='{row}')", 204,
                      headers={"If-Match": "*"})
    def admin_call(self, method, path, expected):
        require(self.admin_token is not None, "admin benchmarks require an admin token")
        started = time.perf_counter_ns()
        self.admin.request(method, path, headers={"Authorization": f"Bearer {self.admin_token}"})
        with self.admin.getresponse() as response:
            body = response.read(MIB + 1)
            status = response.status
        elapsed = time.perf_counter_ns() - started
        require(status == expected, f"{method} {path}: expected HTTP {expected}, got {status}")
        require(len(body) <= MIB, f"{method} {path}: unexpected large response")
        return body, elapsed

    def reset(self):
        """Fills every seeded resource, times one ``reset?reseed=true`` and checks what is left."""
        name = SEEDED
        self.call("blob", "PUT", f"/{name['container']}/data", 201, headers=BLOB_TYPE, body=SMALL_BLOB)
        self.call("queue", "POST", f"/{name['queue']}/messages", 201, headers={"Content-Type": "application/xml"},
                  body=b"<QueueMessage><MessageText>benchmark message</MessageText></QueueMessage>")
        self.call("table", "POST", f"/{name['table']}", 204, headers=TABLE_JSON,
                  body=b'{"PartitionKey":"p","RowKey":"r","Value":"v"}')
        self.call("file", "PUT", f"/{name['share']}/data", 201,
                  headers={"x-ms-type": "file", "x-ms-content-length": "1024"})
        body, elapsed = self.admin_call("POST", "/_admin/reset?reseed=true", 200)
        result = json.loads(body)
        require(result["status"] == "ok" and result["reseeded"] is True
                and sorted(result["services"]) == sorted(SERVICES),
                "admin.reset_reseed: unexpected reset report")
        if self.measuring:
            self.samples["admin.reset_reseed"].append(elapsed)
        self.call("blob", "GET", f"/{name['container']}/data", 404)
        listing = self.call("blob", "GET", f"/{name['container']}?restype=container&comp=list", 200)
        require(ET.fromstring(listing).find("./Blobs/Blob") is None, "reset left a seeded-container blob")
        peeked = self.call("queue", "GET", f"/{name['queue']}/messages?peekonly=true", 200)
        require(ET.fromstring(peeked).find("QueueMessage") is None, "reset left a queue message")
        query = urlencode({"$filter": "PartitionKey eq 'p'"})
        rows = self.call("table", "GET", f"/{name['table']}()?{query}", 200, headers=TABLE_JSON)
        require(json.loads(rows)["value"] == [], "reset left a table entity")
        files = self.call("file", "GET", f"/{name['share']}?restype=directory&comp=list", 200)
        require(ET.fromstring(files).find("./Entries/File") is None, "reset left a file")

    def checkpoint_restore(self, root, *, persistent):
        blob = f"/{SEEDED['container']}/checkpoint"
        file = f"/{SEEDED['share']}/checkpoint"
        checkpoint = "/_admin/checkpoints/bench"
        self.call("blob", "PUT", blob, 201, headers=BLOB_TYPE, body=SMALL_BLOB)
        self.call("file", "PUT", file, 201, headers={"x-ms-type": "file", "x-ms-content-length": str(len(BLOCK))})
        self.call("file", "PUT", f"{file}?comp=range", 201, body=BLOCK,
                  headers={"x-ms-write": "update", "x-ms-range": f"bytes=0-{len(BLOCK) - 1}"})
        live = set(root.rglob("extent-*"))
        require(bool(live) == persistent, "extent files do not match the selected storage mode")
        body, create_ns = self.admin_call("POST", checkpoint, 201)
        image = json.loads(body)
        if persistent:
            inventory = (len(live), sum(path.stat().st_size for path in live))
        else:
            # The reset left only what was just written: the blob and the file's one range.
            inventory = (2, len(SMALL_BLOB) + len(BLOCK))
        require(image["name"] == "bench" and (image["extent_count"], image["extent_bytes"]) == inventory,
                "checkpoint report does not match the live extent inventory")
        saved = set(root.rglob("extent-*"))
        self.call("blob", "PUT", blob, 201, headers=BLOB_TYPE, body=b"changed")
        self.call("file", "DELETE", file, 202)
        for attempt in range(2):
            _, restore_ns = self.admin_call("POST", f"{checkpoint}/restore", 204)
            if attempt == 0 and self.measuring:
                self.samples["admin.checkpoint_restore"].append(create_ns + restore_ns)
            require(self.call("blob", "GET", blob, 200) == SMALL_BLOB
                    and self.call("file", "GET", file, 200) == BLOCK, "restore lost the saved payloads")
            require(set(root.rglob("extent-*")) == saved, "restored extents differ from the captured set")
        self.admin_call("DELETE", checkpoint, 204)
        self.call("file", "DELETE", file, 202)
        self.call("blob", "DELETE", blob, 202)
        require(not any(root.rglob("extent-*")), "checkpoint cleanup left extent files")


class ParallelWorkloads:
    """Independent connections measure overlapping requests against the same server."""

    def __init__(self, client, ports, key, workers, block_bytes=len(BLOCK)):
        self.client = client
        self.block = (BLOCK * ((block_bytes + len(BLOCK) - 1) // len(BLOCK)))[:block_bytes]
        self.generation = 0
        self.wall_ns = {op: 0 for op in PARALLEL_OPERATIONS}
        self.block_ids = [base64.b64encode(f"{i:06}".encode("ascii")).decode("ascii") for i in range(workers)]
        self.block_list = ("<BlockList>" + "".join(f"<Latest>{id}</Latest>" for id in self.block_ids)
                           + "</BlockList>").encode("ascii")
        for side in range(2):
            client.call("blob", "PUT", f"/parallel-{side}?restype=container", 201)
        for i in range(workers):
            client.call("blob", "PUT", self.path(i), 201, headers=BLOB_TYPE, body=self.payload(i, 0))
        self.clients = [Workloads(ports, key, len(BLOCK)) for _ in range(workers)]
        self.executor = ThreadPoolExecutor(max_workers=workers)

    @staticmethod
    def path(index):
        return f"/parallel-{index % 2}/worker-{index}"

    def payload(self, index, generation):
        return bytes((generation % 256, index)) + self.block[2:]

    def close(self):
        self.executor.shutdown(wait=True, cancel_futures=True)
        for client in self.clients:
            client.close()

    def wave(self, operations, action):
        barrier = threading.Barrier(len(self.clients))

        def worker(index, client):
            try:
                barrier.wait(timeout=30)
            except threading.BrokenBarrierError as error:
                raise ValueError("parallel workers did not start within 30 seconds") from error
            action(index, client)

        for client in self.clients:
            client.measuring = self.client.measuring
        started = time.perf_counter_ns()
        futures = [self.executor.submit(worker, i, client) for i, client in enumerate(self.clients)]
        for future in futures:
            future.result()
        elapsed = time.perf_counter_ns() - started
        if self.client.measuring:
            for op in operations:
                self.wall_ns[op] += elapsed
                for client in self.clients:
                    self.client.samples[op].extend(client.samples[op])
                    client.samples[op].clear()

    def commit_wave(self):
        def put_block(index, client):
            query = urlencode({"comp": "block", "blockid": self.block_ids[index]})
            client.call("blob", "PUT", f"/parallel-0/blocks?{query}", 201,
                        op="put_block_parallel", body=self.payload(index, 0))

        self.wave(("blob.put_block_parallel",), put_block)
        self.client.call("blob", "PUT", "/parallel-0/blocks?comp=blocklist", 201,
                         op="commit_blocks_parallel", body=self.block_list,
                         headers={"Content-Type": "application/xml"})
        expected = b"".join(self.payload(i, 0) for i in range(len(self.clients)))
        require(self.client.call("blob", "GET", "/parallel-0/blocks", 200, limit=len(expected)) == expected,
                "parallel block commit did not preserve block order and bytes")

    def run(self):
        self.commit_wave()
        previous = self.generation
        self.generation += 1

        def mixed(index, client):
            def put():
                client.call("blob", "PUT", self.path(index), 201, op="put_mixed_parallel",
                            headers=BLOB_TYPE, body=self.payload(index, self.generation))

            def get(generation):
                actual = client.call("blob", "GET", self.path(index), 200, op="get_mixed_parallel",
                                     limit=len(self.block))
                require(actual == self.payload(index, generation), "mixed GET returned incorrect bytes")

            if index % 2:
                get(previous)
                put()
            else:
                put()
                get(self.generation)

        self.wave(("blob.put_mixed_parallel", "blob.get_mixed_parallel"), mixed)
        for i in range(len(self.clients)):
            require(self.client.call("blob", "GET", self.path(i), 200, limit=len(self.block))
                    == self.payload(i, self.generation),
                    "mixed parallel write did not publish its bytes")


BLOB_TYPE = {"x-ms-blob-type": "BlockBlob"}
TABLE_JSON = {"Content-Type": "application/json", "Prefer": "return-no-content"}

