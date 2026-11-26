"""Functional tests for the fault-marker segment-location service.

Run with the project interpreter:  python -m unittest tests.test_app -v
"""

from __future__ import annotations

import gzip
import http.client
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.gzcodec import (  # noqa: E402
    HEADER_SIZE,
    MARKER_MAX,
    MAX_DECOMPRESS_PER_LOCATE,
    MEMBER_SIZE,
    RECORD_SIZE,
    GzipError,
    MarkerError,
    index_actual_size,
    index_size_limit,
    iter_decompressed,
    locate_segment,
    read_index,
    read_range_basic,
    read_range_fast,
    rebuild_multimember,
    scan_markers,
    validate_gzip,
    validate_marker_pair,
)
from app.main import MAX_RANGE_LENGTH, create_app  # noqa: E402
from app.storage import STATE_BASIC, STATE_FAST, STATE_UPGRADING, Store  # noqa: E402

FAULT = "FAULT-START"
RECOVERY = "RECOVERED-OK"


def make_gzip(path: str, body: bytes, compresslevel: int = 6):
    with gzip.open(path, "wb", compresslevel=compresslevel) as fp:
        fp.write(body)


def make_body(n: int) -> bytes:
    return b"".join(
        (b"entry-%08d: %s\n" % (i, (b"x" * (i % 64))))[:80]
        for i in range(n // 80 + 1)
    )[:n]


def build_marked_body(spec: list[tuple[int, str]], size: int,
                      fault: bytes = FAULT.encode(),
                      recovery: bytes = RECOVERY.encode()) -> bytes:
    """Place fault/recovery lines at given line indices; pad to `size` bytes."""
    lines = []
    where = dict(spec)
    i = 0
    while sum(len(x) for x in lines) < size:
        kind = where.get(i)
        if kind == "F":
            lines.append(fault + b" event %d\n" % i)
        elif kind == "R":
            lines.append(recovery + b" event %d\n" % i)
        else:
            lines.append(b"ordinary log line %d\n" % i)
        i += 1
    return b"".join(lines)[:size]


# --------------------------------------------------------------------------
# codec-level tests
# --------------------------------------------------------------------------
class CodecTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_validate_and_multimember_roundtrip(self):
        body = make_body(300_000)
        src = os.path.join(self.tmp, "src.gz")
        make_gzip(src, body)
        self.assertEqual(validate_gzip(src), len(body))
        out = os.path.join(self.tmp, "multi.gz")
        with open(out, "wb") as fp:
            members, total = rebuild_multimember(src, fp.write)
        self.assertEqual(total, len(body))
        with open(out, "rb") as fp:
            self.assertEqual(b"".join(iter_decompressed(fp)), body)
        self.assertGreaterEqual(len(members), 3)

    def test_system_gzip_accepts_multimember(self):
        body = make_body(200_000)
        src = os.path.join(self.tmp, "src.gz")
        make_gzip(src, body)
        out = os.path.join(self.tmp, "multi.gz")
        with open(out, "wb") as fp:
            rebuild_multimember(src, fp.write)
        proc = subprocess.run(["gzip", "-dc", out], capture_output=True,
                              check=True)
        self.assertEqual(proc.stdout, body)

    def test_rejects_bad_magic_and_empty(self):
        bad = os.path.join(self.tmp, "bad.gz")
        with open(bad, "wb") as fp:
            fp.write(b"not gzip")
        with self.assertRaises(GzipError):
            validate_gzip(bad)
        empty = os.path.join(self.tmp, "empty.gz")
        make_gzip(empty, b"")
        self.assertEqual(validate_gzip(empty), 0)

    def test_marker_validation_rules(self):
        ok_f, ok_r = validate_marker_pair(FAULT, RECOVERY)
        self.assertEqual(ok_f, FAULT.encode())
        for bad in ("abc", "x" * (MARKER_MAX + 1), "with space",
                    "tab\tx", "", " leading", "trailing "):
            with self.assertRaises(MarkerError):
                validate_marker_pair(bad, RECOVERY)
        with self.assertRaises(MarkerError):
            validate_marker_pair(FAULT, FAULT)  # must differ
        # Boundary lengths are accepted.
        validate_marker_pair("a" * 4, "b" * MARKER_MAX)

    def test_scanner_line_start_and_terminators(self):
        from app.gzcodec import _scan_events
        f, r = b"FAIL", b"HEAL"
        # Markers only count at line start and only before space/LF/EOF.
        body = (
            b"FAIL first\n"          # valid fault (LF)
            b"xFAIL ignored\n"       # not line start
            b"FAILX ignored\n"       # terminator is 'X' -> not a marker
            b"FAIL second\n"         # repeated fault, same segment
            b"HEAL done\n"           # first recovery closes
            b"HEAL again\n"          # spurious recovery while closed
            b"FAIL third"            # EOF terminator, opens an unclosed segment
        )
        events, lfs, total = _scan_events(iter([body]), f, r)
        self.assertEqual(total, len(body))
        found = {off: kind for off, kind in events}
        self.assertEqual(found[0], "F")
        self.assertEqual(found[body.index(b"FAIL second")], "F")
        self.assertEqual(found[body.index(b"HEAL done")], "R")
        self.assertEqual(found[body.index(b"FAIL third")], "F")
        # Ignored (non-line-start / bad-terminator) occurrences are not events.
        self.assertNotIn(body.index(b"xFAIL"), found)
        self.assertNotIn(body.index(b"FAILX"), found)
        # A recovery while no segment is open is still recorded as an event;
        # the segment state machine (scan_markers) simply does not close twice.
        self.assertEqual(found[body.index(b"HEAL again")], "R")
        # Every LF in the body is tracked (for window line-start derivation).
        self.assertEqual(sorted(lfs),
                         [i for i, ch in enumerate(body) if ch == 0x0A])

        # State-machine semantics via scan_markers: only the first recovery
        # closes a segment, and the trailing fault stays open at EOF.
        scans = list(scan_markers(iter([body]), f, r))
        closed = [s.first_close for s in scans if s.first_close is not None]
        self.assertEqual(len(closed), 1)
        self.assertTrue(any(s.open_at_end for s in scans))

    def test_scanner_markers_straddling_chunks_and_members(self):
        from app.gzcodec import _scan_events
        f, r = b"FAULTYY", b"HEALXXX"
        # Feed the stream in awkward 1-3 byte chunks to force straddles.
        line = b"start\n" + f + b" detail\n" + r + b"\n" + f
        chunks = [line[i:i + 3] for i in range(0, len(line), 3)]
        events, _, total = _scan_events(iter(chunks), f, r)
        found = {off: kind for off, kind in events}
        self.assertEqual(found[line.index(f)], "F")
        self.assertEqual(found[line.index(r)], "R")
        # The final marker sits at EOF with no trailing byte (EOF terminator).
        last = len(line) - len(f)
        self.assertEqual(found[last], "F")
        self.assertEqual(total, len(line))

    def _build(self, body):
        src = os.path.join(self.tmp, "src.gz")
        make_gzip(src, body)
        gz = os.path.join(self.tmp, "multi.gz")
        with open(gz, "wb") as fp:
            members, _ = rebuild_multimember(src, fp.write)
        blob = build_index(gz, members)
        idx_path = os.path.join(self.tmp, "index")
        with open(idx_path, "wb") as fp:
            fp.write(blob)
        return gz, read_index(idx_path), len(members)

    def test_index_footprint_contract_and_no_body(self):
        body = make_body(400_000)
        gz, idx, n = self._build(body)
        self.assertEqual(index_actual_size(n), HEADER_SIZE + n * RECORD_SIZE)
        self.assertLessEqual(index_actual_size(n), index_size_limit(n))
        self.assertLessEqual(index_actual_size(n), 4096 + 64 * n)
        blob_path = os.path.join(self.tmp, "index")
        with open(blob_path, "rb") as fp:
            blob = fp.read()
        # The index holds no decompressed log text.
        self.assertNotIn(b"entry-00000001", blob)
        self.assertNotIn(b"ordinary", blob)

    def test_locate_semantics_and_bounds(self):
        # Build a body larger than two members with several segments.
        body = build_marked_body(
            [(2, "F"), (5, "R"), (20, "F"), (25, "R"), (40, "F")],
            MEMBER_SIZE * 3 + 123)
        gz, idx, _ = self._build(body)

        def abs_of(marker: bytes, occurrence: int) -> int:
            pos = -1
            for _ in range(occurrence + 1):
                pos = body.index(marker, pos + 1)
            return pos

        f0 = abs_of(FAULT.encode(), 0)
        r0 = abs_of(RECOVERY.encode(), 0)
        f1 = abs_of(FAULT.encode(), 1)
        r1 = abs_of(RECOVERY.encode(), 1)
        f2 = abs_of(FAULT.encode(), 2)

        # Before any fault -> next segment.
        r = locate_segment(gz, idx, 0)
        self.assertEqual((r["resolved"], r["start"], r["end"]),
                         ("next", f0, r0))
        # Start included, recovery excluded.
        self.assertEqual(locate_segment(gz, idx, f0)["resolved"], "covering")
        self.assertEqual(locate_segment(gz, idx, r0 - 1)["end"], r0)
        r = locate_segment(gz, idx, r0)
        self.assertEqual((r["resolved"], r["start"]), ("next", f1))
        self.assertEqual(locate_segment(gz, idx, r1 - 1)["start"], f1)
        # Last segment is unrecovered and covers to EOF.
        r = locate_segment(gz, idx, f2)
        self.assertEqual(r["resolved"], "covering")
        self.assertIsNone(r["end"])
        self.assertFalse(r["recovered"])
        self.assertEqual(locate_segment(gz, idx, len(body) - 1)["start"], f2)
        # Decompression never exceeds two members for any sampled offset.
        worst = 0
        for off in range(0, len(body), max(1, len(body) // 50)):
            rr = locate_segment(gz, idx, off)
            worst = max(worst, rr["decompressed_bytes"])
            self.assertLessEqual(rr["decompressed_bytes"],
                                 MAX_DECOMPRESS_PER_LOCATE)
        self.assertLessEqual(worst, 2 * MEMBER_SIZE)

    def test_straddling_marker_recognized(self):
        # Force a marker to start a few bytes before a member boundary.
        f, r = FAULT.encode(), RECOVERY.encode()
        pre = b"x" * (MEMBER_SIZE - 3 - 1) + b"\n"
        body = pre + f + b" cross\n" + b"mid\n" + r + b"\n" + b"tail"
        gz, idx, _ = self._build(body)
        fault_off = len(pre)
        r = locate_segment(gz, idx, 0)
        self.assertEqual(r["resolved"], "next")
        self.assertEqual(r["start"], fault_off)
        r = locate_segment(gz, idx, fault_off)
        self.assertEqual(r["resolved"], "covering")

    def test_no_fault_returns_none(self):
        body = b"plain log\n" * 1000
        gz, idx, _ = self._build(body)
        r = locate_segment(gz, idx, 10)
        self.assertEqual(r["resolved"], "none")
        self.assertIsNone(r["start"])
        self.assertIsNone(r["end"])

    def test_fast_range_matches_basic(self):
        body = make_body(300_000)
        src = os.path.join(self.tmp, "src.gz")
        make_gzip(src, body)
        gz, idx, _ = self._build(body)
        for start, length in ((0, 1), (MEMBER_SIZE - 5, 99),
                              (MEMBER_SIZE * 2 + 10, 60000),
                              (len(body) - 50, 50)):
            fast, dec = read_range_fast(gz, idx, start, length)
            basic, _ = read_range_basic(src, start, length)
            self.assertEqual(fast, body[start:start + length])
            self.assertEqual(fast, basic)
            self.assertLessEqual(dec, 2 * MEMBER_SIZE)


def build_index(gz_path, members):
    from app.gzcodec import build_marker_index
    return build_marker_index(
        gz_path, FAULT.encode(), RECOVERY.encode(), members)


# --------------------------------------------------------------------------
# Flask end-to-end tests
# --------------------------------------------------------------------------
class FlaskAppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.data_dir = os.path.join(self.tmp, "data")
        self.app = create_app(self.data_dir)
        self.client = self.app.test_client()
        self.body = make_body(400_000)
        self.gz_path = os.path.join(self.tmp, "log1.gz")
        make_gzip(self.gz_path, self.body)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def upload(self, path=None, name="log1.gz"):
        path = path or self.gz_path
        with open(path, "rb") as fp:
            return self.client.post(
                "/upload", data={"file": (fp, name)},
                content_type="multipart/form-data")

    def enable_cache_with_markers(self, log_id, cap=10_000_000):
        return self.client.post(f"/logs/{log_id}/upgrade", json={
            "cap_bytes": cap, "fault_marker": FAULT,
            "recovery_marker": RECOVERY})

    def test_upload_download_equality(self):
        r = self.upload()
        self.assertEqual(r.status_code, 201, r.data)
        log_id = r.get_json()["id"]
        d = self.client.get(f"/logs/{log_id}/download")
        with open(self.gz_path, "rb") as fp:
            self.assertEqual(d.data, fp.read())
        d.close()
        c = self.client.get(f"/logs/{log_id}/content")
        self.assertEqual(c.data, self.body)

    def test_basic_range_and_length_cap(self):
        log_id = self.upload().get_json()["id"]
        r = self.client.get(f"/logs/{log_id}/range?start=12345&length=777")
        self.assertEqual(r.data, self.body[12345:12345 + 777])
        too_long = self.client.get(
            f"/logs/{log_id}/range?start=0&length={MAX_RANGE_LENGTH + 1}")
        self.assertEqual(too_long.status_code, 400)

    def test_locate_requires_cache_and_markers(self):
        log_id = self.upload().get_json()["id"]
        # No cache at all -> locating is refused.
        r = self.client.post(f"/logs/{log_id}/locate", json={"offset": 0})
        self.assertEqual(r.status_code, 409)
        # A cache build without the required marker pair is rejected.
        r = self.client.post(f"/logs/{log_id}/upgrade",
                             json={"cap_bytes": 10_000_000})
        self.assertEqual(r.status_code, 400)
        # Invalid marker content is likewise rejected; nothing is published.
        r = self.client.post(f"/logs/{log_id}/upgrade", json={
            "cap_bytes": 10_000_000, "fault_marker": "bad",
            "recovery_marker": RECOVERY})
        self.assertEqual(r.status_code, 400)
        store: Store = self.app.config["STORE"]
        self.assertIsNone(store.current_paths(log_id))

    def test_full_marker_locate_flow_and_headers(self):
        log_id = self.upload().get_json()["id"]
        r = self.enable_cache_with_markers(log_id)
        self.assertEqual(r.status_code, 200, r.data)
        st = self.client.get(f"/logs/{log_id}/status").get_json()
        self.assertEqual(st["state"], STATE_FAST)
        self.assertEqual(st["fault_marker"], FAULT)
        # Index footprint is reported and obeys the 4 KiB + 64 B/member cap.
        self.assertLessEqual(st["index_actual_bytes"],
                             st["index_limit_bytes"])
        self.assertEqual(st["index_limit_bytes"],
                         4096 + 64 * st["n_members"])

        # No markers of these names in ordinary body -> "none".
        r = self.client.post(f"/logs/{log_id}/locate", json={"offset": 123})
        self.assertEqual(r.status_code, 200)
        j = r.get_json()
        self.assertEqual(j["resolved"], "none")
        self.assertIn("X-Decompressed-Bytes", r.headers)
        self.assertIn("X-Index-Bytes", r.headers)
        self.assertLessEqual(int(r.headers["X-Decompressed-Bytes"]),
                             MAX_DECOMPRESS_PER_LOCATE)

    def test_marker_change_reuses_gzip_and_keeps_locating(self):
        log_id = self.upload().get_json()["id"]
        self.enable_cache_with_markers(log_id)
        store: Store = self.app.config["STORE"]
        first = store.current_paths(log_id)
        inode_before = os.stat(first[0]).st_ino

        # Swap markers; the gzip is hard-linked (same inode) and only the index
        # is rebuilt.
        r = self.client.post(f"/logs/{log_id}/markers", json={
            "cap_bytes": 10_000_000,
            "fault_marker": "ALERT-BEGIN",
            "recovery_marker": "ALERT-CLEAR"})
        self.assertEqual(r.status_code, 200, r.data)
        second = store.current_paths(log_id)
        self.assertNotEqual(first[1], second[1])  # new index path
        self.assertEqual(os.stat(second[0]).st_ino, inode_before)
        st = self.client.get(f"/logs/{log_id}/status").get_json()
        self.assertEqual(st["fault_marker"], "ALERT-BEGIN")

        # Invalid markers are rejected and the previous generation survives.
        bad = self.client.post(f"/logs/{log_id}/markers", json={
            "cap_bytes": 10_000_000, "fault_marker": "x",
            "recovery_marker": "ALERT-CLEAR"})
        self.assertEqual(bad.status_code, 400)
        still = self.client.get(f"/logs/{log_id}/status").get_json()
        self.assertEqual(still["fault_marker"], "ALERT-BEGIN")
        # Locating still works on the last published markers.
        r = self.client.post(f"/logs/{log_id}/locate", json={"offset": 0})
        self.assertEqual(r.status_code, 200)

    def test_cap_exceeded_and_write_failure_leave_published_cache(self):
        log_id = self.upload().get_json()["id"]
        self.enable_cache_with_markers(log_id)
        store: Store = self.app.config["STORE"]
        good = store.current_paths(log_id)

        # A marker change that blows the cap must not replace the generation.
        r = self.client.post(f"/logs/{log_id}/markers", json={
            "cap_bytes": 16, "fault_marker": "NEW-FAULT-XXX",
            "recovery_marker": "NEW-RECOV-XXX"})
        self.assertEqual(r.status_code, 507)
        self.assertEqual(store.current_paths(log_id), good)

        # Simulated write failure likewise rolls back; old cache still locates.
        # fail_after_bytes=0 trips on the very first (index) write, since a
        # marker transaction writes only the new index blob.
        r = self.client.post(f"/logs/{log_id}/markers", json={
            "cap_bytes": 10_000_000, "fault_marker": "NEW-FAULT-XXX",
            "recovery_marker": "NEW-RECOV-XXX", "fail_after_bytes": 0})
        self.assertEqual(r.status_code, 500)
        self.assertEqual(store.current_paths(log_id), good)
        r = self.client.post(f"/logs/{log_id}/locate", json={"offset": 0})
        self.assertEqual(r.status_code, 200)

    def test_locate_during_rebuild_uses_published_generation(self):
        log_id = self.upload().get_json()["id"]
        self.enable_cache_with_markers(log_id)
        store: Store = self.app.config["STORE"]
        from app import upgrade as upgrade_mod

        published_before = store.current_paths(log_id)
        seen = {"inside": False, "ok": True}

        def hook(_log_id, kind, _n):
            seen["inside"] = True
            # While the rebuild is in flight, locate must still succeed and use
            # the previously published generation.
            client = self.app.test_client()
            resp = client.post(f"/logs/{_log_id}/locate", json={"offset": 0})
            if resp.status_code != 200:
                seen["ok"] = False
            self.assertEqual(store.current_paths(_log_id), published_before)

        upgrade_mod.WRITE_HOOK = hook
        try:
            r = self.client.post(f"/logs/{log_id}/markers", json={
                "cap_bytes": 10_000_000, "fault_marker": "SWAP-FAULT-01",
                "recovery_marker": "SWAP-RECOV-01"})
            self.assertEqual(r.status_code, 200, r.data)
        finally:
            upgrade_mod.WRITE_HOOK = None
        self.assertTrue(seen["inside"])
        self.assertTrue(seen["ok"])
        # After commit the new generation is used and the old one is pruned.
        self.assertNotEqual(store.current_paths(log_id), published_before)

    def test_generation_isolation_after_publish(self):
        log_id = self.upload().get_json()["id"]
        self.enable_cache_with_markers(log_id)
        store: Store = self.app.config["STORE"]
        cache_dir = store.cache_dir(log_id)
        gens_before = {d for d in os.listdir(cache_dir)
                       if d.startswith("gen-")}
        self.client.post(f"/logs/{log_id}/markers", json={
            "cap_bytes": 10_000_000, "fault_marker": "GEN2-FAULT-9",
            "recovery_marker": "GEN2-RECOV-9"})
        gens_after = {d for d in os.listdir(cache_dir)
                      if d.startswith("gen-")}
        # Only the published generation remains; old one is pruned, so no new
        # query can depend on old cache files.
        self.assertEqual(len(gens_after), 1)
        self.assertTrue(next(iter(gens_after)) not in gens_before
                        or len(gens_before) == 1)


class RestartRecoveryTests(unittest.TestCase):
    """Crash (os._exit) mid-transaction in a real server process, then restart."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.data_dir = os.path.join(self.tmp, "data")
        self.body = build_marked_body(
            [(1, "F"), (4, "R"), (8, "F")], 500_000)
        self.gz_path = os.path.join(self.tmp, "log.gz")
        make_gzip(self.gz_path, self.body)
        self.port = self._free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.project = str(Path(__file__).resolve().parents[1])
        self.proc = self._start()
        self._wait_ready()

    def _start(self):
        env = dict(os.environ, DATA_DIR=self.data_dir, PORT=str(self.port),
                   APP_HOME=self.project)
        return subprocess.Popen(
            [sys.executable, "-I",
             os.path.join(self.project, "tests", "_server_bootstrap.py")],
            cwd=self.project, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    @staticmethod
    def _free_port():
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def _wait_ready(self, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                urllib.request.urlopen(self.base + "/healthz", timeout=1)
                return
            except Exception:
                time.sleep(0.2)
        self.fail("server did not start: " +
                  self.proc.stdout.read().decode(errors="replace"))

    def tearDown(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _request(self, path, data=None, headers=None):
        req = urllib.request.Request(
            self.base + path, data=data, headers=headers or {},
            method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            body = e.read()
            e.close()
            return e.code, body, dict(e.headers)

    def test_crash_during_marker_change_keeps_last_published(self):
        # 1. upload + a fully published, marker-enabled generation
        boundary = "----t"
        with open(self.gz_path, "rb") as fp:
            blob = fp.read()
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                f"filename=\"log.gz\"\r\nContent-Type: application/gzip\r\n\r\n"
                ).encode() + blob + f"\r\n--{boundary}--\r\n".encode()
        code, data, _ = self._request(
            "/upload", data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        self.assertEqual(code, 201, data)
        log_id = json.loads(data)["id"]

        payload = json.dumps({
            "cap_bytes": 50_000_000, "fault_marker": FAULT,
            "recovery_marker": RECOVERY}).encode()
        code, data, _ = self._request(
            f"/logs/{log_id}/upgrade", data=payload,
            headers={"Content-Type": "application/json"})
        self.assertEqual(code, 200, data)
        first_gen = json.loads(data)["generation"]

        # 2. crash during a marker change (os._exit, no symlink swap).
        # A marker transaction writes only the small index blob, so threshold 0
        # makes that first (and only) write hard-exit before the swap.
        crash_payload = json.dumps({
            "cap_bytes": 50_000_000, "fault_marker": "CRASH-FAULT-1",
            "recovery_marker": "CRASH-RECOV-1",
            "crash_after_bytes": 0}).encode()
        with self.assertRaises((urllib.error.URLError, ConnectionError,
                                http.client.RemoteDisconnected)):
            self._request(
                f"/logs/{log_id}/markers", data=crash_payload,
                headers={"Content-Type": "application/json"})
        self.proc.wait(timeout=20)
        self.assertEqual(self.proc.returncode, 87)

        # 3. restart: last published markers must still locate correctly
        self.proc = self._start()
        self._wait_ready()
        code, data, _ = self._request(f"/logs/{log_id}/status")
        self.assertEqual(code, 200)
        st = json.loads(data)
        self.assertEqual(st["state"], STATE_FAST)
        self.assertEqual(st["fault_marker"], FAULT)  # last published, not crash one

        # The fault line offset is stable across restart.
        fault_off = self.body.index(FAULT.encode())
        code, data, headers = self._request(
            f"/logs/{log_id}/locate",
            data=json.dumps({"offset": fault_off}).encode(),
            headers={"Content-Type": "application/json"})
        self.assertEqual(code, 200, data)
        loc = json.loads(data)
        self.assertEqual(loc["resolved"], "covering")
        self.assertEqual(loc["start"], fault_off)
        self.assertLessEqual(int(headers["X-Decompressed-Bytes"]),
                             MAX_DECOMPRESS_PER_LOCATE)

        # 4. a clean retry after recovery publishes a new generation
        ok_payload = json.dumps({
            "cap_bytes": 50_000_000, "fault_marker": "FINAL-FAULT-1",
            "recovery_marker": "FINAL-RECOV-1"}).encode()
        code, data, _ = self._request(
            f"/logs/{log_id}/markers", data=ok_payload,
            headers={"Content-Type": "application/json"})
        self.assertEqual(code, 200, data)
        self.assertGreater(json.loads(data)["generation"], first_gen)


if __name__ == "__main__":
    unittest.main(verbosity=2)
