"""Cache build / marker-change transactions.

Two transaction kinds share one generation-based commit protocol:

  * full build: decompress the original gzip, rebuild it as a standard
    multi-member gzip and build a binary marker index;
  * marker change: keep the published multi-member gzip (hard-linked into the new
    generation, so no extra body copy is made) and rebuild only the index with
    the new fault/recovery markers.

Artifacts are written into a brand-new generation directory. The previously
published generation keeps serving reads and locates throughout. Publishing is one
atomic symlink swap; any failure (quota overflow, simulated write failure, process
restart before the swap) leaves the last published generation fully usable.
"""

from __future__ import annotations

import os

from .gzcodec import (
    MarkerError,
    QuotaExceeded,
    SimulatedWriteFailure,
    build_marker_index,
    rebuild_multimember,
    validate_marker_pair,
)
from .storage import Store, STATE_BASIC, STATE_FAST


class UpgradeError(RuntimeError):
    pass


# Test hook: called after every artifact write while a transaction runs.
# Signature: hook(log_id, kind, bytes_written) -> None; raising aborts the build.
WRITE_HOOK = None


class ArtifactWriter:
    """Single accounting point for every byte written to cache artifacts.

    Both the rebuilt gzip and the index pass through here, so the configured cap
    and the measured peak are exact. The original gzip is never written here and
    never counts against the cap.
    """

    def __init__(self, cap_bytes: int, fault: dict | None = None,
                 log_id: int | None = None, kind: str = "build"):
        self.cap_bytes = cap_bytes
        self.bytes_written = 0
        self.peak = 0
        self.fault = fault or {}
        self.log_id = log_id
        self.kind = kind

    def write(self, data: bytes, fp=None):
        if not data:
            return
        fail_after = self.fault.get("fail_after_bytes")
        crash_after = self.fault.get("crash_after_bytes")
        if fail_after is not None and self.bytes_written >= fail_after:
            raise SimulatedWriteFailure(
                f"simulated write failure after {self.bytes_written} bytes"
            )
        if crash_after is not None and self.bytes_written >= crash_after:
            os._exit(87)  # hard restart simulation: no flush, no symlink swap
        if self.bytes_written + len(data) > self.cap_bytes:
            raise QuotaExceeded(
                f"new-file cap {self.cap_bytes} bytes exceeded "
                f"(would reach {self.bytes_written + len(data)})"
            )
        target = fp if fp is not None else self._fp
        target.write(data)
        self.bytes_written += len(data)
        self.peak = max(self.peak, self.bytes_written)
        if WRITE_HOOK is not None:
            WRITE_HOOK(self.log_id, self.kind, self.bytes_written)

    def bind(self, fp):
        self._fp = fp
        return lambda data: self.write(data, fp)


def _check_state(store: Store, log_id: int):
    entry = store.get(log_id)
    if entry is None:
        raise UpgradeError(f"log {log_id} not found")
    if entry["state"] not in (STATE_BASIC, STATE_FAST):
        raise UpgradeError(f"log {log_id} is already being rebuilt")
    return entry


def run_upgrade(store: Store, log_id: int, cap_bytes: int,
                fault: dict | None = None,
                markers: tuple[bytes, bytes] | None = None):
    """Build a cache generation for one log. Returns a summary dict.

    When `markers` is supplied the index is built with those markers in the same
    pass; otherwise the first build registers no markers and locate is enabled
    later through run_marker_change().
    """
    entry = _check_state(store, log_id)
    if not isinstance(cap_bytes, int) or cap_bytes <= 0:
        raise UpgradeError("cap must be a positive number of bytes")
    if markers is None:
        # A cache generation always carries a validated marker pair; the web
        # layer enforces this. Building a marker-less generation would only add
        # a fragile special case, so it is rejected explicitly.
        raise UpgradeError(
            "a fault/recovery marker pair is required to build the cache")

    had_cache = store.current_paths(log_id) is not None
    store.mark_upgrading(log_id, cap_bytes)
    gen = store.begin_generation(log_id)
    accounting = ArtifactWriter(cap_bytes, fault, log_id, "build")

    try:
        g_tmp = store.gen_gzip(log_id, gen)
        with open(g_tmp, "wb") as raw_fp:
            compressed_members, uncompressed = rebuild_multimember(
                store.original_path(log_id), accounting.bind(raw_fp)
            )
            raw_fp.flush()
            os.fsync(raw_fp.fileno())
        gzip_bytes = accounting.bytes_written

        index_blob = build_marker_index(
            g_tmp, markers[0], markers[1], compressed_members)
        _write_index(store, log_id, gen, index_blob, accounting)
        index_bytes = accounting.bytes_written - gzip_bytes

        store.publish_generation(log_id, gen, accounting.peak)
        return _summary(store, log_id, gen, gzip_bytes, index_bytes,
                        accounting.peak, cap_bytes, uncompressed, markers,
                        replaced=had_cache)
    except BaseException:
        store.discard_generation(log_id, gen)
        store.restore_published_state(log_id)
        raise


def run_marker_change(store: Store, log_id: int, cap_bytes: int,
                      fault_marker: str, recovery_marker: str,
                      fault: dict | None = None):
    """Replace the marker pair, rebuilding only the index.

    The published multi-member gzip is hard-linked into the new generation, so no
    log body is copied and no extra body storage is created. Locates keep working
    against the old generation until the new one is published.
    """
    entry = _check_state(store, log_id)
    published = store.current_paths(log_id)
    if published is None:
        raise UpgradeError(
            "enable the cache (rebuild) before registering markers")
    try:
        markers = validate_marker_pair(fault_marker, recovery_marker)
    except MarkerError as exc:
        raise UpgradeError(str(exc)) from exc
    if not isinstance(cap_bytes, int) or cap_bytes <= 0:
        raise UpgradeError("cap must be a positive number of bytes")

    old_gzip, old_index = published
    had_cache = True
    store.mark_upgrading(log_id, cap_bytes)
    gen = store.begin_generation(log_id)
    accounting = ArtifactWriter(cap_bytes, fault, log_id, "markers")

    try:
        # Reuse the already rebuilt gzip without duplicating its bytes.
        new_gzip = store.gen_gzip(log_id, gen)
        try:
            os.link(old_gzip, new_gzip)
        except OSError:
            # Filesystem without hardlink support: fall back to a byte copy,
            # still routed through the quota accounting.
            with open(old_gzip, "rb") as src, open(new_gzip, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    accounting.write(chunk, dst)

        from .gzcodec import read_index
        old = read_index(old_index)
        compressed_members = [{
            "uoff": m["uoff"], "usize": m["usize"],
            "coff": m["coff"], "csize": m["csize"],
        } for m in old["members"]]
        index_blob = build_marker_index(
            new_gzip, markers[0], markers[1], compressed_members)
        _write_index(store, log_id, gen, index_blob, accounting)

        store.publish_generation(log_id, gen, accounting.peak)
        uncompressed = old["uncompressed_size"]
        return _summary(store, log_id, gen, os.path.getsize(new_gzip),
                        len(index_blob), accounting.peak, cap_bytes,
                        uncompressed, markers, replaced=had_cache)
    except BaseException:
        store.discard_generation(log_id, gen)
        store.restore_published_state(log_id)
        raise


def _write_index(store: Store, log_id: int, gen: int, blob: bytes,
                 accounting: ArtifactWriter):
    i_path = store.gen_index(log_id, gen)
    tmp = i_path + ".tmp"
    with open(tmp, "wb") as fp:
        accounting.write(blob, fp)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(tmp, i_path)


def _summary(store, log_id, gen, gzip_bytes, index_bytes, peak, cap,
             uncompressed, markers, replaced):
    return {
        "log_id": log_id,
        "generation": gen,
        "state": STATE_FAST,
        "gzip_bytes": gzip_bytes,
        "index_bytes": index_bytes,
        "peak_bytes": peak,
        "cap_bytes": cap,
        "uncompressed_size": uncompressed,
        "fault_marker": markers[0].decode("ascii") if markers else None,
        "recovery_marker": markers[1].decode("ascii") if markers else None,
        "replaced_previous": replaced,
    }
