"""On-disk storage layout, atomic metadata, crash recovery, peak accounting.

Layout under DATA_DIR (per log id N; the original standard gzip is kept untouched
and is never counted against the cache cap):

  meta.json                             global registry (atomic write)
  logs/N/original.gz                    original upload (authoritative data source)
  logs/N/cache/
      current -> gen-000007             symlink to the *published* generation
      gen-000007/
          gzip                          rebuilt multi-member gzip
          index                         binary marker index (4 KiB + 64 B/member)
      gen-000008/ ...                   in-progress build; invisible until publish
      peak.json                         persistent peak / artifact accounting

A new generation is built entirely inside its own directory. Publishing is a single
atomic symlink swap (os.replace on the symlink itself). Therefore:

  * reads and locates keep using the previous generation while a rebuild or a
    marker change is in flight;
  * after a successful swap, no new query can resolve through the old directory;
  * a crash before the swap leaves `current` pointing at the last published
    generation, so locating with the last published markers still works;
  * a crash after the swap is simply the new published state.

meta.json states:
  basic       - only original.gz exists
  upgrading   - a cache build is in progress; current (if any) stays authoritative
  fast        - a generation is published and current resolves to it
"""

from __future__ import annotations

import json
import os
import threading

from .gzcodec import GzipError, validate_gzip

STATE_BASIC = "basic"
STATE_UPGRADING = "upgrading"
STATE_FAST = "fast"


def atomic_write_text(path: str, text: str):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fp:
        fp.write(text)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(tmp, path)


def _fsync_dir(path: str):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.logs_dir = os.path.join(data_dir, "logs")
        self.meta_path = os.path.join(data_dir, "meta.json")
        self._lock = threading.RLock()
        os.makedirs(self.logs_dir, exist_ok=True)
        self.meta = self._load_meta()
        self._recover()

    # ----- paths -----------------------------------------------------------
    def log_dir(self, log_id: int) -> str:
        return os.path.join(self.logs_dir, str(log_id))

    def original_path(self, log_id: int) -> str:
        return os.path.join(self.log_dir(log_id), "original.gz")

    def cache_dir(self, log_id: int) -> str:
        return os.path.join(self.log_dir(log_id), "cache")

    def current_link(self, log_id: int) -> str:
        return os.path.join(self.cache_dir(log_id), "current")

    def gen_dir(self, log_id: int, gen: int) -> str:
        return os.path.join(self.cache_dir(log_id), f"gen-{gen:06d}")

    def gen_gzip(self, log_id: int, gen: int) -> str:
        return os.path.join(self.gen_dir(log_id, gen), "gzip")

    def gen_index(self, log_id: int, gen: int) -> str:
        return os.path.join(self.gen_dir(log_id, gen), "index")

    def peak_path(self, log_id: int) -> str:
        return os.path.join(self.cache_dir(log_id), "peak.json")

    def current_paths(self, log_id: int):
        """Resolve the published generation. Returns (gzip, index) or None."""
        link = self.current_link(log_id)
        if not os.path.islink(link):
            return None
        gzip_path = os.path.realpath(os.path.join(link, "gzip"))
        index_path = os.path.realpath(os.path.join(link, "index"))
        if os.path.exists(gzip_path) and os.path.exists(index_path):
            return gzip_path, index_path
        return None

    def next_generation(self, log_id: int) -> int:
        existing = []
        cdir = self.cache_dir(log_id)
        if os.path.isdir(cdir):
            for name in os.listdir(cdir):
                if name.startswith("gen-"):
                    try:
                        existing.append(int(name[4:]))
                    except ValueError:
                        continue
        return (max(existing) + 1) if existing else 1

    # ----- meta ------------------------------------------------------------
    def _load_meta(self) -> dict:
        if os.path.exists(self.meta_path):
            with open(self.meta_path, "r", encoding="utf-8") as fp:
                meta = json.load(fp)
            meta.setdefault("logs", {})
            return meta
        return {"next_id": 1, "logs": {}}

    def _save_meta(self):
        atomic_write_text(self.meta_path, json.dumps(self.meta, indent=2))

    def list_logs(self):
        with self._lock:
            return [dict(v, id=int(k)) for k, v in
                    sorted(self.meta["logs"].items(), key=lambda kv: int(kv[0]))]

    def get(self, log_id: int) -> dict | None:
        with self._lock:
            entry = self.meta["logs"].get(str(log_id))
            return dict(entry, id=log_id) if entry else None

    # ----- upload ----------------------------------------------------------
    def add_upload(self, filename: str, src_stream) -> dict:
        with self._lock:
            log_id = self.meta["next_id"]
            self.meta["next_id"] = log_id + 1
            log_dir = self.log_dir(log_id)
            os.makedirs(log_dir, exist_ok=True)
            dest = self.original_path(log_id)
            tmp = dest + ".tmp"
            try:
                with open(tmp, "wb") as out:
                    magic = src_stream.read(2)
                    if magic != b"\x1f\x8b":
                        raise GzipError("not a standard gzip file (bad magic)")
                    out.write(magic)
                    while True:
                        chunk = src_stream.read(65536)
                        if not chunk:
                            break
                        out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())
                size = validate_gzip(tmp)
                os.replace(tmp, dest)
                entry = {
                    "filename": filename,
                    "state": STATE_BASIC,
                    "uncompressed_size": size,
                    "cap_bytes": None,
                }
                self.meta["logs"][str(log_id)] = entry
                self._save_meta()
                return dict(entry, id=log_id)
            except BaseException:
                if os.path.exists(tmp):
                    os.remove(tmp)
                self.meta["next_id"] = log_id
                self._save_meta()
                raise

    # ----- peak accounting -------------------------------------------------
    def load_peak(self, log_id: int) -> dict:
        path = self.peak_path(log_id)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fp:
                return json.load(fp)
        return {"peak_bytes": 0, "current_bytes": 0}

    def save_peak(self, log_id: int, peak: int, current: int):
        os.makedirs(self.cache_dir(log_id), exist_ok=True)
        atomic_write_text(self.peak_path(log_id), json.dumps({
            "peak_bytes": int(peak),
            "current_bytes": int(current),
        }, indent=2))

    def current_artifacts_bytes(self, log_id: int) -> int:
        """Bytes occupied by the published generation + peak bookkeeping."""
        total = 0
        paths = self.current_paths(log_id)
        if paths:
            for p in paths:
                total += os.path.getsize(p)
        if os.path.exists(self.peak_path(log_id)):
            total += os.path.getsize(self.peak_path(log_id))
        return total

    def gen_artifacts_bytes(self, log_id: int, gen: int) -> int:
        total = 0
        for name in ("gzip", "index"):
            p = os.path.join(self.gen_dir(log_id, gen), name)
            if os.path.exists(p):
                total += os.path.getsize(p)
        return total

    # ----- generation lifecycle -------------------------------------------
    def begin_generation(self, log_id: int) -> int:
        """Create a fresh, empty generation directory and return its number."""
        gen = self.next_generation(log_id)
        os.makedirs(self.gen_dir(log_id, gen), exist_ok=False)
        return gen

    def publish_generation(self, log_id: int, gen: int, peak_bytes: int):
        """Atomically point `current` at the new generation and commit meta.

        The previous generation stays on disk until explicitly pruned, but after
        this swap no query can resolve through it.
        """
        with self._lock:
            gdir = self.gen_dir(log_id, gen)
            if not (os.path.exists(os.path.join(gdir, "gzip")) and
                    os.path.exists(os.path.join(gdir, "index"))):
                raise RuntimeError("cannot publish: generation artifacts missing")
            link = self.current_link(log_id)
            tmp_link = link + ".new"
            if os.path.lexists(tmp_link):
                os.remove(tmp_link)
            os.symlink(os.path.basename(gdir), tmp_link)
            os.replace(tmp_link, link)  # atomic symlink swap
            _fsync_dir(self.cache_dir(log_id))

            # Prune generations that are no longer published.
            kept = os.path.basename(os.readlink(link))
            for name in os.listdir(self.cache_dir(log_id)):
                if name.startswith("gen-") and name != kept:
                    self._rmtree(os.path.join(self.cache_dir(log_id), name))

            current = self.current_artifacts_bytes(log_id)
            self.save_peak(log_id, max(peak_bytes, current), current)
            entry = self.meta["logs"][str(log_id)]
            entry["state"] = STATE_FAST
            entry["peak_bytes"] = max(peak_bytes, current)
            self._save_meta()

    def discard_generation(self, log_id: int, gen: int | None):
        """Remove an unpublished generation (failed/aborted build)."""
        if gen is None:
            return
        gdir = self.gen_dir(log_id, gen)
        if os.path.isdir(gdir):
            self._rmtree(gdir)

    def mark_upgrading(self, log_id: int, cap_bytes: int):
        with self._lock:
            entry = self.meta["logs"][str(log_id)]
            entry["state"] = STATE_UPGRADING
            entry["cap_bytes"] = int(cap_bytes)
            self._save_meta()
            os.makedirs(self.cache_dir(log_id), exist_ok=True)

    def restore_published_state(self, log_id: int):
        """After an aborted build: state reflects whether a cache is published."""
        with self._lock:
            entry = self.meta["logs"][str(log_id)]
            if entry["state"] == STATE_UPGRADING:
                entry["state"] = (STATE_FAST if self.current_paths(log_id)
                                  else STATE_BASIC)
                self._save_meta()

    # ----- crash recovery --------------------------------------------------
    def _recover(self):
        """Resolve unfinished builds at startup.

        * meta says fast but `current` is missing/dangling -> back to basic;
        * meta says upgrading -> any unpublished gen-* dir is discarded, and the
          last published generation (current symlink) remains authoritative, so
          locating with the previously published markers still works;
        * a complete generation never referenced by current is an unfinished
          build and is removed; nothing is ever "adopted" without an explicit
          publish, because its markers were never committed.
        """
        for log_id in list(self.meta["logs"]):
            lid = int(log_id)
            entry = self.meta["logs"][log_id]
            state = entry.get("state")
            cdir = self.cache_dir(lid)
            published = self.current_paths(lid)
            if os.path.isdir(cdir):
                kept = None
                link = self.current_link(lid)
                if os.path.islink(link):
                    kept = os.path.basename(os.readlink(link))
                for name in os.listdir(cdir):
                    if name.startswith("gen-") and name != kept:
                        self._rmtree(os.path.join(cdir, name))
                # A dangling symlink means the target was lost: drop it.
                if os.path.islink(link) and not published:
                    os.remove(link)
            if state == STATE_UPGRADING:
                entry["state"] = STATE_FAST if published else STATE_BASIC
                entry["recovered"] = True
                self._save_meta()
            elif state == STATE_FAST and not published:
                entry["state"] = STATE_BASIC
                entry["recovered"] = True
                self._save_meta()

    # ----- helpers ---------------------------------------------------------
    @staticmethod
    def _rmtree(path: str):
        import shutil
        shutil.rmtree(path, ignore_errors=True)

    def lock(self):
        return self._lock
