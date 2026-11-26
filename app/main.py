"""Flask web app: gzip log archive with marker-based fault-segment locating.

Endpoints
  GET  /                                   UI
  POST /upload                             upload a standard gzip -> log number
  GET  /logs/<id>/download                 whole original gzip by log number
  GET  /logs/<id>/content                  full decompressed body (convenience)
  GET  /logs/<id>/range?start=&length=     raw bytes of the decompressed log
  POST /logs/<id>/upgrade                  build the cache (cap, optional faults)
  POST /logs/<id>/markers                  register fault/recovery markers
  POST /logs/<id>/locate                   locate the segment for an offset
  GET  /logs/<id>/status                   JSON status incl. markers and footprint
  GET  /healthz                            health check

Reads and locates work in every state. While a cache build or a marker change is in
flight they keep using the previously published generation; nothing switches until
the atomic generation symlink swap at commit time.
"""

from __future__ import annotations

import os
import threading

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    render_template,
    request,
    send_file,
)

from .gzcodec import (
    MAX_DECOMPRESS_PER_LOCATE,
    MAX_DECOMPRESS_PER_RANGE,
    GzipError,
    QuotaExceeded,
    SimulatedWriteFailure,
    index_actual_size,
    index_size_limit,
    locate_segment,
    read_index,
    read_range_basic,
    read_range_fast,
)
from .storage import Store, STATE_FAST, STATE_UPGRADING
from .upgrade import (
    UpgradeError,
    run_marker_change,
    run_upgrade,
)

MAX_RANGE_LENGTH = 64 * 1024


def create_app(data_dir: str | None = None) -> Flask:
    app = Flask(__name__)
    data_dir = data_dir or os.environ.get("DATA_DIR", "/data")
    store = Store(data_dir)
    # Per-log transaction serialization; reads/locates never block on it.
    tx_locks: dict[int, threading.Lock] = {}
    locks_guard = threading.Lock()

    def get_lock(log_id: int) -> threading.Lock:
        with locks_guard:
            return tx_locks.setdefault(log_id, threading.Lock())

    def entry_or_404(log_id: int) -> dict:
        entry = store.get(log_id)
        if entry is None:
            abort(404, description=f"log {log_id} not found")
        return entry

    def published(log_id: int):
        """Return (gzip_path, index_dict) for the published generation, or None."""
        paths = store.current_paths(log_id)
        if paths is None:
            return None
        gzip_path, index_path = paths
        try:
            return gzip_path, read_index(index_path)
        except (GzipError, FileNotFoundError, OSError):
            return None

    # ----- pages -----------------------------------------------------------
    @app.get("/")
    def index():
        logs = []
        for log in store.list_logs():
            peak = store.load_peak(log["id"])
            log["peak_bytes"] = max(log.get("peak_bytes", 0), peak["peak_bytes"])
            log["current_artifact_bytes"] = peak["current_bytes"]
            pub = published(log["id"])
            if pub is not None:
                idx = pub[1]
                log["fault_marker"] = idx["fault_marker"].decode("ascii") \
                    if idx["fault_marker"] else None
                log["recovery_marker"] = idx["recovery_marker"].decode("ascii") \
                    if idx["recovery_marker"] else None
                log["index_actual_bytes"] = index_actual_size(len(idx["members"]))
                log["index_limit_bytes"] = index_size_limit(len(idx["members"]))
            else:
                log["fault_marker"] = None
                log["recovery_marker"] = None
            logs.append(log)
        return render_template(
            "index.html",
            logs=logs,
            max_range=MAX_RANGE_LENGTH,
            max_decompress=MAX_DECOMPRESS_PER_LOCATE,
        )

    @app.post("/upload")
    def upload():
        f = request.files.get("file")
        if f is None or not f.filename:
            abort(400, description="missing upload file")
        try:
            entry = store.add_upload(f.filename, f.stream)
        except GzipError as exc:
            abort(400, description=f"invalid gzip: {exc}")
        return jsonify(entry), 201

    @app.get("/logs/<int:log_id>/download")
    def download(log_id: int):
        entry = entry_or_404(log_id)
        return send_file(
            store.original_path(log_id),
            mimetype="application/gzip",
            as_attachment=True,
            download_name=entry["filename"],
        )

    @app.get("/logs/<int:log_id>/content")
    def content(log_id: int):
        entry = entry_or_404(log_id)
        data, decompressed = read_range_basic(
            store.original_path(log_id), 0, entry["uncompressed_size"])
        return Response(
            data,
            headers={
                "X-Decompressed-Bytes": str(decompressed),
                "X-Read-Mode": "basic",
            },
            content_type="application/octet-stream",
        )

    @app.get("/logs/<int:log_id>/range")
    def range_read(log_id: int):
        entry = entry_or_404(log_id)
        try:
            start = int(request.args.get("start", ""))
            length = int(request.args.get("length", ""))
        except (TypeError, ValueError):
            abort(400, description="start and length must be integers")
        if start < 0 or length <= 0:
            abort(400, description="start >= 0 and length > 0 required")
        if length > MAX_RANGE_LENGTH:
            abort(400,
                  description=f"length exceeds maximum of {MAX_RANGE_LENGTH} B")
        if start >= entry["uncompressed_size"]:
            abort(416, description="start is beyond end of log")

        # Use the published cache only when both artifacts resolve. During an
        # in-flight transaction `current` still points at the old generation.
        pub = published(log_id)
        if entry["state"] == STATE_FAST and pub is not None:
            gzip_path, index = pub
            try:
                data, decompressed = read_range_fast(
                    gzip_path, index, start, length)
                mode = "fast"
            except (GzipError, FileNotFoundError, RuntimeError):
                data, decompressed = read_range_basic(
                    store.original_path(log_id), start, length)
                mode = "basic-fallback"
        else:
            data, decompressed = read_range_basic(
                store.original_path(log_id), start, length)
            mode = "basic"

        return Response(
            data,
            headers={
                "X-Read-Mode": mode,
                "X-Start": str(start),
                "X-Length": str(len(data)),
                "X-Decompressed-Bytes": str(decompressed),
                "X-Max-Decompress-Limit": str(MAX_DECOMPRESS_PER_RANGE),
                "Cache-Control": "no-store",
            },
            content_type="application/octet-stream",
        )

    # ----- cache build -----------------------------------------------------
    @app.post("/logs/<int:log_id>/upgrade")
    def upgrade(log_id: int):
        entry_or_404(log_id)
        payload = request.get_json(silent=True) or request.form
        try:
            cap_bytes = int(payload.get("cap_bytes", ""))
        except (TypeError, ValueError):
            abort(400, description="cap_bytes must be an integer")
        if cap_bytes <= 0:
            abort(400, description="cap_bytes must be positive")
        fault = _extract_fault(payload)

        # A cache build always registers the marker pair in the same pass.
        from .gzcodec import validate_marker_pair
        try:
            markers = validate_marker_pair(
                payload.get("fault_marker", ""),
                payload.get("recovery_marker", ""))
        except Exception as exc:  # MarkerError
            abort(400, description=str(exc))

        lock = get_lock(log_id)
        if not lock.acquire(blocking=False):
            abort(409, description="a cache transaction is already running")
        try:
            result = run_upgrade(store, log_id, cap_bytes,
                                 fault=fault or None, markers=markers)
            return jsonify(result)
        except QuotaExceeded as exc:
            return _tx_error(507, "cap_exceeded", exc, log_id)
        except SimulatedWriteFailure as exc:
            return _tx_error(500, "simulated_write_failure", exc, log_id)
        except UpgradeError as exc:
            abort(400, description=str(exc))
        finally:
            lock.release()

    # ----- marker registration --------------------------------------------
    @app.post("/logs/<int:log_id>/markers")
    def markers(log_id: int):
        entry_or_404(log_id)
        payload = request.get_json(silent=True) or request.form
        fault_marker = payload.get("fault_marker", "")
        recovery_marker = payload.get("recovery_marker", "")
        try:
            cap_bytes = int(payload.get("cap_bytes",
                                        store.get(log_id).get("cap_bytes") or 0))
        except (TypeError, ValueError):
            abort(400, description="cap_bytes must be an integer")
        if cap_bytes <= 0:
            abort(400, description="cap_bytes must be positive")
        fault = _extract_fault(payload)

        lock = get_lock(log_id)
        if not lock.acquire(blocking=False):
            abort(409, description="a cache transaction is already running")
        try:
            result = run_marker_change(
                store, log_id, cap_bytes,
                fault_marker, recovery_marker, fault=fault or None)
            return jsonify(result)
        except QuotaExceeded as exc:
            return _tx_error(507, "cap_exceeded", exc, log_id)
        except SimulatedWriteFailure as exc:
            return _tx_error(500, "simulated_write_failure", exc, log_id)
        except UpgradeError as exc:
            abort(400, description=str(exc))
        finally:
            lock.release()

    # ----- locate ----------------------------------------------------------
    @app.post("/logs/<int:log_id>/locate")
    def locate(log_id: int):
        entry = entry_or_404(log_id)
        payload = request.get_json(silent=True) or request.form
        try:
            offset = int(payload.get("offset", ""))
        except (TypeError, ValueError):
            abort(400, description="offset must be an integer")
        if offset < 0:
            abort(400, description="offset must be >= 0")
        if offset >= entry["uncompressed_size"]:
            abort(416, description="offset is beyond end of log")

        pub = published(log_id)
        if pub is None:
            abort(409, description="cache is not enabled; build it and register "
                                   "markers before locating")
        gzip_path, index = pub
        if not index["fault_marker"] or not index["recovery_marker"]:
            abort(409, description="no markers published for this log yet")

        # Even while an upgrading transaction is in flight, `current` still points
        # at the last published generation, so locating works and stays bounded.
        try:
            result = locate_segment(gzip_path, index, offset)
        except ValueError as exc:
            abort(400, description=str(exc))
        except RuntimeError as exc:  # decompression guard tripped
            abort(500, description=str(exc))

        result["state"] = store.get(log_id)["state"]
        result["upgrading"] = result["state"] == STATE_UPGRADING
        result["fault_marker"] = index["fault_marker"].decode("ascii")
        result["recovery_marker"] = index["recovery_marker"].decode("ascii")
        response = jsonify(result)
        response.headers.update({
            "X-Decompressed-Bytes": str(result["decompressed_bytes"]),
            "X-Max-Decompress-Limit": str(MAX_DECOMPRESS_PER_LOCATE),
            "X-Index-Bytes": str(result["index_actual_bytes"]),
            "X-Index-Limit-Bytes": str(result["index_bytes_limit"]),
            "Cache-Control": "no-store",
        })
        return response

    @app.get("/logs/<int:log_id>/status")
    def status(log_id: int):
        entry = entry_or_404(log_id)
        info = dict(entry)
        peak = store.load_peak(log_id)
        info["peak_bytes"] = max(entry.get("peak_bytes", 0), peak["peak_bytes"])
        info["current_artifact_bytes"] = store.current_artifacts_bytes(log_id)
        info["original_gzip_bytes"] = os.path.getsize(
            store.original_path(log_id))
        pub = published(log_id)
        if pub is not None:
            idx = pub[1]
            info["fault_marker"] = idx["fault_marker"].decode("ascii") \
                if idx["fault_marker"] else None
            info["recovery_marker"] = idx["recovery_marker"].decode("ascii") \
                if idx["recovery_marker"] else None
            info["n_members"] = len(idx["members"])
            info["index_actual_bytes"] = index_actual_size(len(idx["members"]))
            info["index_limit_bytes"] = index_size_limit(len(idx["members"]))
        else:
            info["fault_marker"] = None
            info["recovery_marker"] = None
        return jsonify(info)

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    # ----- helpers / errors ------------------------------------------------
    def _extract_fault(payload):
        fault = {}
        for key in ("fail_after_bytes", "crash_after_bytes"):
            raw = payload.get(key)
            if raw not in (None, ""):
                try:
                    fault[key] = int(raw)
                except (TypeError, ValueError):
                    abort(400, description=f"{key} must be an integer")
        return fault

    def _tx_error(code, error, exc, log_id):
        return jsonify({
            "error": error,
            "message": str(exc),
            "state": store.get(log_id)["state"],
        }), code

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(409)
    @app.errorhandler(416)
    @app.errorhandler(500)
    def json_errors(err):
        return jsonify({"error": err.name, "message": err.description}), err.code

    app.config["STORE"] = store
    return app


def main():
    app = create_app()
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, threaded=True)


if __name__ == "__main__":
    main()
