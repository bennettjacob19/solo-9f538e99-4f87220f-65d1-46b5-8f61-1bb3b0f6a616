"""Standard-gzip helpers: validation, multi-member rebuild, marker index, locate.

A "multi-member" gzip file is a concatenation of independent gzip members. This is
explicitly allowed by RFC 1952 (a gzip file consists of a series of "members"), and
the system `gzip -dc` transparently decompresses the concatenation. Each member here
holds at most MEMBER_SIZE bytes of uncompressed data, so a random range can be served
by decompressing only the members overlapping it.

The fault/recovery marker index never stores any log body. It consists of:

* a fixed binary header (the two marker strings + global counters, well under
  4 KiB);
* one fixed 64-byte record per gzip member, holding only that member's
  uncompressed offset/size, compressed offset/size and marker annotations.

Hence an effective index occupies at most 4 KiB + 64 bytes per cached member.

A locate request touches the member covering the requested offset (and, only when a
marker straddles a member boundary, the following member): at most two members, i.e.
at most 128 KiB actually decompressed. A hard guard (MAX_DECOMPRESS_PER_LOCATE)
enforces the bound.
"""

from __future__ import annotations

import bisect
import struct
import zlib

GZIP_MAGIC = b"\x1f\x8b"
MEMBER_SIZE = 64 * 1024

# A locate spans at most two MEMBER_SIZE members (a straddling marker only).
MAX_DECOMPRESS_PER_LOCATE = 128 * 1024
# Legacy range reads keep their historical hard ceiling.
MAX_DECOMPRESS_PER_RANGE = 256 * 1024

GZIP_WBITS = 31  # zlib magic for raw gzip streams

# Binary index layout -------------------------------------------------------
# Header: magic(4) version(1) member_size(4) n_members(4) usize(8)
#         + fault marker(32) + recovery marker(32) = 85 bytes
# Record (64 bytes):
#   0  Q uoff   uncompressed offset of member start
#   8  Q usize  uncompressed member size
#  16  Q coff   compressed offset of member start
#  24  Q csize  compressed member size
#  32  B state_at_start (0 closed, 1 open)
#  33  I first_fault     first fault marker in the member (may be a repeat)
#  37  I first_recovery  first recovery marker in the member
#  41  I first_close     first *segment-closing* recovery, NO_MARKER if absent
#  45  I first_open_fault  first fault that *opens* a segment in the member
#  49  I last_open_fault   last fault that *opens* a segment in the member
#  53  H n_fault         number of fault markers in the member (u16)
#  55  H n_recovery      number of recovery markers in the member (u16)
#  57  B flags           bit0: member start is a line start
#  58  B cross_fault     1 if a fault starts in the previous member, ends at 0
#  59  B cross_recovery  likewise for a recovery marker
#  60-63 reserved (zero)
INDEX_MAGIC = b"GZIX"
INDEX_VERSION = 1
MARKER_MIN = 4
MARKER_MAX = 32
HEADER_SIZE = 85
RECORD_SIZE = 64
HEADER_BUDGET = 4 * 1024
NO_MARKER = 0xFFFFFFFF
STATE_CLOSED_AT_START = 0
STATE_OPEN_AT_START = 1
FLAG_START_IS_LINE_START = 1


class GzipError(ValueError):
    """Raised when input is not a valid standard gzip stream."""


class QuotaExceeded(RuntimeError):
    """New-file byte cap would be exceeded."""


class SimulatedWriteFailure(RuntimeError):
    """Fault injection: simulated write failure."""


class MarkerError(ValueError):
    """Invalid fault/recovery marker definition."""


# --------------------------------------------------------------------------
# gzip streaming
# --------------------------------------------------------------------------
def iter_decompressed(fp, buf_size: int = 65536):
    """Yield decompressed chunks from a (possibly multi-member) standard gzip.

    A single logical gzip stream may span many read() calls, and several gzip
    members may be concatenated; zlib exposes the bytes after the current
    member through ``decompressobj.unused_data``. This loop keeps those bytes
    as the seed for the next member and only treats a real end-of-file with an
    unfinished member as truncation.
    """
    d = zlib.decompressobj(GZIP_WBITS)
    fed = False
    leftover = b""
    while True:
        # Prefer bytes already pulled from the file (next member prefix), then
        # read more only when needed.
        if leftover:
            chunk = leftover
            leftover = b""
        else:
            chunk = fp.read(buf_size)
        if chunk:
            out = d.decompress(chunk)
            fed = True
            if out:
                yield out
        if d.eof:
            tail = d.flush()
            if tail:
                yield tail
            leftover = d.unused_data
            if not leftover:
                # No pending member prefix: the file must be at its end.
                more = fp.read(1)
                if not more:
                    return
                leftover = more
            d = zlib.decompressobj(GZIP_WBITS)
            fed = False
            continue
        if not chunk:
            # EOF with the current member unfinished.
            if not fed:
                raise GzipError("empty or non-gzip input")
            raise GzipError("truncated gzip stream")


def validate_gzip(path: str) -> int:
    """Validate a standard gzip file and return its total uncompressed size."""
    with open(path, "rb") as fp:
        magic = fp.read(2)
        if magic != GZIP_MAGIC:
            raise GzipError("not a gzip file (bad magic bytes)")
        fp.seek(0)
        total = 0
        for chunk in iter_decompressed(fp):
            total += len(chunk)
    return total


# --------------------------------------------------------------------------
# marker validation: 4..32 non-whitespace printable ASCII, distinct pair
# --------------------------------------------------------------------------
def validate_marker(value, field: str) -> bytes:
    if not isinstance(value, str):
        raise MarkerError(f"{field} must be a string")
    raw = value.encode("ascii", errors="strict") if value else b""
    if not (MARKER_MIN <= len(raw) <= MARKER_MAX):
        raise MarkerError(
            f"{field} must be {MARKER_MIN}..{MARKER_MAX} non-whitespace "
            "printable ASCII characters"
        )
    for b in raw:
        if b < 0x21 or b > 0x7E:  # excludes space (0x20) and all control chars
            raise MarkerError(
                f"{field} must contain only non-whitespace printable ASCII chars"
            )
    return raw


def validate_marker_pair(fault_marker: str, recovery_marker: str) -> tuple[bytes, bytes]:
    fault = validate_marker(fault_marker, "fault marker")
    recovery = validate_marker(recovery_marker, "recovery marker")
    if fault == recovery:
        raise MarkerError("fault and recovery markers must be different")
    return fault, recovery


# --------------------------------------------------------------------------
# streaming marker scanner
# --------------------------------------------------------------------------
class _MemberScan:
    """Marker facts for one fixed MEMBER_SIZE uncompressed window."""

    __slots__ = ("uoff", "usize", "state_at_start", "start_is_line_start",
                 "first_fault", "first_recovery", "first_close",
                 "first_open_fault", "last_open_fault",
                 "cross_fault", "cross_recovery",
                 "n_fault", "n_recovery", "open_at_end")

    def __init__(self, uoff: int, state_at_start: int, start_is_line_start: bool):
        self.uoff = uoff
        self.usize = 0
        self.state_at_start = state_at_start
        self.start_is_line_start = start_is_line_start
        self.first_fault = None
        self.first_recovery = None
        self.first_close = None
        self.first_open_fault = None
        self.last_open_fault = None
        self.cross_fault = False
        self.cross_recovery = False
        self.n_fault = 0
        self.n_recovery = 0
        self.open_at_end = bool(state_at_start == STATE_OPEN_AT_START)


def _scan_events(chunks, fault_marker: bytes, recovery_marker: bytes):
    """Single linear pass -> (events, lf_offsets, total).

    events: (absolute_offset, kind) with kind in {"F", "R"}. A marker counts only
    at line start and only when followed by a space, LF or EOF. Up to
    MARKER_MAX bytes are carried between chunks, so markers straddling chunk or
    gzip-member boundaries are still recognised.
    """
    longest = max(len(fault_marker), len(recovery_marker))
    events: list[tuple[int, str]] = []
    lf_offsets: list[int] = []
    carry = b""
    abs_pos = 0        # absolute offset of carry[0]
    total = 0
    line_start = True

    def match_at(buf: bytes, pos: int, allow_eof: bool):
        """Return (marker, kind) if a valid marker starts at buf[pos]."""
        for marker, kind in ((fault_marker, "F"), (recovery_marker, "R")):
            n = len(marker)
            if buf[pos:pos + n] != marker:
                continue
            if pos + n < len(buf):
                nxt = buf[pos + n]
                if nxt == 0x20 or nxt == 0x0A:
                    return marker, kind
            elif allow_eof:
                # Marker ends exactly at the buffer's end and we are at EOF.
                return marker, kind
        return None

    def consume(buf: bytes, base: int, allow_eof: bool):
        """Scan buf; return number of bytes that could be fully decided.

        On the final flush (allow_eof) every position is decidable because EOF
        itself is a legal marker terminator.
        """
        nonlocal line_start
        pos = 0
        # Away from EOF, the last `longest` bytes may be a marker prefix that
        # continues into the next buffer, so they stay undecided.
        safe = len(buf) if allow_eof else max(0, len(buf) - longest)
        while pos < safe:
            if line_start:
                hit = match_at(buf, pos, allow_eof)
                if hit is not None:
                    marker, kind = hit
                    events.append((base + pos, kind))
                    after = pos + len(marker)
                    if after < len(buf):
                        line_start = (buf[after] == 0x0A)
                    else:
                        line_start = False  # marker reached EOF/buffer end
                    pos = after
                    continue
            if buf[pos] == 0x0A:
                lf_offsets.append(base + pos)
                line_start = True
            else:
                line_start = False
            pos += 1
        return safe

    for chunk in chunks:
        total += len(chunk)
        data = carry + chunk
        base = abs_pos
        decided = consume(data, base, allow_eof=False)
        carry = data[decided:]
        abs_pos = base + decided

    # Final flush: a marker ending right at EOF is valid.
    decided = consume(carry, abs_pos, allow_eof=True)
    # Any leftover bytes cannot begin a valid marker; still record their LFs.
    for idx in range(decided, len(carry)):
        if carry[idx] == 0x0A:
            lf_offsets.append(abs_pos + idx)
    return events, lf_offsets, total


def scan_markers(chunks, fault_marker: bytes, recovery_marker: bytes):
    """Scan decompressed chunks and yield one `_MemberScan` per MEMBER_SIZE window."""
    events, lf_offsets, total = _scan_events(
        chunks, fault_marker, recovery_marker)

    n_windows = max(1, (total + MEMBER_SIZE - 1) // MEMBER_SIZE)
    # Window k (k>0) starts at a line boundary iff the byte before it is an LF.
    window_line_starts = [True]
    boundary = MEMBER_SIZE
    lf_idx = 0
    for _ in range(1, n_windows):
        while lf_idx < len(lf_offsets) and lf_offsets[lf_idx] < boundary - 1:
            lf_idx += 1
        window_line_starts.append(
            lf_idx < len(lf_offsets) and lf_offsets[lf_idx] == boundary - 1)
        boundary += MEMBER_SIZE

    window_events: list[list] = [[] for _ in range(n_windows)]
    # A marker is attributed to the window where it *starts*. A marker starting
    # near the end of window k but ending inside window k+1 is also (a) flagged
    # on window k+1 as a cross-boundary event and (b) replayed there at relative
    # offset 0, so the state at k+1's start reflects the marker's effect.
    lengths = {"F": len(fault_marker), "R": len(recovery_marker)}
    cross_fault = [False] * n_windows
    cross_recovery = [False] * n_windows
    for abs_offset, kind in events:
        k = abs_offset // MEMBER_SIZE
        window_events[k].append((abs_offset - k * MEMBER_SIZE, kind))
        end = abs_offset + lengths[kind]
        k_end = (end - 1) // MEMBER_SIZE
        if k_end > k and k_end < n_windows:
            if kind == "F":
                cross_fault[k_end] = True
            else:
                cross_recovery[k_end] = True
            # Replay at the start of the window where the marker finishes.
            window_events[k_end].append((0, kind))
    for ev in window_events:
        ev.sort()

    open_segment = False
    for k in range(n_windows):
        scan = _MemberScan(
            k * MEMBER_SIZE,
            STATE_OPEN_AT_START if open_segment else STATE_CLOSED_AT_START,
            window_line_starts[k],
        )
        scan.usize = min(MEMBER_SIZE, total - k * MEMBER_SIZE)
        scan.cross_fault = cross_fault[k]
        scan.cross_recovery = cross_recovery[k]
        for rel, kind in window_events[k]:
            if kind == "F":
                scan.n_fault += 1
                if scan.first_fault is None:
                    scan.first_fault = rel
                if not open_segment:
                    open_segment = True
                    if scan.first_open_fault is None:
                        scan.first_open_fault = rel
                    scan.last_open_fault = rel
            else:
                scan.n_recovery += 1
                if scan.first_recovery is None:
                    scan.first_recovery = rel
                if open_segment:  # first recovery closes the open segment
                    open_segment = False
                    if scan.first_close is None:
                        scan.first_close = rel
        scan.open_at_end = open_segment
        yield scan


# --------------------------------------------------------------------------
# binary index serialization (no body text, fixed 64 B/record)
# --------------------------------------------------------------------------
def build_index_bytes(members_scans, compressed_members, uncompressed_size: int,
                      fault_marker: bytes, recovery_marker: bytes) -> bytes:
    n = len(compressed_members)
    if len(members_scans) != n:
        raise GzipError("internal: member count mismatch while building index")
    out = bytearray()
    out += struct.pack("<4sBIIQ", INDEX_MAGIC, INDEX_VERSION,
                       MEMBER_SIZE, n, uncompressed_size)
    out += fault_marker.ljust(MARKER_MAX, b"\x00")
    out += recovery_marker.ljust(MARKER_MAX, b"\x00")
    if len(out) != HEADER_SIZE:
        raise GzipError("internal: bad header size")

    for scan, cm in zip(members_scans, compressed_members):
        rec = bytearray(RECORD_SIZE)
        struct.pack_into("<QQQQ", rec, 0,
                         scan.uoff, scan.usize, cm["coff"], cm["csize"])
        rec[32] = scan.state_at_start
        struct.pack_into(
            "<III", rec, 33,
            NO_MARKER if scan.first_fault is None else scan.first_fault,
            NO_MARKER if scan.first_recovery is None else scan.first_recovery,
            NO_MARKER if scan.first_close is None else scan.first_close,
        )
        struct.pack_into(
            "<II", rec, 45,
            NO_MARKER if scan.first_open_fault is None
            else scan.first_open_fault,
            NO_MARKER if scan.last_open_fault is None
            else scan.last_open_fault,
        )
        struct.pack_into("<HH", rec, 53, scan.n_fault, scan.n_recovery)
        rec[57] = FLAG_START_IS_LINE_START if scan.start_is_line_start else 0
        rec[58] = 1 if scan.cross_fault else 0
        rec[59] = 1 if scan.cross_recovery else 0
        out += rec
    return bytes(out)


def parse_index(blob: bytes) -> dict:
    if len(blob) < HEADER_SIZE + RECORD_SIZE:
        raise GzipError("index is too small to be valid")
    magic, version, member_size, n_members, usize = struct.unpack_from(
        "<4sBIIQ", blob, 0)
    if magic != INDEX_MAGIC:
        raise GzipError("index has bad magic")
    if version != INDEX_VERSION:
        raise GzipError(f"unsupported index version {version}")
    # Header layout: magic(4) version(1) member_size(4) n_members(4) usize(8)
    # = 21 bytes, then fault marker(32) at 21, recovery marker(32) at 53.
    fault = blob[21:21 + MARKER_MAX].rstrip(b"\x00")
    recovery = blob[53:53 + MARKER_MAX].rstrip(b"\x00")
    if len(blob) != HEADER_SIZE + n_members * RECORD_SIZE:
        raise GzipError("index size does not match its member table")
    members = []
    off = HEADER_SIZE
    for _ in range(n_members):
        rec = blob[off:off + RECORD_SIZE]
        uoff, usize_m, coff, csize = struct.unpack_from("<QQQQ", rec, 0)
        first_fault, first_recovery, first_close = struct.unpack_from(
            "<III", rec, 33)
        first_open_fault, last_open_fault = struct.unpack_from("<II", rec, 45)
        n_fault, n_recovery = struct.unpack_from("<HH", rec, 53)
        members.append({
            "uoff": uoff,
            "usize": usize_m,
            "coff": coff,
            "csize": csize,
            "state_at_start": rec[32],
            "first_fault": None if first_fault == NO_MARKER else first_fault,
            "first_recovery": (None if first_recovery == NO_MARKER
                               else first_recovery),
            "first_close": None if first_close == NO_MARKER else first_close,
            "first_open_fault": (None if first_open_fault == NO_MARKER
                                 else first_open_fault),
            "last_open_fault": (None if last_open_fault == NO_MARKER
                                else last_open_fault),
            "cross_fault": bool(rec[58]),
            "cross_recovery": bool(rec[59]),
            "n_fault": n_fault,
            "n_recovery": n_recovery,
            "start_is_line_start": bool(rec[57] & FLAG_START_IS_LINE_START),
        })
        off += RECORD_SIZE
    return {
        "version": version,
        "member_size": member_size,
        "uncompressed_size": usize,
        "fault_marker": fault,
        "recovery_marker": recovery,
        "members": members,
    }


def read_index(path: str) -> dict:
    with open(path, "rb") as fp:
        return parse_index(fp.read())


def index_size_limit(n_members: int) -> int:
    """Contractual maximum: 4 KiB header budget + 64 B per cached member."""
    return HEADER_BUDGET + RECORD_SIZE * n_members


def index_actual_size(n_members: int) -> int:
    return HEADER_SIZE + RECORD_SIZE * n_members


# --------------------------------------------------------------------------
# multi-member rebuild
# --------------------------------------------------------------------------
def rebuild_multimember(src_path: str, write, member_size: int = MEMBER_SIZE):
    """Decompress src gzip and re-emit it as concatenated <=member_size members.

    `write(bytes)` receives every compressed output byte so callers can enforce
    byte caps and measure peaks. Returns (compressed_members, uncompressed_size);
    each entry is {"uoff", "usize", "coff", "csize"}.
    """
    members = []
    coff = 0
    uoff = 0
    total = 0
    member_used = 0
    member_start_written = 0
    cobj = zlib.compressobj(6, zlib.DEFLATED, GZIP_WBITS)

    def close_member():
        nonlocal coff, uoff, cobj, member_used, member_start_written
        tail = cobj.flush()
        if tail:
            write(tail)
        csize = account["bytes"] - member_start_written
        # Always append a record (incl. the zero-byte final member of an empty log).
        members.append({
            "uoff": uoff,
            "usize": member_used,
            "coff": coff,
            "csize": csize,
        })
        coff += csize
        uoff += member_used
        cobj = zlib.compressobj(6, zlib.DEFLATED, GZIP_WBITS)
        member_used = 0
        member_start_written = account["bytes"]

    account = {"bytes": 0}
    raw_write = write

    def gzip_write(data):
        raw_write(data)
        account["bytes"] += len(data)

    write = gzip_write

    with open(src_path, "rb") as src:
        pending = b""
        for chunk in iter_decompressed(src):
            total += len(chunk)
            pending += chunk
            while pending:
                room = member_size - member_used
                take = pending[:room]
                pending = pending[room:]
                if take:
                    out = cobj.compress(take)
                    if out:
                        write(out)
                    member_used += len(take)
                if member_used == member_size:
                    close_member()
        close_member()  # final (possibly empty) member

    return members, total


def build_marker_index(gzip_path: str, fault_marker: bytes,
                       recovery_marker: bytes, compressed_members):
    """Scan an already-built multi-member gzip and produce its binary index."""
    with open(gzip_path, "rb") as fp:
        scans = list(scan_markers(
            iter_decompressed(fp), fault_marker, recovery_marker))
    total = sum(s.usize for s in scans)
    blob = build_index_bytes(scans, compressed_members, total,
                             fault_marker, recovery_marker)
    if len(blob) > index_size_limit(len(compressed_members)):
        raise QuotaExceeded(
            f"index of {len(blob)} B exceeds the limit "
            f"{index_size_limit(len(compressed_members))} "
            "(4 KiB + 64 B/member)")
    return blob


# --------------------------------------------------------------------------
# range reads
# --------------------------------------------------------------------------
def _inflate_member(fp, m: dict) -> bytes:
    fp.seek(m["coff"])
    raw = fp.read(m["csize"])
    if len(raw) != m["csize"]:
        raise GzipError("compressed member is shorter than indexed size")
    d = zlib.decompressobj(GZIP_WBITS)
    data = d.decompress(raw) + d.flush()
    if len(data) != m["usize"]:
        raise GzipError("member size does not match index")
    return data


def read_range_fast(gzip_path: str, index: dict, start: int, length: int):
    """Read [start, start+length) from a multi-member gzip using its index."""
    size = index["uncompressed_size"]
    if start < 0 or start >= size:
        raise ValueError("start out of range")
    end = min(start + length, size)
    members = index["members"]
    offsets = [m["uoff"] for m in members]
    i = bisect.bisect_right(offsets, start) - 1
    if i < 0:
        raise GzipError("index does not cover requested offset")

    out = []
    decompressed = 0
    cursor = start
    with open(gzip_path, "rb") as fp:
        while cursor < end:
            if i >= len(members):
                raise GzipError("index ends before requested range")
            m = members[i]
            data = _inflate_member(fp, m)
            decompressed += len(data)
            if decompressed > MAX_DECOMPRESS_PER_RANGE:
                raise RuntimeError(
                    f"range read decompressed {decompressed} bytes, "
                    f"limit is {MAX_DECOMPRESS_PER_RANGE}"
                )
            local_start = cursor - m["uoff"]
            local_end = min(end, m["uoff"] + len(data)) - m["uoff"]
            out.append(data[local_start:local_end])
            cursor = m["uoff"] + len(data)
            i += 1
    return b"".join(out), decompressed


def read_range_basic(gzip_path: str, start: int, length: int):
    """Slow path used before (and during) a cache build: full decompression."""
    chunks = []
    decompressed = 0
    with open(gzip_path, "rb") as fp:
        for chunk in iter_decompressed(fp):
            chunks.append(chunk)
            decompressed += len(chunk)
    return b"".join(chunks)[start:start + length], decompressed


# --------------------------------------------------------------------------
# fault-segment locate
# --------------------------------------------------------------------------
def scan_member_events(gzip_path: str, index: dict, member_index: int,
                       prefetched: dict[int, bytes] | None = None):
    """Return marker events that *start* in member member_index.

    `prefetched` maps member index -> already inflated bytes; when it contains
    the member (and optionally member i+1) no inflation happens here. Otherwise
    the needed members are inflated and counted in the returned decompressed
    total, which therefore never exceeds two MEMBER_SIZE members.

    Markers starting in i-1 are excluded (callers seed them from the explicit
    cross-boundary annotations).
    """
    members = index["members"]
    fault = index["fault_marker"]
    recovery = index["recovery_marker"]
    longest = max(len(fault), len(recovery))
    m = members[member_index]
    events: list[tuple[int, str]] = []
    prefetched = prefetched or {}
    decompressed = 0
    own_fp = None
    if member_index in prefetched:
        data = prefetched[member_index]
    else:
        own_fp = open(gzip_path, "rb")
        data = _inflate_member(own_fp, m)
        decompressed += len(data)
    n = len(data)

    def get_next():
        if member_index + 1 in prefetched:
            return prefetched[member_index + 1], False
        if own_fp is None:
            fp2 = open(gzip_path, "rb")
            nb = _inflate_member(fp2, members[member_index + 1])
            fp2.close()
            return nb, True
        nb = _inflate_member(own_fp, members[member_index + 1])
        return nb, True

    nxt_bytes = b""
    nxt_loaded = False

    def load_next():
        nonlocal nxt_bytes, nxt_loaded, decompressed
        if not nxt_loaded:
            nxt_loaded = True
            if member_index + 1 < len(members):
                nxt_bytes, counted = get_next()
                if counted:
                    decompressed += len(nxt_bytes)
        return nxt_bytes

    # A marker can only start within the last `longest` bytes and straddle
    # the edge; positions before that always have the full marker in `data`.
    safe_limit = max(0, n - longest)
    pos = 0
    line_start = bool(m["start_is_line_start"])

    def try_here(p: int):
        """Validate a marker starting at p (may read into the next member)."""
        for marker, kind in ((fault, "F"), (recovery, "R")):
            ln = len(marker)
            avail = data[p:p + ln]
            if p + ln <= n:
                if avail != marker:
                    continue
                if p + ln < n:
                    if data[p + ln] not in (0x20, 0x0A):
                        continue
                else:
                    nb = load_next()
                    if nb and nb[0] not in (0x20, 0x0A):
                        continue
                return marker, kind, ln
            # Only a prefix is inside this member: splice the next one.
            if not avail or not marker.startswith(avail):
                continue
            nb = load_next()
            joined = avail + nb
            if joined[:ln] != marker:
                continue
            if ln == len(joined):
                pass  # EOF right after the marker
            elif joined[ln] not in (0x20, 0x0A):
                continue
            return marker, kind, ln
        return None

    # Fully-decidable region.
    while pos < safe_limit:
        if line_start:
            hit = try_here(pos)
            if hit is not None:
                marker, kind, ln = hit
                events.append((m["uoff"] + pos, kind))
                pos += ln
                line_start = False
                continue
        line_start = (data[pos] == 0x0A)
        pos += 1

    # Tail region: a marker here may straddle into the next member.
    while pos < n:
        if line_start:
            hit = try_here(pos)
            if hit is not None:
                marker, kind, ln = hit
                events.append((m["uoff"] + pos, kind))
                pos = min(n, pos + ln)
                line_start = False
                continue
        line_start = (data[pos] == 0x0A)
        pos += 1

    if own_fp is not None:
        own_fp.close()
    if decompressed > MAX_DECOMPRESS_PER_LOCATE:
        raise RuntimeError(
            f"locate decompressed {decompressed} bytes, limit is "
            f"{MAX_DECOMPRESS_PER_LOCATE}")
    return events, decompressed


def _open_segment_start(members: list[dict], i: int) -> int:
    """Absolute start offset of the segment open at the start of member i.

    Walk back through the chain of members that are themselves open at their
    start until reaching the member where the segment actually opened. Within
    that member, `last_open_fault` is the opening fault of the segment that is
    still open (any earlier segment in the same member already closed).
    """
    j = i
    while j > 0 and members[j]["state_at_start"] == STATE_OPEN_AT_START:
        j -= 1
    anchor = members[j]
    rel = anchor["last_open_fault"]
    if rel is None:
        rel = anchor["first_open_fault"]
    if rel is None:
        raise GzipError("corrupt index: missing opening fault annotation")
    return anchor["uoff"] + rel


def _member_events_with_seed(gzip_path: str, index: dict, member_index: int,
                             decompressed: list[int],
                             prefetched: dict[int, bytes]):
    """Return the full ordered marker event list for one member.

    A marker that starts in the previous member and ends at this member's offset
    0 is attributed to the previous member, so it is seeded here from the explicit
    cross-boundary annotations. Pre-inflated bytes are reused so no member is ever
    inflated twice for one locate.
    """
    members = index["members"]
    events, dec = scan_member_events(
        gzip_path, index, member_index, prefetched=prefetched)
    decompressed[0] += dec
    m = members[member_index]
    if m["cross_fault"]:
        events.append((m["uoff"], "F"))
    if m["cross_recovery"]:
        events.append((m["uoff"], "R"))
    events.sort()
    return events


def _inflate_two(gzip_path: str, index: dict, i: int):
    """Inflate members i and i+1 exactly once each. Returns (bytes_map, total)."""
    members = index["members"]
    out = {}
    total = 0
    with open(gzip_path, "rb") as fp:
        for k in (i, i + 1):
            if 0 <= k < len(members):
                data = _inflate_member(fp, members[k])
                out[k] = data
                total += len(data)
    return out, total


def locate_segment(gzip_path: str, index: dict, offset: int) -> dict:
    """Locate the fault segment covering `offset`, else the next later segment.

    Segment semantics:
      * a fault marker opens a segment; repeated faults before the first recovery
        stay inside that same segment;
      * the first recovery closes it. Start offset included, recovery offset
        excluded;
      * a segment never closed is reported as unrecovered.

    At most the member covering `offset` and the following member are inflated
    (two members => at most 128 KiB decompressed). Members i and i+1 events decide
    coverage and same/next-member answers; table annotations locate any segment
    starting beyond i+1 without further decompression.

    Returns segment bounds plus resolution ("covering"/"next"/"none"), the bytes
    actually decompressed and index stats.
    """
    size = index["uncompressed_size"]
    if offset < 0 or offset >= size:
        raise ValueError("offset out of range")
    members = index["members"]
    offsets = [m["uoff"] for m in members]
    i = bisect.bisect_right(offsets, offset) - 1
    if i < 0:
        raise GzipError("index does not cover requested offset")
    member = members[i]

    # Inflate the two relevant members once each, then scan both reusing the
    # same bytes: total decompression is at most 2 * MEMBER_SIZE.
    prefetched, total_inflated = _inflate_two(gzip_path, index, i)
    decompressed = [0]
    events_i = _member_events_with_seed(
        gzip_path, index, i, decompressed, prefetched)
    events_j = []
    if i + 1 < len(members):
        events_j = _member_events_with_seed(
            gzip_path, index, i + 1, decompressed, prefetched)
    if total_inflated > MAX_DECOMPRESS_PER_LOCATE or \
            decompressed[0] > MAX_DECOMPRESS_PER_LOCATE:
        raise RuntimeError(
            f"locate decompressed {total_inflated} bytes, limit is "
            f"{MAX_DECOMPRESS_PER_LOCATE}")

    # Replay members i and i+1, seeded with the state at member i's first byte.
    cur_start = None
    if member["state_at_start"] == STATE_OPEN_AT_START:
        cur_start = _open_segment_start(members, i)
    segments: list[tuple[int, int | None]] = []
    for abs_off, kind in events_i + events_j:
        if kind == "F":
            if cur_start is None:
                cur_start = abs_off
        else:
            if cur_start is not None:
                segments.append((cur_start, abs_off))
                cur_start = None
    open_end = cur_start  # still open after member i+1

    # 1) covering segment (start included, recovery offset excluded).
    result = None
    for start, end in segments:
        if start <= offset < end:
            result = {"start": start, "end": end, "resolved": "covering",
                      "recovered": True}
            break
    if result is None and open_end is not None and open_end <= offset:
        result = {"start": open_end, "end": None,
                  "resolved": "covering", "recovered": False}

    # 2) next segment starting after the offset inside members i / i+1.
    if result is None:
        later = [(s, e) for s, e in segments if s > offset]
        if open_end is not None and open_end > offset:
            later.append((open_end, None))
        if later:
            s, e = min(later, key=lambda t: t[0])
            result = {"start": s, "end": e, "resolved": "next",
                      "recovered": e is not None}

    # 3) segments starting beyond member i+1: table annotations only.
    if result is None:
        nxt = None
        for k in range(i + 2, len(members)):
            cand = members[k]
            if cand["first_open_fault"] is not None:
                nxt = cand
                break
        if nxt is not None:
            start = nxt["uoff"] + nxt["first_open_fault"]
            close_rel = (nxt["first_close"] if nxt["first_close"] is not None
                         else nxt["first_recovery"])
            end = (nxt["uoff"] + close_rel
                   if close_rel is not None else None)
            result = {"start": start, "end": end, "resolved": "next",
                      "recovered": end is not None}
        else:
            result = {"start": None, "end": None, "resolved": "none",
                      "recovered": False}

    result["decompressed_bytes"] = total_inflated
    result["index_bytes_limit"] = index_size_limit(len(members))
    result["index_actual_bytes"] = index_actual_size(len(members))
    result["offset"] = offset
    return result
