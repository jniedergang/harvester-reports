"""Host data of a support bundle: the supportconfig archive, OEM files and kernel logs of each node.

Everything is read in memory and read-only: a supportconfig archive (.txz) is streamed with
tarfile, nothing is ever extracted to disk, member names that are absolute or contain ".." are
refused, and sizes are capped (a nested node zip, an archive, a member, a kernel log). Only the
files the host rules need are kept, and only their needed sections are parsed (lazily, by their
`# <command or file>` header). Secrets of the node configuration (harvester.config, tokens) are
never read: OEM files are reduced to their name and the categories of what they configure.
"""
import bisect
import collections
import calendar
import datetime
import io
import lzma
import os
import re
import stat
import tarfile
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from harvester_reports.errors import make_error

# supportconfig files the host rules read; every other member of the archive is skipped unread
WANTED = ("basic-environment.txt", "hardware.txt", "memory.txt", "fs-diskio.txt", "fs-iscsi.txt",
          "fs-smartmon.txt", "systemd.txt", "etc.txt", "basic-health-check.txt", "modules.txt", "rpm.txt",
          # 0.13.0: `ip -d link` / `ip link` of a full supportconfig (link MACs and masters). The
          # supportconfig of a Harvester support bundle has no network.txt (checked on four real bundles
          # from 1.7 to 1.9): the links then come from the OEM install config and the ifname pins.
          "network.txt")
# supportconfig files read as a stream of byte blocks and never kept: the system journal
# (messages.txt, 200 000 lines) and boot.txt (dmesg, then the journal of the boot: 2.4 GB seen)
STREAMED = ("messages.txt", "boot.txt")
BOOT_SCAN_MAX = 16 * 1024 * 1024  # boot.txt is scanned for NIC firmware lines up to this many bytes
MAX_NODE_ZIP = 1024 * 1024 * 1024  # a node zip read from inside a zipped bundle
MAX_ARCHIVE = 512 * 1024 * 1024  # a compressed supportconfig archive
MAX_MEMBER = 96 * 1024 * 1024  # one kept supportconfig file, uncompressed
MAX_DECOMPRESSED = 32 * 1024 ** 3  # all members of one archive, uncompressed (a real boot.txt reaches 2.3 GB)
MAX_MEMBERS = 20000
MAX_KERNEL_LOG = 512 * 1024 * 1024  # each kernel.log* file
MAX_SMALL = 1024 * 1024  # an OEM or configuration file
# nodes read in parallel (lzma and zlib release the GIL; each worker holds one archive and its kept
# files); HARVESTER_REPORTS_NODE_WORKERS overrides it
WORKERS = 3
HEADER_RE = re.compile(r"^#==\[ [^\]]* \]=*#\s*$")
SCC_RE = re.compile(r"(^|/)scc_supportconfig_[^/]*\.(txz|tar\.xz)$")
KERNEL_LOG_RE = re.compile(r"(^|/)logs/kernel\.log(\.\d+)?$")
# 0.13.0: containerd and kubelet logs, scanned for EROFS errors and virt-launcher pod sandboxes only
RUNTIME_LOG_RE = re.compile(r"(^|/)logs/(containerd|kubelet)\.log$")
OEM_RE = re.compile(r"(^|/)configs/oem/([^/]+\.ya?ml)$")
RESERVED_RE = re.compile(r"(^|/)configs/etc/rancher/rke2/config\.yaml\.d/[^/]*reserved[^/]*\.ya?ml$")
RELEASE_RE = re.compile(r"(^|/)configs/etc/harvester-release\.yaml$")
# 0.13.0: the GRUB environment block of the OEM partition (third_party_kernel_args), and the install
# config (only the management interface names and MACs are read from it, never anything else)
GRUBENV_RE = re.compile(r"(^|/)configs/oem/grubenv$")
HARVESTER_CONFIG_RE = re.compile(r"(^|/)configs/oem/harvester\.config$")
NODE_PARTS = ("scc", "configs", "logs")
# OEM files are classified by keywords; their content is never kept
OEM_CATEGORIES = (("multipath", ("multipath",)), ("udev", ("udev", "rules.d")), ("iscsi", ("iscsi",)),
                  ("nvme", ("nvme",)), ("kernel-args", ("grub", "cmdline", "kernel_args", "kernelargs")),
                  ("sysctl", ("sysctl",)))
OEM_IGNORED = ("99_settings.yaml", "99_settings.yaml.bak")
KUBELET_RESERVED = ("system-reserved", "kube-reserved", "eviction-hard", "eviction-soft")


class UnsafeArchive(Exception):
    """An archive member with an absolute path or a .. component, or above a size cap."""


def safe_name(name: str) -> bool:
    if not name or name.startswith("/") or name.startswith("\\") or re.match(r"^[A-Za-z]:", name):
        return False
    return ".." not in re.split(r"[\\/]+", name)


# --- supportconfig ---------------------------------------------------------------------------

class SupportConfig:
    """The kept files of one supportconfig archive; sections are indexed on first use."""

    def __init__(self, files: Dict[str, str]):
        self.files = files
        self.problems: List[Tuple[str, str]] = []  # (error code, message) of a partial read
        self.streamed: Dict[str, dict] = {}  # results of the streamed members' parsers
        self._index: Dict[str, Dict[str, str]] = {}

    def sections(self, name: str) -> Dict[str, str]:
        """{header line without "# ": body} of one file, the first body when a header repeats."""
        if name not in self._index:
            out: Dict[str, str] = {}
            text = self.files.get(name)
            if text:
                lines = text.split("\n")
                i = 0
                while i < len(lines):
                    if HEADER_RE.match(lines[i]) and i + 1 < len(lines) and lines[i + 1].startswith("# "):
                        head = lines[i + 1][2:].strip()
                        j = i + 2
                        while j < len(lines) and not HEADER_RE.match(lines[j]):
                            j += 1
                        out.setdefault(head, "\n".join(lines[i + 2:j]))
                        i = j
                    else:
                        i += 1
            self._index[name] = out
        return self._index[name]

    def section(self, name: str, head: str, prefix: bool = False) -> Optional[str]:
        secs = self.sections(name)
        if not prefix:
            return secs.get(head)
        return next((body for h, body in secs.items() if h.startswith(head)), None)


class _XzStream:
    """Sequential reader over a compressed archive held in memory: read(n) returns bytes, skip(n)
    discards them without keeping them (a supportconfig boot.txt can expand to gigabytes)."""

    CHUNK = 4 * 1024 * 1024

    def __init__(self, data: bytes, budget: int = MAX_DECOMPRESSED):
        self.data, self.pos, self.buf = memoryview(data), 0, b""
        self.dec = lzma.LZMADecompressor()
        self.budget, self.total = budget, 0

    def _more(self) -> bytes:
        if self.dec.eof:
            return b""
        if self.dec.needs_input:
            if self.pos >= len(self.data):
                raise EOFError("compressed stream ended early")
            chunk, self.pos = self.data[self.pos:self.pos + self.CHUNK], self.pos + self.CHUNK
            out = self.dec.decompress(chunk, max_length=self.CHUNK)
        else:
            out = self.dec.decompress(b"", max_length=self.CHUNK)
        self.total += len(out)
        if self.total > self.budget:
            raise _Budget("supportconfig archive decompressed above %d MiB, the rest not read"
                          % (self.budget // 1048576))
        return out

    def read(self, n: int) -> bytes:
        parts, have = [self.buf], len(self.buf)
        while have < n:
            more = self._more()
            if not more and self.dec.eof:
                break
            parts.append(more)
            have += len(more)
        data = b"".join(parts)
        self.buf = data[n:]
        return data[:n]

    def skip(self, n: int) -> None:
        if len(self.buf) >= n:
            self.buf = self.buf[n:]
            return
        n -= len(self.buf)
        self.buf = b""
        while n > 0:
            more = self._more()
            if not more and self.dec.eof:
                raise EOFError("archive member truncated")
            if len(more) > n:
                self.buf = more[n:]
                return
            n -= len(more)


def _padded(size: int) -> int:
    return (size + 511) // 512 * 512


def _pax_records(data: bytes) -> Dict[str, str]:
    """Records of a pax extended header ("<length> <key>=<value>\n", the length counting the whole
    record, so a value may hold "=" or newlines)."""
    out, pos = {}, 0
    while pos < len(data) and data[pos:pos + 1] not in (b"\0", b""):
        space = data.find(b" ", pos, pos + 20)
        if space < 0 or not data[pos:space].isdigit():
            raise UnsafeArchive("unreadable supportconfig archive: malformed pax header")
        length = int(data[pos:space])
        rec = data[space + 1:pos + length]
        if length <= space - pos or pos + length > len(data) or not rec.endswith(b"\n") or b"=" not in rec:
            raise UnsafeArchive("unreadable supportconfig archive: malformed pax header")
        key, _, value = rec[:-1].partition(b"=")
        out[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
        pos += length
    return out


class _Budget(Exception):
    """A resource limit reached while reading an archive: what was read so far is kept."""


def read_supportconfig(data: bytes, wanted: Iterable[str] = WANTED, max_member: Optional[int] = None,
                       max_members: Optional[int] = None, max_total: Optional[int] = None,
                       streamed: Optional[Dict[str, Callable]] = None) -> SupportConfig:
    """Stream a supportconfig .txz held in memory; keep only the wanted files (by base name). The
    tar headers are walked directly (tarfile's own stream mode is several times slower on the
    gigabytes of a large boot.txt, which is skipped unread). GNU long name / long link and pax
    headers (path, size) are applied to the next member. An unsafe member name or an unreadable
    stream refuses the archive (UnsafeArchive); a resource limit (a kept file above max_member, more
    than max_members members, more than max_total decompressed bytes) keeps what was read and is
    recorded in SupportConfig.problems as (error code, message). streamed: {base name: parser}, a
    parser taking an iterator of byte blocks of that member (it may stop early, the rest is skipped)
    and returning a dict, kept in SupportConfig.streamed; the member itself is never held."""
    if len(data) > MAX_ARCHIVE:
        raise UnsafeArchive("supportconfig archive above %d MiB" % (MAX_ARCHIVE // 1048576))
    wanted = set(wanted)
    max_member = MAX_MEMBER if max_member is None else max_member
    max_members = MAX_MEMBERS if max_members is None else max_members
    files: Dict[str, str] = {}
    problems: List[Tuple[str, str]] = []
    stream = _XzStream(data, MAX_DECOMPRESSED if max_total is None else max_total)
    pending: Dict[str, str] = {}  # extended header values for the next member
    results: Dict[str, dict] = {}
    streamed = streamed or {}
    try:
        for count in range(max_members + 1):
            header = stream.read(512)
            if len(header) < 512 or header == b"\0" * 512:
                break
            if count >= max_members:
                raise _Budget("supportconfig archive with more than %d members, the rest not read" % max_members)
            info = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
            if info.size < 0:
                raise UnsafeArchive("unreadable supportconfig archive: negative member size")
            if info.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE):
                if info.size > 65536:
                    raise UnsafeArchive("supportconfig archive with an oversized extended header")
                raw = stream.read(_padded(info.size))[:info.size]
                if info.type == tarfile.GNUTYPE_LONGNAME:
                    pending["path"] = raw.split(b"\0", 1)[0].decode("utf-8", "replace")
                elif info.type == tarfile.XHDTYPE:
                    pending.update(_pax_records(raw))
                continue  # a long link name is not needed: only regular files are kept
            if info.type == tarfile.XGLTYPE:
                stream.skip(_padded(info.size))
                continue
            name, size = pending.get("path") or info.name, info.size
            if "size" in pending:
                if not pending["size"].isdigit():
                    raise UnsafeArchive("unreadable supportconfig archive: invalid pax size %r" % pending["size"][:20])
                size = int(pending["size"])
            pending = {}
            if not safe_name(name):
                raise UnsafeArchive("unsafe member name in supportconfig archive: %r" % name[:120])
            base = name.rstrip("/").rsplit("/", 1)[-1]
            # data follows regular files and unknown types only (as tarfile reads them)
            if not (info.isreg() or info.type not in tarfile.SUPPORTED_TYPES):
                size = 0
            if info.isreg() and base in streamed and base not in results:
                read, stream_errors = [0], []

                def blocks(left=size):
                    while left > 0:
                        try:
                            block = stream.read(min(KERNEL_CHUNK, left))
                            if not block:
                                raise EOFError("archive member truncated")
                        except Exception as exc:  # the archive itself: never hidden as a parser failure
                            stream_errors.append(exc)
                            raise
                        left -= len(block)
                        read[0] += len(block)
                        yield block
                try:
                    results[base] = streamed[base](blocks())
                except Exception as exc:
                    if stream_errors:
                        raise stream_errors[0]
                    # a parser bug or an unexpected layout loses this member only, not the archive
                    problems.append(("host_files_unreadable", "%s parser failed: %s" % (base, _exc_text(exc))))
                stream.skip(_padded(size) - read[0])
                continue
            if info.isreg() and base in wanted and base not in files:
                if size > max_member:
                    problems.append(("host_files_too_large", "supportconfig member %s above the %d byte limit, skipped"
                                     % (base, max_member)))
                    stream.skip(_padded(size))
                    continue
                files[base] = stream.read(_padded(size))[:size].decode("utf-8", "replace")
            else:
                stream.skip(_padded(size))
    except _Budget as exc:
        problems.append(("host_files_too_large", str(exc)))
    except (tarfile.TarError, EOFError, lzma.LZMAError, ValueError) as exc:
        raise UnsafeArchive("unreadable supportconfig archive: %s" % (str(exc) or type(exc).__name__))
    sc = SupportConfig(files)
    sc.problems = problems
    sc.streamed = results
    return sc


def _exc_text(exc: BaseException) -> str:
    return "%s: %s" % (type(exc).__name__, str(exc)[:200]) if str(exc) else type(exc).__name__


def _kv(text: str, sep: str = ":") -> Dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        if sep in line:
            k, _, v = line.partition(sep)
            out.setdefault(k.strip(), v.strip())
    return out


def _cpu_list_count(spec: str) -> int:
    n = 0
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, _, b = part.partition("-")
            if a.isdigit() and b.isdigit():
                n += int(b) - int(a) + 1
        elif part.isdigit():
            n += 1
    return n


def _int(value) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_lscpu(text: str) -> dict:
    kv = _kv(text)
    out = {}
    if kv.get("Model name"):
        out["cpu_model"] = kv["Model name"]
    for key, field in (("CPU(s)", "threads"), ("Socket(s)", "sockets"), ("Core(s) per socket", "cores_per_socket"),
                       ("Thread(s) per core", "threads_per_core"), ("NUMA node(s)", "numa_nodes")):
        if _int(kv.get(key)) is not None:
            out[field] = _int(kv[key])
    if kv.get("Flags"):
        out["cpu_flags"] = sorted(set(kv["Flags"].split()))
    per_node = []
    for k, v in kv.items():
        m = re.match(r"NUMA node(\d+) CPU\(s\)$", k)
        if m:
            per_node.append((int(m.group(1)), _cpu_list_count(v)))
    if per_node:
        out["numa_cpus"] = [n for _, n in sorted(per_node)]
    return out


def parse_meminfo(text: str) -> dict:
    kv = _kv(text)

    def kib(key):
        v = kv.get(key, "").split()
        return int(v[0]) if v and v[0].isdigit() else None

    out = {}
    if kib("MemTotal") is not None:
        out["meminfo_total_gib"] = round(kib("MemTotal") / 1048576, 2)
    if kib("SwapTotal") is not None:
        out["swap_total_gib"] = round(kib("SwapTotal") / 1048576, 2)
    for key, field in (("HugePages_Total", "hugepages_total"), ("HugePages_Free", "hugepages_free")):
        if _int(kv.get(key)) is not None:
            out[field] = _int(kv[key])
    if kib("Hugepagesize") is not None:
        out["hugepage_size_kib"] = kib("Hugepagesize")
    return out


def selected(text: Optional[str]) -> Optional[str]:
    """The bracketed choice of a sysfs selector ("always [madvise] never" -> madvise)."""
    m = re.search(r"\[([^\]]+)\]", text or "")
    return m.group(1) if m else None


SYSCTL_KEPT = ("vm.swappiness", "vm.overcommit_memory", "vm.overcommit_ratio", "vm.min_free_kbytes",
               "vm.dirty_ratio", "vm.dirty_background_ratio", "vm.zone_reclaim_mode", "vm.nr_hugepages",
               "kernel.numa_balancing")


def parse_sysctl(text: str) -> Dict[str, str]:
    kv = _kv(text, "=")
    return {k: kv[k] for k in SYSCTL_KEPT if k in kv}


WORD_RE = re.compile(r"\S+")


def _columns(header: str):
    return [(m.group(0), m.start(), m.end()) for m in re.finditer(r"\S+", header)]


def parse_lsblk(text: str) -> Tuple[List[dict], Dict[str, int]]:
    """Top-level disks (not loop devices) and a count of schedulers of device-mapper devices,
    from `lsblk -i -o NAME,KNAME,...,MODEL,SIZE,...,ROTA,SCHED,...` (fixed-width columns: each word
    goes to the header it overlaps, so a model name with spaces stays in one cell)."""
    lines = [l for l in (text or "").splitlines() if l.strip()]
    if not lines or "NAME" not in lines[0]:
        return [], {}
    cols = _columns(lines[0])
    starts = [c[1] for c in cols]
    disks, dm = [], {}
    for line in lines[1:]:
        cells = {}
        for m in WORD_RE.finditer(line):
            s, e = m.start(), m.end()
            # headers are sorted and disjoint: only those starting before e and ending after s overlap
            best, overlap = None, 0
            j = bisect.bisect_left(starts, e) - 1
            while j >= 0 and cols[j][2] > s:
                ov = min(e, cols[j][2]) - max(s, cols[j][1])
                if ov >= overlap:  # ties go to the leftmost header
                    best, overlap = cols[j][0], ov
                j -= 1
            if best is None:  # no overlap: the nearest header on the left
                j = bisect.bisect_right(starts, s) - 1
                best = cols[max(j, 0)][0]
            cells.setdefault(best, []).append(m.group(0))
        cell = {k: " ".join(v) for k, v in cells.items()}
        name, kname = cell.get("NAME", ""), cell.get("KNAME", "")
        top = not re.match(r"^[|`\s-]", line)
        sched = cell.get("SCHED", "")
        if kname.startswith("dm-"):
            if sched:
                dm[sched] = dm.get(sched, 0) + 1
            continue
        if not top or name.startswith("loop") or name.startswith("zram") or name.startswith("sr"):
            continue
        rota = cell.get("ROTA")
        disks.append({"name": name, "model": cell.get("MODEL", ""), "size": cell.get("SIZE", ""),
                      "rotational": None if rota not in ("0", "1") else rota == "1", "scheduler": sched,
                      "smart": ""})
    return disks, dm


SMART_OK = ("PASSED", "OK")


def group_disks(disks: List[dict], names: int = 5) -> List[dict]:
    """One entry per (model, rotational, scheduler): a SAN shows one disk per path and LUN,
    hundreds of them. The SMART result kept is the worst one stated in the group."""
    groups: Dict[tuple, dict] = {}
    for d in disks:
        g = groups.setdefault((d["model"], d["rotational"], d["scheduler"]), {
            "model": d["model"], "rotational": d["rotational"], "scheduler": d["scheduler"], "count": 0,
            "names": [], "size": d["size"], "smart": ""})
        g["count"] += 1
        if len(g["names"]) < names:
            g["names"].append(d["name"])
        if d.get("smart") and (not g["smart"] or g["smart"] in SMART_OK):
            g["smart"] = d["smart"]
    return list(groups.values())


def parse_smart(sc: SupportConfig) -> Dict[str, str]:
    """{device: PASSED / OK / FAILED... } for each smartctl output that states a health result."""
    out = {}
    for head, body in sc.sections("fs-smartmon.txt").items():
        m = re.match(r"\S*smartctl --all (/dev/\S+)", head)
        if not m:
            continue
        h = re.search(r"(?:SMART overall-health self-assessment test result|SMART Health Status):\s*(\S+)", body)
        if h:
            out[m.group(1).rsplit("/", 1)[-1]] = h.group(1).rstrip(".")
    return out


SESSION_RE = re.compile(r"^\S+:\s*\[(\d+)\]\s+(\S+?)(?:,\S+)?\s+(iqn\.\S+|eui\.\S+|naa\.\S+)")
NODE_RE = re.compile(r"^\s*(\S+?:\d+)(?:,\S+)?\s+(iqn\.\S+|eui\.\S+|naa\.\S+)\s*$")
# Longhorn v1's own per-volume iSCSI target (engine frontend): one local session per volume
# attached on the node, never shared between hosts, so it carries nothing about storage-array
# path redundancy (HOST-ISCSI-PATHS) and is dropped before the per-target comparison.
LONGHORN_IQN_PREFIX = "iqn.2019-10.io.longhorn:"


def parse_iscsi(sc: SupportConfig) -> dict:
    out = {}
    init = sc.section("fs-iscsi.txt", "/etc/iscsi/initiatorname.iscsi")
    if init is not None:
        m = re.search(r"^\s*InitiatorName\s*=\s*(\S+)", init, re.M)
        out["iscsi_initiator"] = m.group(1) if m else ""
    sessions = sc.section("fs-iscsi.txt", "/sbin/iscsiadm -m session")
    if sessions is not None:
        per_target, numbers, matched = {}, set(), False
        for line in sessions.splitlines():
            m = SESSION_RE.match(line)
            if m:
                matched = True
                target = m.group(3)
                if not target.startswith(LONGHORN_IQN_PREFIX):
                    per_target[target] = per_target.get(target, 0) + 1
            for n in re.findall(r"/sys/class/iscsi_session/session(\d+)/", line):
                numbers.add(n)
        if matched:
            out["iscsi_sessions"] = per_target
        elif numbers:
            # iscsiadm could not read the sessions (permission denied in the supportconfig
            # container) but named them in its errors: the total is known, not the targets
            out["iscsi_session_count"] = len(numbers)
        elif "No active sessions" in sessions:
            out["iscsi_sessions"] = {}
    nodes = sc.section("fs-iscsi.txt", "/sbin/iscsiadm -m node")
    if nodes is not None:
        per_target = {}
        for line in nodes.splitlines():
            m = NODE_RE.match(line)
            if m and not m.group(2).startswith(LONGHORN_IQN_PREFIX):
                per_target[m.group(2)] = per_target.get(m.group(2), 0) + 1
        out["iscsi_node_paths"] = per_target
    conf = sc.section("fs-iscsi.txt", "/etc/iscsi/iscsid.conf") or sc.section("etc.txt", "/etc/iscsi/iscsid.conf")
    if conf is not None:
        timeouts = {}
        for line in conf.splitlines():
            m = re.match(r"^\s*(node\.session\.timeo\.replacement_timeout|node\.conn\[0\]\.timeo\.noop_out_interval|"
                         r"node\.conn\[0\]\.timeo\.noop_out_timeout|node\.session\.err_timeo\.\w+)\s*=\s*(\S+)", line)
            if m:
                timeouts[m.group(1)] = m.group(2)
        out["iscsi_timeouts"] = timeouts
    return out


def _strip(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return " ".join(value.split())


def parse_multipath(text: str) -> dict:
    """defaults and device stanzas of a multipath.conf: {"defaults": {...}, "devices": [{...}]}."""
    out = {"defaults": {}, "devices": [], "blacklist_exceptions": []}
    stack: List[str] = []
    current: Optional[dict] = None
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.endswith("{"):
            name = line[:-1].strip()
            stack.append(name)
            if name == "device" and stack[:1] == ["devices"]:
                current = {}
            elif name == "device" and stack[:1] == ["blacklist_exceptions"]:
                current = {"_exception": "1"}
            continue
        if line == "}":
            if stack and stack[-1] == "device" and current is not None:
                if current.pop("_exception", None):
                    out["blacklist_exceptions"].append(current)
                else:
                    out["devices"].append(current)
                current = None
            if stack:
                stack.pop()
            continue
        key, _, value = line.partition(" ")
        if not value:
            key, _, value = line.partition("\t")
        if current is not None:
            current[key] = _strip(value)
        elif stack == ["defaults"]:
            out["defaults"][key] = _strip(value)
    return out


def merge_multipath(confs: List[Tuple[str, str]]) -> dict:
    """The configuration multipathd uses: multipath.conf, then the drop-ins of /etc/multipath/conf.d
    in name order, a later file overriding defaults and the device section of the same vendor and
    product key by key. confs: (path, text) in that order; "files" lists the paths merged."""
    out = {"defaults": {}, "devices": [], "blacklist_exceptions": [], "files": []}
    for path, text in confs:
        mp = parse_multipath(text)
        out["files"].append(path)
        out["defaults"].update(mp["defaults"])
        out["blacklist_exceptions"].extend(mp["blacklist_exceptions"])
        for dev in mp["devices"]:
            key = (dev.get("vendor"), dev.get("product"))
            same = next((d for d in out["devices"] if (d.get("vendor"), d.get("product")) == key), None)
            if same is None:
                out["devices"].append(dict(dev))
            else:
                same.update(dev)
    return out


def _multipath_confs(sc: SupportConfig) -> List[Tuple[str, str]]:
    def found(body):
        return body is not None and "File not found" not in body[:200]
    main = sc.section("etc.txt", "/etc/multipath.conf")
    confs = [("/etc/multipath.conf", main)] if found(main) else []
    drop = sorted((head.rsplit("/", 1)[-1], head, body) for head, body in sc.sections("etc.txt").items()
                  if head.startswith("/etc/multipath/conf.d/") and head.endswith(".conf") and found(body))
    return confs + [(head, body) for _, head, body in drop]


def parse_timedatectl(text: str) -> dict:
    kv = _kv(text)
    out = {}
    sync = kv.get("System clock synchronized") or kv.get("NTP synchronized")
    if sync in ("yes", "no"):
        out["ntp_synchronized"] = sync == "yes"
    if kv.get("NTP service"):
        out["ntp_service"] = kv["NTP service"]
    return out


IDLE_STATE_RE = re.compile(r"^([A-Za-z][\w-]*)\s*(\(DISABLED\))?\s*:\s*$")
DISABLED_RE = re.compile(r"^Disabled:\s*(yes|no|1|0)\b", re.I)
PSTATE_DRIVERS = ("intel_pstate", "amd-pstate-epp", "amd_pstate_epp")  # powersave is their normal mode


def parse_cpupower(freq: Optional[str], idle: Optional[str]) -> dict:
    """Governor and driver of `cpupower frequency-info`, enabled idle states of the first CPU of
    `cpupower idle-info`. A disabled state is marked on its line ("C6 (DISABLED) :"), or by a
    "Disabled: yes" line after it in other outputs; supportconfig often has neither (command not
    found in its container)."""
    out = {}
    if freq and "not found" not in freq.lower():
        m = re.search(r'governor "([^"]+)"', freq) or re.search(r"governor:\s*(\S+)", freq)
        if m:
            out["governor"] = m.group(1)
        m = re.search(r"^\s*driver:\s*(\S+)", freq, re.M)
        if m:
            out["cpufreq_driver"] = m.group(1)
    if idle and "not found" not in idle.lower():
        enabled: Dict[str, bool] = {}
        current, cpus = None, 0
        for line in idle.splitlines():
            text = line.strip()
            if text.startswith("analyzing CPU"):
                cpus += 1
                if cpus > 1:
                    break
                continue
            m = IDLE_STATE_RE.match(text)
            if m:
                current = m.group(1)
                enabled[current] = not m.group(2)
                continue
            m = DISABLED_RE.match(text)
            if m and current:
                enabled[current] = m.group(1).lower() in ("no", "0")
        if enabled:
            out["cstates"] = [name for name, on in enabled.items() if on]
    return out


def parse_basic_environment(sc: SupportConfig) -> dict:
    out = {}
    rel = sc.section("basic-environment.txt", "/etc/harvester-release.yaml")
    if rel:
        m = re.search(r"^harvester:\s*['\"]?([^'\"\s]+)", rel, re.M)
        if m:
            out["harvester_version"] = m.group(1)
    return out


def parse_supportconfig(sc: SupportConfig) -> dict:
    """Host facts from one supportconfig; a missing section leaves its facts out (rules say na). Each
    part is parsed on its own: one that fails (an unexpected layout) is recorded in sc.problems and
    leaves its facts out, the others are kept."""
    out: dict = {"sections": {}}

    def note(key, present):
        out["sections"][key] = bool(present)

    def guarded(label, key, part):
        try:
            part()
        except Exception as exc:
            sc.problems.append(("host_files_unreadable", "%s parser failed: %s" % (label, _exc_text(exc))))
            if key:
                note(key, False)

    def cpu():
        lscpu = sc.section("hardware.txt", "/bin/lscpu") or sc.section("hardware.txt", "lscpu", prefix=True)
        note("lscpu", lscpu)
        if lscpu:
            out.update(parse_lscpu(lscpu))

    def cmdline():
        text = sc.section("hardware.txt", "/proc/cmdline")
        note("cmdline", text is not None)
        if text is not None:
            out["cmdline"] = text.strip().splitlines()[0].strip() if text.strip() else ""

    def cpupower():
        out.update(parse_cpupower(sc.section("hardware.txt", "cpupower frequency-info"),
                                  sc.section("hardware.txt", "cpupower idle-info")))
        note("cpupower", "governor" in out or "cstates" in out)

    def memory():
        meminfo = sc.section("memory.txt", "/proc/meminfo")
        note("meminfo", meminfo)
        if meminfo:
            out.update(parse_meminfo(meminfo))

    def thp():
        text = sc.section("memory.txt", "/sys/kernel/mm/transparent_hugepage/enabled")
        note("thp", text is not None)
        if selected(text):
            out["thp"] = selected(text)

    def sysctl():
        text = sc.section("memory.txt", "/sbin/sysctl -a", prefix=True)
        note("sysctl", text)
        if text:
            out["sysctl"] = parse_sysctl(text)

    def disks():
        lsblk = sc.section("fs-diskio.txt", "/bin/lsblk", prefix=True)
        note("lsblk", lsblk)
        if lsblk:
            found, dm = parse_lsblk(lsblk)
            smart = parse_smart(sc)
            for d in found:
                d["smart"] = smart.get(d["name"], "")
            out["dm_schedulers"], out["disks"] = dm, group_disks(found)

    def iscsi():
        note("iscsi", "fs-iscsi.txt" in sc.files)
        if "fs-iscsi.txt" in sc.files:
            out.update(parse_iscsi(sc))

    def multipath():
        note("etc", "etc.txt" in sc.files)
        if "etc.txt" in sc.files:
            confs = _multipath_confs(sc)
            out["multipath"] = merge_multipath(confs) if confs else None

    def timedatectl():
        td = sc.section("systemd.txt", "/bin/timedatectl", prefix=True)
        note("timedatectl", td)
        if td:
            out.update(parse_timedatectl(td))

    def filesystems():
        if "basic-health-check.txt" in sc.files or "fs-diskio.txt" in sc.files:
            df_t = (sc.section("basic-health-check.txt", "/bin/df -hT", prefix=True)
                    or sc.section("fs-diskio.txt", "/bin/df -Th", prefix=True))
            df_i = sc.section("basic-health-check.txt", "/bin/df -i", prefix=True)
            found = host_filesystems(df_t, df_i)
            note("df", found is not None)
            if found is not None:
                out["filesystems"] = found

    def processes():
        stuck = parse_stuck_processes(sc)
        note("processes", stuck is not None)
        if stuck is not None:
            out["stuck_processes"] = stuck

    def smart_details():
        smart = parse_smart_details(sc)
        if smart is not None:
            out.update(smart)

    def uptime():
        head, text = command_section(sc, "basic-health-check.txt", "uptime")
        found = parse_uptime(text or "")
        note("uptime", found)
        if found:
            out.update(found)

    def mpstat():
        head, text = command_section(sc, "basic-health-check.txt", "mpstat -P ALL")
        found = parse_mpstat(text or "", head or "")
        note("mpstat", found)
        if found:
            out["cpu_snapshot"] = found

    def iostat():
        head, text = command_section(sc, "fs-diskio.txt", "iostat -x")
        found = parse_iostat(text or "", head or "")
        note("iostat", found)
        if found:
            out["disk_io_snapshot"] = found

    def tainted():
        text = next((body for head, body in sc.sections("basic-health-check.txt").items()
                     if head.split() and head.split()[-1] == "/proc/sys/kernel/tainted"), None)
        value = parse_tainted(text or "")
        note("tainted", value is not None)
        if value is not None:
            out["kernel_tainted"] = value
            out["kernel_taint_flags"] = [letter for letter, _ in decode_taint(value)]

    def vulnerabilities():
        _, text = command_section(sc, "basic-health-check.txt", "grep -H . /sys/devices/system/cpu/vulnerabilities")
        found = parse_vulnerabilities(text or "")
        note("vulnerabilities", found)
        if found:
            out["cpu_vulnerabilities"] = found

    def kernel_modules():
        found = parse_modules(sc)
        note("modules", found)
        if found:
            out.update(found)

    def packages():
        found = parse_rpm(sc)
        note("rpm", found)
        if found:
            out.update(found)

    for label, key, part in (("lscpu", "lscpu", cpu), ("cmdline", "cmdline", cmdline), ("cpupower", "cpupower", cpupower),
                             ("meminfo", "meminfo", memory), ("transparent hugepages", "thp", thp),
                             ("sysctl", "sysctl", sysctl), ("lsblk", "lsblk", disks), ("iSCSI", "iscsi", iscsi),
                             ("multipath", "etc", multipath), ("timedatectl", "timedatectl", timedatectl),
                             ("harvester release", None, lambda: out.update(parse_basic_environment(sc))),
                             ("df", "df", filesystems), ("processes", "processes", processes),
                             ("SMART details", None, smart_details), ("uptime", "uptime", uptime),
                             ("mpstat", "mpstat", mpstat), ("iostat", "iostat", iostat), ("tainted", "tainted", tainted),
                             ("CPU vulnerabilities", "vulnerabilities", vulnerabilities),
                             ("modinfo", "modules", kernel_modules), ("rpm", "rpm", packages),
                             ("0.13.0 host data", None, lambda: out.update(parse_host_extras(sc)))):
        guarded(label, key, part)
    journal = sc.streamed.get("messages.txt")
    note("journal", journal is not None)
    if journal:
        out.update(journal)
    if sc.streamed.get("boot.txt"):
        out.update(sc.streamed["boot.txt"])
    return out


# --- kernel log ------------------------------------------------------------------------------

MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                       "Dec"), 1)}
SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d)")
# an ISO time with its UTC offset when written (journalctl short-iso: +01:00, older systemd +0100)
ISO_TS = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?")
# kind -> substrings that mark one event line. Lines are counted per substring with bytes.count
# (a bundle can hold hundreds of MB of kernel log, over a million matching lines on a node with
# stale multipath devices): "mce" counts every hardware error line, "mce_uncorrected" the
# uncorrected ones among them.
EVENTS = (
    ("mce_uncorrected", (b"ncorrected error", b"Processor context corrupt")),
    ("mce", (b"[Hardware Error]",)),
    ("hung_task", (b"blocked for more than",)),
    ("soft_lockup", (b"soft lockup",)),
    ("hard_lockup", (b"hard LOCKUP",)),
    ("rcu_stall", (b"detected stall",)),
    ("oom_kill", (b"Out of memory: Killed process",)),
    ("cgroup_oom_kill", (b"Memory cgroup out of memory: Killed process",)),
    ("beyond_end", (b"beyond end of device",)),
    ("io_error", (b"I/O error", b"critical medium error")),
    ("clocksource_unstable", (b"Marking clocksource",)),
    # 0.13.0: a filesystem the kernel turned read-only (ext4 remount, btrfs forced read-only, XFS
    # shutdown) after a storage error; the device is kept as named (a partition, not its disk)
    ("fs_readonly", (b"Remounting filesystem read-only", b"forced readonly", b"Shutting down filesystem")),
)
# 0.12.0 event timeline: per host and kind, the time of each event is kept, at most EVENT_TIMES_MAX
# (the most recent), besides the counts. Kernel error kinds of the timeline (the host rule's
# KERNEL_ERROR_KINDS: hardware errors, lockups, hung tasks, RCU stalls and OOM kills).
EVENT_TIMES_MAX = 500
TIMED_KERNEL_KINDS = ("mce_uncorrected", "mce", "hard_lockup", "soft_lockup", "hung_task", "rcu_stall", "oom_kill",
                      "cgroup_oom_kill")
CLOCKSOURCE_RE = re.compile(r"clocksource: Switched to clocksource (\S+)")
SWITCHED = b"Switched to clocksource"
KERNEL_CHUNK = 8 * 1024 * 1024
MAX_LINE = 1024 * 1024  # a run without newline longer than this is cut: the carried buffer stays bounded
# Device named by an "io_error" or "beyond_end" line: after "on dev "/", dev " (Buffer I/O error,
# blk_update_request) or inside brackets (sd_io_error "[sdX] ... access beyond end of device"). A
# line whose device the kernel did not name (JBD2, EXT4-fs superblock messages) is still counted
# in kernel_events, just not attributed to a device.
DEVICE_EVENT_RE = {
    "io_error": re.compile(rb"(?:on dev(?:ice)? |, dev )([A-Za-z][\w-]*)[,:]"),
    "beyond_end": re.compile(rb"\[([A-Za-z][\w-]*)\][^\n]*beyond end of device"),
    "fs_readonly": re.compile(rb"(?:EXT4-fs|XFS|BTRFS)[^(\n]{0,40}\((?:device )?([A-Za-z][\w.:-]*)\)[^\n]*"
                              rb"(?:Remounting filesystem read-only|forced readonly|Shutting down filesystem)"),
}
RAW_DEVICE_KINDS = ("fs_readonly",)  # devices kept as named, not reduced to their disk, with their last
                                     # time ("device_last")
# 0.13.0: the OOM killer's summary line of each kill ("oom-kill:constraint=CONSTRAINT_MEMCG,...,
# task_memcg=/kubepods.slice/.../kubepods-burstable-pod<uid>.slice/...,task=qemu-system-x86,pid=..."):
# the constraint (memcg: a cgroup hit its own limit; none: the host ran out of memory), the pod uid
# of the killed task's cgroup and the task name. The most recent OOM_KILLS_MAX kills of other tasks
# and, in a list of their own, the most recent OOM_KILLS_MAX kills of a VM's qemu are kept per host: a
# monitoring agent killed every few minutes must not evict the rare qemu kills (VM-QEMU-OOM). qemu kills
# beyond their cap are counted (kernel_qemu_oom_dropped) so the rule knows its view is partial.
OOM_KILL_NEEDLE = b"oom-kill:constraint="
OOM_QEMU_NEEDLE = b",task=qemu-system"
OOM_KILLS_MAX = 200
OOM_CONSTRAINT_RE = re.compile(r"oom-kill:constraint=CONSTRAINT_(\w+)")
OOM_POD_RE = re.compile(r"task_memcg=[^,]*?pod([0-9a-f]{8}[_-][0-9a-f]{4}[_-][0-9a-f]{4}[_-][0-9a-f]{4}[_-][0-9a-f]{12})")
OOM_TASK_RE = re.compile(r",task=([^,]+),pid=(\d+)")
MAX_KERNEL_DEVICES = 2000  # distinct devices kept per event kind (a SAN incident can span hundreds
                           # of LUNs), against a pathological log
PARTITION_RE = re.compile(r"^([A-Za-z]+)\d+$")
NVME_PARTITION_RE = re.compile(r"^(nvme\d+n\d+)p\d+$")


def _base_disk(name: str) -> str:
    """The top-level block device of a kernel log device token (sda1 -> sda, nvme0n1p1 -> nvme0n1);
    dm-N, loopN, zramN and srN are not partitioned and are returned unchanged."""
    if name.startswith(("dm-", "loop", "zram", "sr")):
        return name
    m = NVME_PARTITION_RE.match(name)
    if m:
        return m.group(1)
    m = PARTITION_RE.match(name)
    return m.group(1) if m else name


def _utc(day: str, clock: str, offset: Optional[str]) -> str:
    """ISO UTC time of a local date and time with its UTC offset (none or Z: already UTC)."""
    off = (offset or "").replace(":", "")
    if not off or off == "Z" or off[1:] == "0000":
        return "%sT%sZ" % (day, clock)
    delta = datetime.timedelta(hours=int(off[1:3]), minutes=int(off[3:5]))
    try:
        local = datetime.datetime.strptime(day + clock, "%Y-%m-%d%H:%M:%S")
    except ValueError:
        return "%sT%sZ" % (day, clock)
    return (local - delta if off[0] == "+" else local + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stamp(line: str, year: int) -> Optional[str]:
    m = ISO_TS.match(line)
    if m:
        return _utc(m.group(1), m.group(2), m.group(3))
    m = SYSLOG_TS.match(line)
    if m and m.group(1) in MONTHS:
        return "%04d-%02d-%02dT%sZ" % (year, MONTHS[m.group(1)], int(m.group(2)), m.group(3))
    return None


def _chunks(source) -> Iterable[Tuple[bytes, int]]:
    """(block, end) pairs from an iterable of str or bytes pieces (lines or blocks): block[:end] holds
    whole lines (end is not copied out). The part after the last newline is carried to the next block;
    when it is longer than MAX_LINE it is cut there instead, so the carried buffer never grows."""
    carry, pending, size = b"", [], 0

    def flush(block, final=False):
        cut = block.rfind(b"\n") + 1
        if final or len(block) - cut > MAX_LINE:
            return block if block.endswith(b"\n") else block + b"\n", len(block) + (not block.endswith(b"\n")), b""
        return block, cut, block[cut:]
    for piece in source:
        if isinstance(piece, str):
            piece = piece.encode("utf-8", "replace")
        pending.append(piece)
        size += len(piece)
        if size >= KERNEL_CHUNK:
            if carry:
                pending.insert(0, carry)
            block, end, carry = flush(b"".join(pending) if len(pending) > 1 else pending[0])
            pending, size = [], 0
            if end:
                yield block, end
    if carry:
        pending.insert(0, carry)
    if pending:
        block, end, _ = flush(b"".join(pending), final=True)
        if end:
            yield block, end


def _line_at(block: bytes, i: int) -> str:
    return block[block.rfind(b"\n", 0, i) + 1:block.find(b"\n", i)].decode("utf-8", "replace")


def _first_lines(block: bytes, end: int, n: int = 20) -> Iterable[bytes]:
    start = 0
    for _ in range(n):
        if start >= end:
            return
        stop = block.find(b"\n", start, end)
        stop = end if stop < 0 else stop
        yield block[start:stop]
        start = stop + 1


def _last_line(block: bytes, end: int, blank: int = 64) -> bytes:
    """The last non-empty line of block[:end] (which ends with a newline), looking back over at most
    `blank` empty lines; b"" when there is none."""
    stop = end - 1
    for _ in range(blank):
        start = block.rfind(b"\n", 0, stop) + 1
        if stop > start:
            return block[start:stop]
        if start == 0:
            return b""
        stop = start - 1
    return b""


def oom_kill_line(line: str, stamp) -> dict:
    """{"time", "constraint" (memcg, none...: lower case), "pod_uid" (dashed, "" when the task is not in a
    pod), "task", "pid"} of an OOM killer summary line."""
    c, pod, task = OOM_CONSTRAINT_RE.search(line), OOM_POD_RE.search(line), OOM_TASK_RE.search(line)
    return {"time": stamp(line) or "", "constraint": c.group(1).lower() if c else "",
            "pod_uid": pod.group(1).replace("_", "-") if pod else "", "task": task.group(1) if task else "",
            "pid": task.group(2) if task else ""}


def parse_kernel_log(source, capture: Optional[str] = None, *more_sources) -> dict:
    """Event counts by kind with first and last time, the window covered and the last clocksource,
    from one or more kernel logs (each an iterable of lines or byte blocks, oldest log first).
    Syslog lines carry no year: the capture year is used, minus one for months after the capture."""
    cap_year, cap_month = 2000, 12
    m = re.match(r"(\d{4})-(\d\d)", capture or "")
    if m:
        cap_year, cap_month = int(m.group(1)), int(m.group(2))

    def stamp(line: str) -> Optional[str]:
        sm = SYSLOG_TS.match(line)
        year = cap_year - 1 if sm and MONTHS.get(sm.group(1), 0) > cap_month else cap_year
        return _stamp(line, year)

    events: Dict[str, dict] = {}
    window: List[str] = []
    clocksource = None
    scan = _LineScan(stamp)
    times: collections.deque = collections.deque(maxlen=EVENT_TIMES_MAX)
    oom_kills: collections.deque = collections.deque(maxlen=OOM_KILLS_MAX)  # (order, kill), other tasks
    qemu_kills: collections.deque = collections.deque(maxlen=OOM_KILLS_MAX)  # (order, kill), qemu only
    qemu_total, order = 0, 0
    timed = [needle for kind, needles in EVENTS if kind in TIMED_KERNEL_KINDS for needle in needles]
    for src in (source,) + more_sources:
        first_block, last_line = True, b""
        for block, end in _chunks(src):
            if first_block:
                for line in _first_lines(block, end):
                    ts = stamp(line.decode("utf-8", "replace"))
                    if ts:
                        window.append(ts)
                        break
                first_block = False
            last_line = _last_line(block, end) or last_line
            scan.scan(block, end)
            starts = set()
            for needle in timed:
                starts.update(_walk_back(block, end, needle, EVENT_TIMES_MAX))
            for start in sorted(starts)[-EVENT_TIMES_MAX:]:
                ts = stamp(_line(block, start).decode("utf-8", "replace"))
                if ts:
                    times.append(ts)
            qemu_starts = set()
            for start in _walk_back(block, end, OOM_QEMU_NEEDLE, OOM_KILLS_MAX):
                if OOM_KILL_NEEDLE in _line(block, start):
                    qemu_starts.add(start)
            # every qemu kill of the block is counted, kept or not (the summary line is the only one
            # carrying ",task=")
            qemu_total += block.count(OOM_QEMU_NEEDLE, 0, end)
            others = [x for x in _walk_back(block, end, OOM_KILL_NEEDLE, OOM_KILLS_MAX) if x not in qemu_starts]
            for start in sorted(qemu_starts.union(others)):
                order += 1
                kill = oom_kill_line(_line(block, start).decode("utf-8", "replace"), stamp)
                (qemu_kills if start in qemu_starts else oom_kills).append((order, kill))
            for kind, needles in EVENTS:
                for needle in needles:
                    n = block.count(needle, 0, end)
                    if not n:
                        continue
                    ev = events.setdefault(kind, {"count": 0, "first": "", "last": ""})
                    ev["count"] += n
                    for ts in (stamp(_line_at(block, block.find(needle, 0, end))),
                               stamp(_line_at(block, block.rfind(needle, 0, end)))):
                        if ts:
                            ev["first"] = ts if not ev["first"] or ts < ev["first"] else ev["first"]
                            ev["last"] = ts if ts > ev["last"] else ev["last"]
                device_re = DEVICE_EVENT_RE.get(kind)
                if device_re is not None and kind in events:
                    devices = events[kind].setdefault("devices", {})
                    raw = kind in RAW_DEVICE_KINDS
                    last = events[kind].setdefault("device_last", {}) if raw else None
                    for match in device_re.finditer(block, 0, end):
                        name = match.group(1).decode("ascii", "replace")
                        name = name if raw else _base_disk(name)
                        if name in devices or len(devices) < MAX_KERNEL_DEVICES:
                            devices[name] = devices.get(name, 0) + 1
                            if raw:  # rare lines: the time of each is read, to grade by age
                                ts = stamp(_line_at(block, match.start()))
                                if ts and ts > last.get(name, ""):
                                    last[name] = ts
            i = block.rfind(SWITCHED, 0, end)
            if i >= 0:
                cm = CLOCKSOURCE_RE.search(_line_at(block, i))
                if cm:
                    clocksource = cm.group(1)
        ts = stamp(last_line.decode("utf-8", "replace")) if last_line else None
        if ts:
            window.append(ts)
    out = {"kernel_events": events, "kernel_log_window": [min(window), max(window)] if window else ["", ""],
           "kernel_link_flaps": scan.flaps, "kernel_nic_firmware": scan.firmware_counts(),
           "kernel_link_times": scan.link_times(), "kernel_event_times": sorted(times),
           "kernel_oom_kills": [k for _, k in sorted(list(oom_kills) + list(qemu_kills), key=lambda x: x[0])],
           "kernel_qemu_oom_dropped": max(0, qemu_total - len(qemu_kills))}
    if clocksource:
        out["clocksource"] = clocksource
    return out


# --- 0.13.0: containerd and kubelet logs --------------------------------------------------------

EROFS_NEEDLE = b"read-only file system"
# an EROFS error on a writable host path of Harvester (the kubelet, RKE2, Longhorn and containerd
# state, /usr/local, the logs); a container's own read-only root or volume is not a host fault
EROFS_PATH_RE = re.compile(r"(/var/lib/(?:kubelet|rancher|longhorn|harvester|containerd)|/usr/local|/var/log|/oem)"
                           r"[^\s\"']*:? read-only file system")
SANDBOX_NEEDLE = b"RunPodSandbox for "
SANDBOX_RE = re.compile(r'RunPodSandbox for [^\n]*?[Nn]ame:\\?"?(virt-launcher-[\w.-]+?)\\?"?[ ,]+[Uu]id:\\?"?'
                        r'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\?"?[ ,]+[Nn]amespace:\\?"?([\w.-]+)')
CONTAINERD_TS = re.compile(r'time="(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)')
MAX_SANDBOXES = 20000
EROFS_SAMPLE = 200


def parse_runtime_logs(sources) -> dict:
    """From (name, byte-block iterator) pairs of logs/containerd.log and logs/kubelet.log: EROFS errors on
    the host's writable paths ({"count", "first", "last", "sample"}, times from containerd lines only) and
    the virt-launcher pod sandboxes created ({pod uid: "namespace/pod name"})."""
    erofs = {"count": 0, "first": "", "last": "", "sample": ""}
    sandboxes: Dict[str, str] = {}
    for _name, blocks in sources:
        for block, end in _chunks(blocks):
            for start in _walk(block, end, EROFS_NEEDLE):
                text = _line(block, start).decode("utf-8", "replace")
                if not EROFS_PATH_RE.search(text):
                    continue
                erofs["count"] += 1
                erofs["sample"] = text[:EROFS_SAMPLE]
                m = CONTAINERD_TS.search(text)
                if m:
                    ts = m.group(1) + "Z"
                    erofs["first"] = ts if not erofs["first"] or ts < erofs["first"] else erofs["first"]
                    erofs["last"] = max(erofs["last"], ts)
            for start in _walk(block, end, SANDBOX_NEEDLE):
                m = SANDBOX_RE.search(_line(block, start).decode("utf-8", "replace"))
                if m and (m.group(2) in sandboxes or len(sandboxes) < MAX_SANDBOXES):
                    sandboxes[m.group(2)] = "%s/%s" % (m.group(3), m.group(1))
    return {"runtime_erofs": erofs, "launcher_sandboxes": sandboxes}


# --- system journal, link flaps and NIC firmware ---------------------------------------------

# substring of a journal line -> kind (multipathd, iscsid, the kernel iSCSI layer and the kubelet),
# the first matching substring of a line deciding. Lines are found with bytes.find over whole-line
# blocks; only the matching lines are decoded. A failure is counted per event, not per line:
# - path_down: episodes per path. multipathd repeats "checker reports path is down" at every check
#   while the path stays down and the kernel logs "Failing path" for the same failure: a path is
#   down from its first such line until "checker reports path is up" or "reinstated" (or a boot);
#   paths are named by device (sdX), a major:minor of a SCSI disk mapped to its sdX name
# - iscsi_conn_error: per connection and event: the kernel line and the iscsid line of the same
#   error (within PER_EVENT_SECONDS) count once
# - the other kinds: one line, one event. path_reinstated is context, not a failure.
STORAGE_NEEDLES = (
    (b"checker reports path is down", "path_down"), (b"Failing path", "path_down"), (b"mark as failed", "path_down"),
    (b"checker reports path is up", "path_up"), (b": reinstated", "path_reinstated"),
    (b"remaining active paths: 0\n", "all_paths_down"),
    (b"queue_if_no_path", "queue_if_no_path"), (b"Entering recovery mode", "queue_if_no_path"),
    (b"detected conn error", "iscsi_conn_error"), (b"Kernel reported iSCSI connection", "iscsi_conn_error"),
    (b"login rejected", "iscsi_login_rejected"), (b"session recovery timed out", "iscsi_recovery_timeout"),
    (b"eviction manager:", "kubelet_eviction"),
    (b"NodeHasMemoryPressure", "node_pressure"), (b"NodeHasDiskPressure", "node_pressure"),
    (b"NodeHasPIDPressure", "node_pressure"),
    (b"Linux version", "boot"),
)
PATH_DOWN_RES = (re.compile(r": ([\w-]+) - \w+ checker reports path is down"), re.compile(r"Failing path (\d+:\d+)"),
                 re.compile(r"(?:^|\s)([\w:-]+): mark as failed"))
PATH_UP_RES = (re.compile(r": ([\w-]+) - \w+ checker reports path is up"), re.compile(r"(?:^|\s)(\d+:\d+): reinstated"))
CONN_RES = (re.compile(r"connection(\d+:\d+): detected conn error"), re.compile(r"iSCSI connection (\d+:\d+) error"))
PER_EVENT_SECONDS = 1  # an iSCSI connection retries its login every 2 s or more: each retry is an event
SD_MAJORS = {8: 0, **{65 + i: 1 + i for i in range(7)}, **{128 + i: 8 + i for i in range(8)}}
MAX_PATH_DEVICES = 5000
# link down lines of the NIC drivers and of bonding; the interface is read from the line
LINK_DOWN = (b"Link is ", b"Link down", b"link status definitely down")  # "Link is " also matches up lines: filtered
# bonding logs the link loss of a slave too, besides its NIC driver: those lines are counted apart
# and, per interface, the larger of the two counts is kept (one real flap is never counted twice)
BOND_IFACE_RES = (
    re.compile(r"\(slave ([^)\s]+)\): link status definitely down"),  # bonding
    re.compile(r"link status definitely down for interface ([^,\s]+)"),  # older bonding
)
LINK_IFACE_RES = (
    re.compile(r"\[qede_link_update:\d+\(([^)\s]+)\)\]Link is down"),  # qede (qede_unload: an unload, not a flap)
    re.compile(r"(?:^|\s)([A-Za-z][\w.@-]*):? NIC Link is Down"),  # igb, ixgbe, i40e, ice, bnxt_en, e1000e
    re.compile(r"(?:^|\s)([A-Za-z][\w.@-]*): Link (?:is )?[Dd]own"),  # tg3, mlx5 ("Link down"), phylib
)
VIRTUAL_IFACES = ("tap", "veth", "k6t-", "vnet", "cali", "flannel", "cni", "lxc", "vxlan", "docker", "kube-")
MAX_LINK_IFACES = 256
# NIC firmware printed by the drivers at probe time
FW_NEEDLES = (b"Storm FW", b"irmware version", b": fw ")
NIC_DRIVERS = ("qede", "qed", "i40e", "ice", "ixgbe", "igb", "igc", "e1000e", "mlx5_core", "mlx4_core", "bnxt_en", "tg3",
               "be2net", "qlcnic", "nfp", "sfc", "enic", "cxgb4", "liquidio", "ionic", "atlantic", "iavf", "txgbe",
               "ngbe", "hinic", "octeon_ep")
FW_LINE_RE = re.compile(r"(?:kernel: |\] )(?:\[\s*[\w.]+\] )?([a-z][\w-]*) ([0-9a-fA-F:.]+): (.*)$")
MAX_FIRMWARE = 64


def _sd_name(index: int) -> str:
    """The kernel's name of SCSI disk number index (0 sda, 25 sdz, 26 sdaa)."""
    name = ""
    while True:
        name = chr(ord("a") + index % 26) + name
        index = index // 26 - 1
        if index < 0:
            return "sd" + name


def _path_key(token: str) -> str:
    """One name per path: a major:minor of a SCSI disk (or of one of its partitions) becomes its sdX
    name, as the sd driver numbers them; any other device keeps its token."""
    m = re.match(r"^(\d+):(\d+)$", token)
    if not m or int(m.group(1)) not in SD_MAJORS:
        return token
    minor = int(m.group(2))
    return _sd_name(((minor >> 4) & 0xF) | (SD_MAJORS[int(m.group(1))] << 4) | (minor & 0xFFF00))


def _epoch(ts: str) -> Optional[int]:
    """Seconds since 1970 of an ISO UTC time (YYYY-MM-DDTHH:MM:SSZ)."""
    try:
        return calendar.timegm((int(ts[0:4]), int(ts[5:7]), int(ts[8:10]), int(ts[11:13]), int(ts[14:16]),
                                int(ts[17:19]), 0, 0, 0))
    except ValueError:
        return None


def _walk(block: bytes, end: int, needle: bytes, limit: int = 1000000):
    """Start offsets of the lines of block[:end] containing needle (each line once per needle)."""
    i, n = block.find(needle, 0, end), 0
    while i >= 0 and n < limit:
        start = block.rfind(b"\n", 0, i) + 1
        yield start
        n += 1
        stop = block.find(b"\n", i, end)
        if stop < 0:
            return
        i = block.find(needle, stop, end)


def _walk_back(block: bytes, end: int, needle: bytes, limit: int):
    """Start offsets of the last lines of block[:end] containing needle, at most limit, last first."""
    i, n = block.rfind(needle, 0, end), 0
    while i >= 0 and n < limit:
        start = block.rfind(b"\n", 0, i) + 1
        yield start
        n += 1
        i = block.rfind(needle, 0, start)


def _line(block: bytes, start: int) -> bytes:
    stop = block.find(b"\n", start)
    return block[start:stop if stop >= 0 else len(block)]


class _LineScan:
    """Link flaps and NIC firmware from kernel lines (journal, kernel log, dmesg), shared by the
    journal, kernel log and boot.txt readers. stamp(line str) -> ISO time or None."""

    def __init__(self, stamp):
        self.stamp = stamp
        self.driver_flaps: Dict[str, dict] = {}  # link down lines of the NIC drivers
        self.bond_flaps: Dict[str, dict] = {}  # link down lines of bonding for its slaves
        self.times: Dict[int, Dict[str, collections.deque]] = {id(self.driver_flaps): {}, id(self.bond_flaps): {}}
        self.firmware: Dict[str, Dict[str, set]] = {}
        self.booting = False  # the previous block held a boot: its probe lines may continue here

    def scan(self, block: bytes, end: int, links: bool = True) -> None:
        if links:
            for needle in LINK_DOWN:
                for start in _walk(block, end, needle):
                    text = _line(block, start).decode("utf-8", "replace")
                    if "qede_unload" in text or not ("Link is Down" in text or "Link is down" in text
                                                     or needle != b"Link is "):
                        continue
                    iface = next((m.group(1) for m in (r.search(text) for r in BOND_IFACE_RES) if m), None)
                    flaps = self.bond_flaps
                    if iface is None:
                        iface = next((m.group(1) for m in (r.search(text) for r in LINK_IFACE_RES) if m), None)
                        flaps = self.driver_flaps
                    if not iface or iface.startswith(VIRTUAL_IFACES) or ":" in iface:
                        continue
                    if iface not in flaps and len(flaps) >= MAX_LINK_IFACES:
                        continue
                    ev = flaps.setdefault(iface, {"downs": 0, "first": "", "last": ""})
                    ev["downs"] += 1
                    ts = self.stamp(text)
                    if ts:
                        ev["first"] = ts if not ev["first"] or ts < ev["first"] else ev["first"]
                        ev["last"] = max(ev["last"], ts)
                        per = self.times[id(flaps)]
                        per.setdefault(iface, collections.deque(maxlen=EVENT_TIMES_MAX)).append(ts)
        # NIC probe lines follow a kernel start: blocks without one (and not right after one) are
        # skipped. A log spanning several boots keeps the firmware of the last one only (a card
        # updated in between would otherwise show both versions).
        boot = block.rfind(b"Linux version", 0, end)
        booting = boot >= 0
        if not (booting or self.booting or not links):
            return
        self.booting = booting
        since = 0
        if booting and links:
            self.firmware = {}
            since = block.rfind(b"\n", 0, boot) + 1
        for needle in FW_NEEDLES:
            for start in _walk(block, end, needle, 4096):
                if start < since:
                    continue
                m = FW_LINE_RE.search(_line(block, start).decode("utf-8", "replace"))
                if not m or m.group(1) not in NIC_DRIVERS:
                    continue
                fw = _firmware_text(m.group(1), m.group(3))
                per = self.firmware.setdefault(m.group(1), {})
                if fw and (fw in per or len(per) < MAX_FIRMWARE):
                    per.setdefault(fw, set()).add(m.group(2))

    @property
    def flaps(self) -> Dict[str, dict]:
        """Link downs per interface: the driver's or bonding's count, whichever is larger."""
        return merge_link_flaps(self.driver_flaps, self.bond_flaps)

    def link_times(self) -> Dict[str, List[str]]:
        """Link down times per interface, of the source (driver or bonding) the flap count is taken from."""
        out = {}
        for iface in self.flaps:
            driver, bond = self.driver_flaps.get(iface), self.bond_flaps.get(iface)
            source = self.bond_flaps if driver is None or (bond is not None and bond["downs"] > driver["downs"]) \
                else self.driver_flaps
            got = self.times[id(source)].get(iface)
            if got:
                out[iface] = sorted(got)
        return out

    def firmware_counts(self) -> Dict[str, Dict[str, int]]:
        return {drv: {fw: len(devs) for fw, devs in per.items()} for drv, per in self.firmware.items() if per}


def _firmware_text(driver: str, rest: str) -> str:
    """The firmware version part of a driver probe line, without device names and PCI ids."""
    m = re.search(r"(Storm FW \S+?),? (Management FW \S+)", rest)
    if m:
        return "%s, %s" % (m.group(1), m.group(2))
    m = re.search(r"\bfw (\S+) api (\S+) nvm (\S+)", rest)
    if m:
        return "fw %s api %s nvm %s" % m.groups()
    m = re.search(r"[Ff]irmware version:? *([\w.\-]+)", rest)
    if m:
        return m.group(1)
    return re.sub(r"\[[^\]]*\]", "", rest).strip()[:80] if "fw" in rest.lower() else ""


def merge_link_flaps(*sources: Optional[Dict[str, dict]]) -> Optional[Dict[str, dict]]:
    """Per interface, the source with the most link downs (the journal and the kernel log overlap)."""
    present = [x for x in sources if x is not None]
    if not present:
        return None
    out: Dict[str, dict] = {}
    for flaps in present:
        for iface, ev in flaps.items():
            if iface not in out or ev["downs"] > out[iface]["downs"]:
                out[iface] = dict(ev)
    return out


def event_times(journal_times: Optional[dict], journal_links: Optional[dict], journal_flaps: Optional[dict],
                kernel_times: Optional[List[str]], kernel_links: Optional[dict],
                kernel_flaps: Optional[dict]) -> Optional[Dict[str, List[str]]]:
    """{"storage", "link", "kernel"}: sorted event times, the most recent EVENT_TIMES_MAX of each kind.
    Link downs per interface follow merge_link_flaps (the kernel log only where it has more downs);
    None when neither the journal nor the kernel log was read."""
    if journal_times is None and kernel_times is None:
        return None
    links: Dict[str, List[str]] = dict(journal_links or {})
    for iface, got in (kernel_links or {}).items():
        jd = (journal_flaps or {}).get(iface, {}).get("downs", -1)
        if (kernel_flaps or {}).get(iface, {}).get("downs", 0) > jd:
            links[iface] = got
    flat = sorted(ts for got in links.values() for ts in got)
    return {"storage": list((journal_times or {}).get("storage", []))[-EVENT_TIMES_MAX:],
            "link": flat[-EVENT_TIMES_MAX:], "kernel": list(kernel_times or [])[-EVENT_TIMES_MAX:]}


def last_boot_firmware(*sources: Optional[Dict[str, Dict[str, int]]]) -> Optional[Dict[str, Dict[str, int]]]:
    """NIC firmware of the last boot: the first source, most recent first (boot.txt, journal, kernel
    log), that holds probe lines; {} when none does, None when no source was read."""
    present = [x for x in sources if x is not None]
    if not present:
        return None
    return next((dict(fw) for fw in present if fw), {})


def _first_match(regexes, text: str) -> Optional[str]:
    return next((m.group(1) for m in (r.search(text) for r in regexes) if m), None)


# storage failures shown on the timeline (not the kubelet, boot or reinstated context lines)
TIMED_STORAGE_KINDS = ("path_down", "all_paths_down", "queue_if_no_path", "iscsi_conn_error", "iscsi_login_rejected",
                       "iscsi_recovery_timeout")


class _StorageEvents:
    """Storage path, iSCSI and kubelet pressure events of journal lines, read in time order."""

    def __init__(self):
        self.kinds: Dict[str, dict] = {}
        self.down: set = set()  # paths down now
        self.devices: set = set()  # paths with a down episode
        self.conn_last: Dict[str, int] = {}  # iSCSI connection -> time of its last error (epoch)
        self.times: collections.deque = collections.deque(maxlen=EVENT_TIMES_MAX)  # failures of the timeline

    def _event(self, kind: str, ts: Optional[str], new: bool) -> None:
        ev = self.kinds.setdefault(kind, {"count": 0, "lines": 0, "first": "", "last": "", "days": {}})
        ev["lines"] += 1
        if ts:
            ev["last"] = max(ev["last"], ts)
        if not new:
            return
        ev["count"] += 1
        if ts:
            if kind in TIMED_STORAGE_KINDS:
                self.times.append(ts)
            ev["first"] = ts if not ev["first"] or ts < ev["first"] else ev["first"]
            ev["days"][ts[:10]] = ev["days"].get(ts[:10], 0) + 1

    def line(self, kind: str, text: str, ts: Optional[str]) -> None:
        if kind == "boot":
            self.down.clear()
            self.conn_last.clear()
        elif kind == "path_down":
            token = _first_match(PATH_DOWN_RES, text)
            key = _path_key(token) if token else None
            new = key is None or key not in self.down
            if key is not None:
                self.down.add(key)
                if len(self.devices) < MAX_PATH_DEVICES:
                    self.devices.add(key)
            self._event(kind, ts, new)
        elif kind in ("path_up", "path_reinstated"):
            token = _first_match(PATH_UP_RES, text)
            if token:
                self.down.discard(_path_key(token))
            if kind == "path_reinstated":
                self._event(kind, ts, True)
        elif kind == "iscsi_conn_error":
            conn = _first_match(CONN_RES, text)
            at = _epoch(ts) if ts else None
            last = self.conn_last.get(conn) if conn else None
            new = conn is None or at is None or last is None or at - last > PER_EVENT_SECONDS
            if conn and at is not None:
                self.conn_last[conn] = at
            self._event(kind, ts, new)
        else:
            self._event(kind, ts, True)

    def scan(self, block: bytes, end: int) -> None:
        hits: Dict[int, str] = {}
        for needle, kind in STORAGE_NEEDLES:
            for start in _walk(block, end, needle):
                hits.setdefault(start, kind)
        for start in sorted(hits):
            text = _line(block, start).decode("utf-8", "replace")
            self.line(hits[start], text, _stamp(text[:40], 2000))


def parse_journal(blocks, capture: Optional[str] = None) -> dict:
    """Storage path, iSCSI and kubelet pressure events by kind (events or episodes, lines, first and
    last time, events per UTC day; paths still down at the end), link flaps and NIC firmware lines,
    and the window covered, from the system journal of the supportconfig (messages.txt:
    `journalctl --output=short-iso`)."""
    scan = _LineScan(lambda line: _stamp(line, 2000))
    storage = _StorageEvents()
    first, last = "", ""
    for block, end in _chunks(blocks):
        if not first:
            for line in _first_lines(block, end, 40):
                ts = _stamp(line.decode("utf-8", "replace"), 2000)
                if ts:
                    first = ts
                    break
        tail = _last_line(block, end)
        ts = _stamp(tail.decode("utf-8", "replace"), 2000) if tail else None
        last = ts or last
        storage.scan(block, end)
        scan.scan(block, end)
    return {"storage_events": {"kinds": storage.kinds, "window": [first, last], "path_devices": len(storage.devices),
                               "paths_down_at_end": len(storage.down)},
            "journal_link_flaps": scan.flaps, "journal_nic_firmware": scan.firmware_counts(),
            "journal_link_times": scan.link_times(), "journal_event_times": {"storage": sorted(storage.times)}}


def parse_boot(blocks) -> dict:
    """NIC firmware lines of boot.txt (dmesg of the boot, then its journal), read up to BOOT_SCAN_MAX."""
    scan = _LineScan(lambda line: None)
    seen = 0
    for block, end in _chunks(blocks):
        scan.scan(block, end, links=False)
        seen += end
        if seen >= BOOT_SCAN_MAX:
            break
    return {"boot_nic_firmware": scan.firmware_counts()}


# --- basic-health-check: filesystems and processes --------------------------------------------

# filesystems that are not host storage: memory, kernel and container overlays
FS_IGNORED_TYPES = ("tmpfs", "devtmpfs", "overlay", "squashfs", "iso9660", "efivarfs", "proc", "sysfs", "nsfs",
                    "shm", "ramfs", "autofs", "cgroup", "cgroup2", "fuse.lxcfs", "nfs", "nfs4")
# mounts of pods and volumes (Longhorn devices, CSI staging) belong to VMs and pods, not to the host
FS_IGNORED_MOUNTS = ("/var/lib/kubelet/pods/", "/var/lib/kubelet/plugins", "/run/k3s/", "/run/containerd/",
                     "/var/lib/rancher/rke2/agent/containerd/", "/proc", "/sys")
MAX_FILESYSTEMS = 64


def parse_df(text: str) -> List[dict]:
    """[{"device", "type", "mount", "size", "use_pct"}] from `df -hT` or `df -i` (type ""), a device
    name alone on its line (df wraps long names) joined with the next line."""
    rows, carry = [], ""
    lines = [l for l in (text or "").splitlines() if l.strip()]
    if not lines or not lines[0].startswith("Filesystem"):
        return []
    typed = "Type" in lines[0]
    for line in lines[1:]:
        parts = (carry + " " + line).split() if carry else line.split()
        carry = ""
        if len(parts) == 1:
            carry = parts[0]
            continue
        need = 7 if typed else 6
        if len(parts) < need or not parts[need - 2].endswith("%"):
            continue
        mount = " ".join(parts[need - 1:])
        pct = parts[need - 2].rstrip("%")
        rows.append({"device": parts[0], "type": parts[1] if typed else "", "mount": mount,
                     "size": parts[2 if typed else 1], "use_pct": int(pct) if pct.isdigit() else None})
    return rows


def host_filesystems(df_t: Optional[str], df_i: Optional[str]) -> Optional[List[dict]]:
    """Host filesystems with their space and inode usage: one entry per device (its shortest mount),
    memory, overlay and pod volume mounts left out, and the OS image (/dev/loop*) too."""
    space = parse_df(df_t or "")
    if not space:
        return None
    inodes = {r["mount"]: r["use_pct"] for r in parse_df(df_i or "")}
    out: Dict[str, dict] = {}
    for r in space:
        if r["type"] in FS_IGNORED_TYPES or r["type"].startswith("fuse") or not r["device"].startswith("/dev/"):
            continue
        if r["device"].startswith(("/dev/loop", "/dev/longhorn/")) or r["mount"].startswith(FS_IGNORED_MOUNTS):
            continue
        entry = {"mount": r["mount"], "device": r["device"], "type": r["type"], "size": r["size"],
                 "use_pct": r["use_pct"], "inode_pct": inodes.get(r["mount"])}
        prev = out.get(r["device"])
        if prev is None or len(r["mount"]) < len(prev["mount"]):
            if len(out) < MAX_FILESYSTEMS or prev is not None:
                out[r["device"]] = entry
    return sorted(out.values(), key=lambda x: x["mount"])


PS_ROW_RE = re.compile(r"^\S+\s+\d+\s+\d+\s+")
MAX_PROCESSES = 20
# supportconfig itself (its scripts and the commands it runs: lsblk, smartctl, iscsiadm...) may sit in
# D state on a slow device while collecting: its process tree is not the host's
SUPPORTCONFIG_CMD_RE = re.compile(r"supportconfig|/scc[_-]|\bscc-")


def _ps_rows(text: Optional[str]) -> List[List[str]]:
    """[user, pid, ppid, %cpu, %mem, vsz, rss, stat, time, cmd] of `ps axwwo user,pid,ppid,...,cmd` rows."""
    out = []
    for line in (text or "").splitlines():
        if PS_ROW_RE.match(line):
            parts = line.split(None, 9)
            if len(parts) == 10:
                out.append(parts)
    return out


def _supportconfig_pids(rows: List[List[str]]) -> set:
    """PIDs of the supportconfig processes and of all their descendants."""
    children: Dict[str, List[str]] = {}
    for r in rows:
        children.setdefault(r[2], []).append(r[1])
    todo = [r[1] for r in rows if SUPPORTCONFIG_CMD_RE.search(r[9])]
    seen: set = set()
    while todo:
        pid = todo.pop()
        if pid not in seen:
            seen.add(pid)
            todo.extend(children.get(pid, ()))
    return seen


def parse_stuck_processes(sc: SupportConfig) -> Optional[dict]:
    """Processes in D (uninterruptible sleep) or Z (zombie) state at capture, from the awk filter of
    basic-health-check over `ps axwwo user,pid,ppid,%cpu,%mem,vsz,rss,stat,time,cmd`, supportconfig's
    own process tree left out (counted in "ignored"; its descendants are known from the full ps
    listing when present). That ps format has no elapsed time: how long a process has been stuck is
    unknown. None when the filter is absent, or when ps produced nothing (the top 10 lists are empty
    too)."""
    body = sc.section("basic-health-check.txt", "awk '$8 ~ /D|Z/'", prefix=True)
    if body is None:
        return None
    rows = _ps_rows(body)
    tops = [sc.section("basic-health-check.txt", "Top 10 CPU Processes"),
            sc.section("basic-health-check.txt", "Top 10 Memory Processes")]
    if not rows and not any(re.search(r"^\s*[\d.]+\s+\d+\s", t or "", re.M) for t in tops):
        return None
    own = _supportconfig_pids(_ps_rows(sc.section("basic-health-check.txt", "/bin/ps axwwo", prefix=True)) + rows)
    out = {"d": 0, "z": 0, "d_cmds": [], "z_cmds": [], "ignored": 0}
    for parts in rows:
        stat, cmd = parts[7], parts[9][:120]
        kind = "d" if "D" in stat else ("z" if "Z" in stat else None)
        if not kind:
            continue
        if parts[1] in own:
            out["ignored"] += 1
            continue
        out[kind] += 1
        if len(out[kind + "_cmds"]) < MAX_PROCESSES:
            out[kind + "_cmds"].append(cmd)
    return out


# --- SMART details -----------------------------------------------------------------------------

# vendors of storage arrays and virtual disks: their LUNs report no media health of their own
SAN_VENDORS = ("PURE", "NETAPP", "DGC", "3PARDATA", "LIO-ORG", "IET", "NIMBLE", "HUAWEI", "EMC", "IBM", "HITACHI",
               "FUJITSU", "DELL", "COMPELNT", "QEMU", "VMWARE", "MSFT", "LONGHORN", "SYNOLOGY", "TrueNAS")
SAN_VENDORS_UPPER = tuple(v.upper() for v in SAN_VENDORS)
SAN_PRODUCTS = ("FlashArray", "VIRTUAL-DISK", "2145", "OPEN-V", "VRAID", "LUN", "Virtual disk", "SYMMETRIX")
# logical volumes of a RAID controller (HPE Smart Array, Broadcom MegaRAID, Dell PERC): the physical
# disks behind them are not visible to smartctl --all (upper case, compared with the upper-cased product)
RAID_PRODUCTS = ("LOGICAL VOLUME", "MEGARAID", "PERC ", "MR9", "RAID", "VIRTUAL DRIVE")
SMART_UNREADABLE = ("Operation not permitted", "Unable to detect device type", "Permission denied",
                    "No such device", "failed: ")
ATA_ATTR_RE = re.compile(r"^\s*(\d{1,3})\s+([\w-]+)\s+0x[0-9a-fA-F]+\s+(\d+)\s+(\d+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s+(\d+)", re.M)
# normalised value = life left in percent
ATA_LIFE = ("Wear_Leveling_Count", "Media_Wearout_Indicator", "SSD_Life_Left", "Percent_Lifetime_Remain",
            "Remaining_Lifetime_Perc")
MAX_SMART_DISKS = 64


def _num(text: Optional[str]) -> Optional[int]:
    """The leading integer of a smartctl value ("12,345", "35 Celsius", "3%")."""
    m = re.match(r"\s*(\d[\d,]*)", text or "")
    return int(m.group(1).replace(",", "")) if m else None


def parse_smart_details(sc: SupportConfig) -> Optional[dict]:
    """Per local disk: model, serial, health, wear (percent used), reallocated / pending /
    uncorrectable sectors, media errors, temperature, power-on hours, NVMe critical warning; plus the
    number of smartctl outputs that could not open their disk, of SAN LUNs and of RAID logical
    volumes left out (NVMe: available spare and its threshold too). None when
    fs-smartmon.txt has no smartctl output at all."""
    if "fs-smartmon.txt" not in sc.files:
        return None
    disks, unreadable, san, logical, total = [], 0, 0, 0, 0
    for head, body in sc.sections("fs-smartmon.txt").items():
        m = re.match(r"\S*smartctl --all (/dev/\S+)", head)
        if not m:
            continue
        total += 1
        kv = _kv(body)
        model = kv.get("Device Model") or kv.get("Model Number") or " ".join(
            x for x in (kv.get("Vendor"), kv.get("Product")) if x)
        vendor = (kv.get("Vendor") or "").strip()
        if not model:
            unreadable += 1 if any(x in body for x in SMART_UNREADABLE) or body.strip() else 0
            continue
        if vendor.upper() in SAN_VENDORS_UPPER or any(p in model for p in SAN_PRODUCTS):
            san += 1
            continue
        if any(p in model.upper() for p in RAID_PRODUCTS):
            logical += 1
            continue
        if len(disks) >= MAX_SMART_DISKS:
            continue
        d = {"device": m.group(1).rsplit("/", 1)[-1], "model": model, "serial": kv.get("Serial Number")
             or kv.get("Serial number") or "", "type": "nvme" if "Model Number" in kv else ("ata" if "Device Model" in kv
                                                                                             else "scsi")}
        h = re.search(r"(?:SMART overall-health self-assessment test result|SMART Health Status):\s*(\S+)", body)
        d["health"] = h.group(1).rstrip(".") if h else ""
        attrs = {name: (int(value), int(raw)) for _, name, value, _, _, raw in ATA_ATTR_RE.findall(body)}
        if attrs:
            for name, key in (("Reallocated_Sector_Ct", "reallocated"), ("Current_Pending_Sector", "pending"),
                              ("Offline_Uncorrectable", "uncorrectable"), ("Power_On_Hours", "power_on_hours")):
                if name in attrs:
                    d[key] = attrs[name][1]
            temp = attrs.get("Temperature_Celsius") or attrs.get("Airflow_Temperature_Cel")
            if temp:
                d["temperature_c"] = temp[1] % 1000 if temp[1] < 1000 else temp[1] & 0xFF
            life = next((attrs[n][0] for n in ATA_LIFE if n in attrs), None)
            if life is not None and 0 <= life <= 100:
                d["wear_pct"] = 100 - life
        for label, key in (("Percentage Used", "wear_pct"), ("Percentage used endurance indicator", "wear_pct"),
                           ("Media and Data Integrity Errors", "media_errors"), ("Power On Hours", "power_on_hours"),
                           ("Elements in grown defect list", "reallocated")):
            if label in kv and _num(kv[label]) is not None:
                d[key] = _num(kv[label])
        temp = kv.get("Temperature") or kv.get("Current Drive Temperature")
        if temp and _num(temp) is not None and "temperature_c" not in d:
            d["temperature_c"] = _num(temp)
        for label, key in (("Available Spare", "available_spare"), ("Available Spare Threshold",
                                                                     "available_spare_threshold")):
            if label in kv and _num(kv[label]) is not None:
                d[key] = _num(kv[label])
        if "Critical Warning" in kv:
            try:
                d["critical_warning"] = int(kv["Critical Warning"].split()[0], 16)
            except (ValueError, IndexError):
                pass
        on = re.search(r"Accumulated power on time, hours:minutes (\d+):", body)
        if on and "power_on_hours" not in d:
            d["power_on_hours"] = int(on.group(1))
        unc = [int(x.group(1)) for x in re.finditer(r"^(?:read|write|verify):\s+(?:\S+\s+){6}(\d+)\s*$", body, re.M)]
        if unc and "uncorrectable" not in d:
            d["uncorrectable"] = sum(unc)
        disks.append(d)
    if not total:
        return None
    return {"smart_disks": disks, "smart_unreadable": unreadable, "smart_san": san, "smart_logical": logical}


# --- 0.11.0: load, CPU and disk snapshots, kernel taint and modules, vulnerabilities, packages ------

def command_section(sc: SupportConfig, name: str, command: str) -> Tuple[Optional[str], Optional[str]]:
    """(header, body) of the first section of a file whose command line starts with `command` once the
    directory of the binary is dropped ("/bin/uptime", "/usr/bin/uptime" and "uptime" all match
    "uptime"); (None, None) when absent."""
    for head, text in sc.sections(name).items():
        first, _, rest = head.partition(" ")
        line = first.rsplit("/", 1)[-1] + (" " + rest if rest else "")
        if line.startswith(command):
            return head, text
    return None, None


def _float(token: str) -> Optional[float]:
    try:
        return float(token.replace(",", "."))
    except (AttributeError, ValueError):
        return None


def _command_ints(head: str) -> List[int]:
    """The integer arguments of a command line ("mpstat -P ALL 1 3" -> [1, 3])."""
    return [int(t) for t in (head or "").split() if t.isdigit()]


# load averages with a decimal point or, in some locales, a decimal comma ("0,52, 0,58, 0,59")
LOAD = r"(\d+(?:[.,]\d+)?)"
UPTIME_RE = re.compile(r"^\s*(\d\d:\d\d:\d\d)?.*load averages?:\s*%s,?\s+%s,?\s+%s" % (LOAD, LOAD, LOAD), re.M)


def parse_uptime(text: str) -> Optional[dict]:
    """Load averages over 1, 5 and 15 minutes and the time uptime printed."""
    m = UPTIME_RE.search(text or "")
    if not m:
        return None
    return {"load_avg": [_float(m.group(i)) for i in (2, 3, 4)], "load_at": m.group(1) or ""}


MPSTAT_KEYS = {"usr": "usr", "user": "usr", "nice": "nice", "sys": "sys", "system": "sys", "iowait": "iowait",
               "irq": "irq", "soft": "soft", "steal": "steal", "guest": "guest", "gnice": "gnice", "idle": "idle"}


def parse_mpstat(text: str, head: str = "") -> Optional[dict]:
    """`mpstat -P ALL <interval> <count>`: the "all" line and the busiest CPU in %soft and %irq, from the
    Average lines, else the samples averaged. Columns are read by name from the header line (sysstat
    versions differ), whose leading time takes one token or two (07:21:00 AM)."""
    cols, ntime, at = None, 0, ""
    samples: Dict[str, List[List[float]]] = {}
    averages: Dict[str, List[float]] = {}
    count = 0
    for line in (text or "").splitlines():
        toks = line.split()
        if not toks:
            continue
        if "CPU" in toks and any(t.startswith("%") for t in toks):
            idx = toks.index("CPU")
            cols = [MPSTAT_KEYS.get(t.lstrip("%")) for t in toks[idx + 1:]]
            if toks[0] != "Average:":
                ntime = idx
                at = at or " ".join(toks[:idx])
            continue
        if cols is None:
            continue
        if toks[0] == "Average:":
            cpu, vals = toks[1], toks[2:]
        else:
            if len(toks) < ntime + 1 + len(cols):
                continue
            cpu, vals = toks[ntime], toks[ntime + 1:]
        nums = [_float(v) for v in vals[:len(cols)]]
        if len(nums) < len(cols) or any(n is None for n in nums):
            continue
        if toks[0] == "Average:":
            averages[cpu] = nums
        else:
            samples.setdefault(cpu, []).append(nums)
            count += cpu == "all"
    if cols is None:
        return None
    rows = averages or {cpu: [sum(v[i] for v in vs) / len(vs) for i in range(len(cols))] for cpu, vs in samples.items()}
    if "all" not in rows:
        return None

    def named(nums):
        return {key: round(nums[i], 2) for i, key in enumerate(cols) if key}
    per_cpu = {cpu: named(nums) for cpu, nums in rows.items() if cpu != "all"}

    def busiest(key):
        best = max(per_cpu.items(), key=lambda kv: (kv[1].get(key, 0), -int(kv[0]) if kv[0].isdigit() else 0),
                   default=None)
        return {"cpu": best[0], "pct": best[1].get(key, 0.0)} if best else None
    ints = _command_ints(head)
    interval = ints[0] if ints else 1
    count = count or (ints[1] if len(ints) > 1 else 0)
    return {"at": at, "seconds": interval * count, "samples": count, "cpus": len(per_cpu), "all": named(rows["all"]),
            "max_soft": busiest("soft"), "max_irq": busiest("irq")}


def parse_tainted(text: str) -> Optional[int]:
    """/proc/sys/kernel/tainted: the integer on its first non-empty line."""
    for line in (text or "").splitlines():
        if line.strip():
            return int(line.strip()) if line.strip().isdigit() else None
    return None


# bit -> (letter, meaning), Documentation/admin-guide/tainted-kernels.rst
TAINT_FLAGS = {0: ("P", "proprietary module loaded"), 1: ("F", "module force loaded"),
               2: ("S", "kernel running on an out of specification system"), 3: ("R", "module force unloaded"),
               4: ("M", "processor reported a machine check exception"), 5: ("B", "bad page referenced"),
               6: ("U", "taint requested by userspace"), 7: ("D", "kernel died recently (oops or BUG)"),
               8: ("A", "ACPI table overridden by user"), 9: ("W", "kernel issued a warning"),
               10: ("C", "staging driver loaded"), 11: ("I", "workaround for a platform firmware bug applied"),
               12: ("O", "externally built (out-of-tree) module loaded"), 13: ("E", "unsigned module loaded"),
               14: ("L", "soft lockup occurred"), 15: ("K", "kernel live patched"),
               16: ("X", "auxiliary taint (SUSE: externally supported module)"),
               17: ("T", "kernel built with the struct randomization plugin"), 18: ("N", "an in-kernel test was run"),
               19: ("J", "userspace used a mutating debug operation in fwctl"),
               # SUSE kernels (patches.suse/add-suse-supported-flag.patch of SUSE/kernel-source): TAINT_NO_SUPPORT
               31: ("n", "unsupported module loaded (SUSE kernels)")}


def decode_taint(value: int) -> List[Tuple[str, str]]:
    """[(letter, meaning)] of the set bits, lowest first; a bit the table does not know is "bit N"."""
    out = []
    for bit in range(max(int(value), 0).bit_length()):
        if value >> bit & 1:
            out.append(TAINT_FLAGS.get(bit, ("bit %d" % bit, "unknown taint bit")))
    return out


VULN_NAME_RE = re.compile(r"^[a-z0-9_]+$")


def parse_vulnerabilities(text: str) -> Optional[Dict[str, str]]:
    """{name: status} of `grep -H . /sys/devices/system/cpu/vulnerabilities/*` (path prefix optional)."""
    out = {}
    for line in (text or "").splitlines():
        name, sep, status = line.strip().partition(":")
        name = name.rsplit("/", 1)[-1]
        if sep and VULN_NAME_RE.match(name) and status.strip():
            out[name] = status.strip()
    return out or None


IOSTAT_KEYS = {"r/s": "r_s", "w/s": "w_s", "r_await": "r_await", "w_await": "w_await", "await": "await",
               "aqu-sz": "aqu_sz", "avgqu-sz": "aqu_sz", "%util": "util"}
MAX_IO_DEVICES = 64


def parse_iostat(text: str, head: str = "") -> Optional[dict]:
    """`iostat -x <interval> <count>`: per device r/s, w/s, r_await, w_await, await (the larger of the two,
    or the old single column), aqu-sz and %util, averaged over the reports after the first one (the
    averages since boot) when there are several. Columns are read by name (old and new sysstat).
    Devices without any activity are left out, the others kept busiest first (MAX_IO_DEVICES)."""
    reports: List[Dict[str, Dict[str, float]]] = []
    cols = None
    for line in (text or "").splitlines():
        toks = line.split()
        if not toks:
            continue
        if toks[0] in ("Device", "Device:"):
            cols = [IOSTAT_KEYS.get(t) for t in toks[1:]]
            reports.append({})
            continue
        if toks[0].startswith("avg-cpu"):
            cols = None
        if cols is None or len(toks) < len(cols) + 1:
            continue
        nums = [_float(t) for t in toks[1:len(cols) + 1]]
        if any(n is None for n in nums):
            continue
        reports[-1][toks[0]] = {k: nums[i] for i, k in enumerate(cols) if k}
    if not reports:
        return None
    used = reports[1:] if len(reports) > 1 else reports
    devices = {}
    for name in sorted({n for r in used for n in r}):  # a device absent from some reports: averaged where present
        rows = [r[name] for r in used if name in r]
        avg = {k: round(sum(r.get(k, 0.0) for r in rows) / len(rows), 2) for k in rows[0]}
        if "r_await" in avg or "w_await" in avg:
            avg["await"] = max(avg.get("r_await", 0.0), avg.get("w_await", 0.0))
        avg = {k: avg.get(k) for k in ("r_s", "w_s", "r_await", "w_await", "await", "aqu_sz", "util")}
        devices[name] = avg
    active = [dict(device=n, **v) for n, v in devices.items() if (v["r_s"] or 0) + (v["w_s"] or 0) + (v["util"] or 0) > 0]
    active.sort(key=lambda d: (-(d["util"] or 0), d["device"]))
    ints = _command_ints(head)
    interval = ints[0] if ints else 1
    return {"reports": len(reports), "seconds": interval * (len(reports) - 1), "since_boot_only": len(reports) == 1,
            "device_count": len(devices), "devices": active[:MAX_IO_DEVICES]}


MODINFO_RE = re.compile(r"^\S*modinfo\s+(\S+)\s*$")
MAX_MODULES = 200


def parse_modules(sc: SupportConfig) -> Optional[dict]:
    """Loaded modules (one `modinfo` section each in modules.txt) that are not SUSE in-tree modules:
    out of tree (no `intree: Y` line: the kernel prints intree only for in-tree modules), no signer, or a
    signer that does not name SUSE. None without any modinfo section."""
    checked, third = 0, []
    for head, text in sc.sections("modules.txt").items():
        m = MODINFO_RE.match(head)
        if not m:
            continue
        kv = _kv(text)
        if not kv.get("filename") or kv["filename"] == "(builtin)":
            continue
        checked += 1
        signer, intree = kv.get("signer", ""), kv.get("intree", "")
        if intree != "Y" or not signer or "SUSE" not in signer.upper():
            if len(third) < MAX_MODULES:
                third.append({"name": kv.get("name") or m.group(1), "version": kv.get("version", ""),
                              "signer": signer, "intree": intree})
    if not checked:
        return None
    return {"modules_checked": checked, "third_party_modules": sorted(third, key=lambda x: x["name"])}


RPM_LAST_RE = re.compile(r"^(\S+)-([^-\s]+)-([^-\s]+)\.([\w]+)\s+(\S.*?)\s*$")
# rpm --last prints the install date with strftime %c: the C locale form, and forms seen in other locales
RPM_DATE_FORMATS = ("%a %b %d %H:%M:%S %Y", "%a %d %b %Y %I:%M:%S %p", "%a %d %b %Y %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%d %H:%M:%S", "%a %b %d %Y %I:%M:%S %p")
RPM_IGNORED = ("gpg-pubkey",)


def _rpm_date(text: str) -> Optional[str]:
    """An rpm --last date as "YYYY-MM-DD HH:MM:SS", a trailing time zone name dropped; None when no known form
    matches (a localised month or day name)."""
    words = text.split()
    if len(words) > 1 and re.match(r"^[A-Z]{2,5}$|^[+-]\d{4}$", words[-1]):
        words = words[:-1]
    for fmt in RPM_DATE_FORMATS:
        try:
            return datetime.datetime.strptime(" ".join(words), fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return None


def parse_rpm(sc: SupportConfig) -> Optional[dict]:
    """{"packages": {name: version-release, several joined by ", "}, "image_build_date"}: the package map
    from the NAME / DISTRIBUTION / VERSION-RELEASE list (else from `rpm -qa --last`), the newest install
    date of `rpm -qa --last` (on an immutable OS image: the image build date, in the build host's time).
    gpg-pubkey entries (signing keys) are left out. None when neither list is present."""
    if "rpm.txt" not in sc.files:
        return None
    _, listing = command_section(sc, "rpm.txt", 'rpm -qa --queryformat "%-35{NAME}')
    _, last = command_section(sc, "rpm.txt", "rpm -qa --last")
    packages: Dict[str, List[str]] = {}
    for line in (listing or "").splitlines():
        toks = line.split()
        if len(toks) >= 2 and toks[0] != "NAME" and toks[0] not in RPM_IGNORED and "-" in toks[-1]:
            packages.setdefault(toks[0], []).append(toks[-1])
    newest, from_last = None, {}
    for line in (last or "").splitlines():
        m = RPM_LAST_RE.match(line.strip())
        if not m:
            continue
        day = _rpm_date(m.group(5))
        if day and (newest is None or day > newest):
            newest = day
        if m.group(1) not in RPM_IGNORED:
            from_last.setdefault(m.group(1), []).append("%s-%s" % (m.group(2), m.group(3)))
    packages = packages or from_last
    if not packages:
        return None
    out: dict = {"packages": {n: ", ".join(sorted(set(v))) for n, v in sorted(packages.items())}}
    if newest:
        out["image_build_date"] = newest
    return out


# --- OEM and configuration files -------------------------------------------------------------

def oem_categories(text: str) -> List[str]:
    low = text.lower()
    return [cat for cat, needles in OEM_CATEGORIES if any(n in low for n in needles)]


def parse_reserved(text: str) -> Dict[str, str]:
    """kubelet reserved resources and eviction thresholds from an rke2 config.yaml.d file."""
    out = {}
    for m in re.finditer(r"[\"']?(%s)=([^\"'\s]+)" % "|".join(KUBELET_RESERVED), text or ""):
        out[m.group(1)] = m.group(2)
    return out


# --- 0.13.0 host data --------------------------------------------------------------------------

THIRD_PARTY_ARGS_RE = re.compile(r"^third_party_kernel_args=(.*)$", re.M)
IFNAME_RE = re.compile(r"(?:^|\s)ifname=([^:\s]+):((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})(?=\s|$)")
MODULE_ARG_RE = re.compile(r"(?:^|\s)([A-Za-z0-9_-]+)\.([A-Za-z0-9_]+)=(\S*)")
MODPROBE_OPTIONS_RE = re.compile(r"^\s*options\s+(\S+)\s+(.+?)\s*$", re.M)
LINK_RE = re.compile(r"^\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<([^>]*)>(.*)$")
LINK_ETHER_RE = re.compile(r"^\s+link/(\S+)(?:\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2}))?")
PS_RSS_COLUMN = 6  # user, pid, ppid, %cpu, %mem, vsz, rss (KiB), stat, time, cmd
VMRSS_RE = re.compile(r"^VmRSS:\s+(\d+)\s*kB", re.M)
MAX_LINKS = 256


def parse_grubenv(text: str) -> str:
    """third_party_kernel_args of a GRUB environment block, "" when not set."""
    m = THIRD_PARTY_ARGS_RE.search(text or "")
    return m.group(1).strip() if m else ""


def ifname_pins(*cmdlines: Optional[str]) -> Dict[str, str]:
    """ifname=<name>:<mac> pins of kernel command lines (the NIC names Harvester pins since 1.7), MAC lower case."""
    out: Dict[str, str] = {}
    for text in cmdlines:
        for name, mac in IFNAME_RE.findall(text or ""):
            out.setdefault(name, mac.lower().replace("-", ":"))
    return out


def _bool_param(value: str) -> str:
    v = value.strip().strip("\"'")
    return {"1": "Y", "y": "Y", "yes": "Y", "true": "Y", "on": "Y", "0": "N", "n": "N", "no": "N", "false": "N",
            "off": "N"}.get(v.lower(), v)


def module_params(cmdline: Optional[str], modprobe: Iterable[str] = ()) -> Dict[str, Dict[str, str]]:
    """Module parameters set explicitly: <module>.<param>=<value> on the kernel command line, and
    `options <module> <param>=<value>` lines of /etc/modprobe.d; booleans normalised to Y / N, module
    names with "_" (the kernel treats - and _ alike). The command line wins over modprobe.d."""
    out: Dict[str, Dict[str, str]] = {}
    for text in modprobe:
        for module, opts in MODPROBE_OPTIONS_RE.findall(text or ""):
            for opt in opts.split():
                key, sep, value = opt.partition("=")
                if sep:
                    out.setdefault(module.replace("-", "_"), {})[key] = _bool_param(value)
    for module, key, value in MODULE_ARG_RE.findall(cmdline or ""):
        out.setdefault(module.replace("-", "_"), {})[key] = _bool_param(value)
    return out


def parse_ip_link(text: str) -> List[dict]:
    """Links of `ip link` / `ip -d link` output: {"name", "mac", "master", "state", "mtu", "kind"} (kind:
    the link type, ether, loopback...)."""
    links: List[dict] = []
    for line in (text or "").splitlines():
        m = LINK_RE.match(line)
        if m:
            rest = m.group(3)
            words = rest.split()

            def after(word):
                return words[words.index(word) + 1] if word in words[:-1] else ""
            links.append({"name": m.group(1), "mac": "", "master": after("master"), "state": after("state"),
                          "mtu": _int(after("mtu")), "kind": ""})
            continue
        e = LINK_ETHER_RE.match(line)
        if e and links and not links[-1]["kind"]:
            links[-1]["kind"], links[-1]["mac"] = e.group(1), (e.group(2) or "").lower()
    return links[:MAX_LINKS]


def harvester_config_interfaces(text: str) -> Optional[List[dict]]:
    """The management interfaces of the OEM install config: [{"name", "mac"}], None when unreadable.
    Nothing else of that file is kept (it holds the cluster token and password hashes)."""
    try:
        import yaml
        doc = yaml.safe_load(text or "")
    except Exception:  # PyYAML missing or a file that is not YAML: unknown
        return None
    if not isinstance(doc, dict):
        return None

    def get(d, key):
        if not isinstance(d, dict):
            return None
        return next((v for k, v in d.items() if str(k).lower() == key), None)
    mgmt = get(get(doc, "install"), "managementinterface") or get(get(doc, "install"), "mgmtinterface")
    out = []
    for iface in get(mgmt, "interfaces") or []:
        if isinstance(iface, dict) and get(iface, "name"):
            out.append({"name": str(get(iface, "name")), "mac": str(get(iface, "hwaddr") or "").lower()})
    return out


def parse_host_extras(sc: "SupportConfig") -> dict:
    """0.13.0 supportconfig facts: links of network.txt, PID 1 resident memory (VmRSS of /proc/1/status,
    else the rss column of the ps listing, KiB), the mountinfo line count (/proc/1/mountinfo or
    /proc/self/mountinfo, else /proc/mounts, same number of lines for the host mount namespace), the
    loaded modules (one modinfo section each) and the module parameters of /etc/modprobe.d."""
    out: dict = {}
    for name in ("network.txt",):
        for head, body in sc.sections(name).items():
            if re.search(r"(^|/)ip\s+(-\S+\s+)*(link|-d link)(\s+show)?\s*$", head) or head.endswith(" link"):
                links = parse_ip_link(body)
                if links:
                    out["links"] = links
                    break
    status = next((b for h, b in sc.sections("basic-health-check.txt").items() if h.endswith("/proc/1/status")), None)
    m = VMRSS_RE.search(status or "")
    if m:
        out["pid1_rss_kib"] = int(m.group(1))
    else:
        for row in _ps_rows(sc.section("basic-health-check.txt", "/bin/ps axwwo", prefix=True)):
            if row[1] == "1" and row[PS_RSS_COLUMN].isdigit():
                out["pid1_rss_kib"] = int(row[PS_RSS_COLUMN])
                break
    for name in ("fs-diskio.txt", "basic-health-check.txt"):
        secs = sc.sections(name)
        body = next((b for h, b in secs.items() if h.endswith("/mountinfo")), None)
        if body is None:
            body = secs.get("/proc/mounts")
        if body is not None:
            out["mountinfo_lines"] = sum(1 for line in body.splitlines() if line.strip())
            break
    modules = [MODINFO_RE.match(h).group(1).replace("-", "_") for h in sc.sections("modules.txt") if MODINFO_RE.match(h)]
    if modules:
        out["kernel_modules"] = sorted(set(modules))
    modprobe = [b for h, b in sc.sections("modules.txt").items() if "/etc/modprobe.d/" in h]
    modprobe += [b for h, b in sc.sections("etc.txt").items() if "/etc/modprobe.d/" in h]
    out["modprobe_params"] = module_params(None, modprobe)
    out.update(parse_multipath_state(sc))
    return out


MAPPER_WWID_RE = re.compile(r"^(?:[0-9a-f]{16,}|mpath[a-z0-9]+)$")
UNITS_LISTED_RE = re.compile(r"^(\d+) loaded units listed", re.M)


def parse_multipath_state(sc: "SupportConfig") -> dict:
    """0.13.0 (HOST-MULTIPATH-RISK): multipathd_enabled (multipathd.service or .socket linked in a
    .wants directory of /etc/systemd), multipath_maps (dm-multipath maps of /dev/mapper, named by WWID or
    mpathN, partitions left out) and systemd_units (loaded units of `systemctl --all list-units`, which a
    support bundle's supportconfig cannot run: no system bus). A key is absent when its section is."""
    out: dict = {}
    listing = sc.section("systemd.txt", "/bin/ls -alR /etc/systemd", prefix=True)
    if listing is not None:
        enabled, in_wants = False, False
        for line in listing.splitlines():
            if line.endswith(":") and line.startswith("/"):
                in_wants = line[:-1].endswith((".wants", ".requires"))
            elif in_wants and re.search(r"\smultipathd\.(service|socket)(\s|$)", line):
                enabled = True
        out["multipathd_enabled"] = enabled
    mapper = next((b for h, b in sc.sections("fs-diskio.txt").items()
                   if h.startswith("/bin/ls -l") and h.rstrip("/").endswith("/dev/mapper")), None)
    if mapper is not None:
        names = [line.split()[-3] for line in mapper.splitlines() if " -> " in line and len(line.split()) >= 3]
        out["multipath_maps"] = sum(1 for n in names if MAPPER_WWID_RE.match(n))
    units = sc.section("systemd.txt", "/bin/systemctl --no-pager --all list-units")
    m = UNITS_LISTED_RE.search(units or "")
    if m:
        out["systemd_units"] = int(m.group(1))
    return out


# --- bundle walking --------------------------------------------------------------------------

class NodeTree:
    """The files of one node in a bundle: relative path -> (size, opener)."""

    def __init__(self, host: str):
        self.host = host
        self.files: Dict[str, Tuple[int, Callable[[], io.BufferedIOBase]]] = {}

    def add(self, rel: str, size: int, opener) -> None:
        self.files.setdefault(rel, (size, opener))

    def has_scc(self) -> bool:
        return any(SCC_RE.search(r) for r in self.files)


def _host_of(parts: List[str]) -> Optional[Tuple[str, str]]:
    """(host, path inside the host) for path parts under nodes/: <host>/(scc|configs|logs)/..., with
    any number of leading directories (a bundle extracted by hand adds one)."""
    for i in range(len(parts) - 1):
        if parts[i + 1] in NODE_PARTS and i + 2 < len(parts):
            return parts[i], "/".join(parts[i + 1:])
    return None


def _add_zip(trees: Dict[str, NodeTree], zf: zipfile.ZipFile, prefix: str, errors: List[dict], label: str) -> None:
    for info in zf.infolist():
        name = info.filename
        if info.is_dir() or not name.startswith(prefix):
            continue
        if not safe_name(name):
            errors.append(make_error("host_files_unsafe", "%s: unsafe member name refused: %r" % (label, name[:120]),
                                     kind="HostFiles"))
            continue
        hit = _host_of(name[len(prefix):].split("/"))
        if hit:
            trees.setdefault(hit[0], NodeTree(hit[0])).add(hit[1], info.file_size,
                                                           lambda zf=zf, info=info: zf.open(info))


def _open_nested_zip(data: bytes, label: str, errors: List[dict]) -> Optional[zipfile.ZipFile]:
    try:
        return zipfile.ZipFile(io.BytesIO(data))  # in memory: nothing to close
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        errors.append(make_error("host_files_unreadable", "%s: %s" % (label, exc), kind="HostFiles"))
        return None


def node_trees(path: str, errors: List[dict], opened: List[zipfile.ZipFile],
               nested: Optional[list] = None) -> Dict[str, NodeTree]:
    """Every node found under nodes/ of a bundle directory or zip, plain or as nested node zips.
    Zip files opened on disk are appended to opened: the caller closes them. Node zips nested in a
    zipped bundle are read into memory: with a `nested` list they are not read here but appended to
    it as (outer zip, member, label), for the caller to read one at a time (read_nested)."""
    trees: Dict[str, NodeTree] = {}
    if zipfile.is_zipfile(path):
        outer = zipfile.ZipFile(path)
        opened.append(outer)
        names = outer.namelist()
        roots = sorted({n[:n.index("nodes/") + 6] for n in names if "nodes/" in n
                        and (n.index("nodes/") == 0 or n[n.index("nodes/") - 1] == "/")}, key=len)
        for root in roots[:1]:
            for info in outer.infolist():
                rest = info.filename[len(root):]
                if info.filename.startswith(root) and rest.endswith(".zip") and "/" not in rest:
                    if not safe_name(info.filename):
                        continue
                    if info.file_size > MAX_NODE_ZIP:
                        errors.append(make_error("host_files_too_large", "%s: node archive above %d MiB"
                                                 % (rest, MAX_NODE_ZIP // 1048576), kind="HostFiles"))
                        continue
                    if nested is not None:
                        nested.append((outer, info, rest))
                        continue
                    inner = _open_nested_zip(outer.read(info), rest, errors)
                    if inner is not None:
                        _add_zip(trees, inner, "", errors, rest)
            _add_zip(trees, outer, root, errors, "bundle")
        return trees
    root = None
    for dirpath, dirnames, _ in os.walk(path):
        if "nodes" in dirnames and "yamls" in dirnames:
            root = os.path.join(dirpath, "nodes")
            break
    if root is None and os.path.isdir(os.path.join(path, "nodes")):
        root = os.path.join(path, "nodes")
    if root is None:
        return trees
    for entry in sorted(os.listdir(root)):
        full = os.path.join(root, entry)
        if entry.endswith(".zip") and _regular_size(full) is not None:
            size = _regular_size(full)
            if size > MAX_NODE_ZIP:
                errors.append(make_error("host_files_too_large", "%s: node archive above %d MiB"
                                         % (entry, MAX_NODE_ZIP // 1048576), kind="HostFiles"))
                continue
            try:
                inner = zipfile.ZipFile(full)
            except (zipfile.BadZipFile, OSError) as exc:
                errors.append(make_error("host_files_unreadable", "%s: %s" % (entry, exc), kind="HostFiles"))
                continue
            opened.append(inner)
            _add_zip(trees, inner, "", errors, entry)
    for dirpath, _, files in os.walk(root):
        rel_parts = os.path.relpath(dirpath, root).split(os.sep)
        for name in files:
            hit = _host_of(rel_parts + [name])
            if hit:
                full = os.path.join(dirpath, name)
                size = _regular_size(full)
                if size is None:  # a symlink, device, FIFO or socket is never opened
                    if os.path.lexists(full):
                        errors.append(make_error("host_files_unsafe", "%s: %s is not a regular file, skipped"
                                                 % (hit[0], hit[1]), kind="HostFiles", target=hit[0]))
                    continue
                trees.setdefault(hit[0], NodeTree(hit[0])).add(hit[1], size, lambda full=full: _open_regular(full))
    return trees


def _regular_size(path: str) -> Optional[int]:
    """Size of a regular file, None for anything else (symlinks are not followed)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def _open_regular(path: str):
    """Open a file that was a regular file when listed, refusing it if it has since become a symlink
    or a special file (O_NOFOLLOW, O_NONBLOCK: a FIFO swapped in does not block)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("%s is not a regular file" % os.path.basename(path))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _read_small(tree: NodeTree, rel: str) -> Optional[str]:
    size, opener = tree.files[rel]
    if size > MAX_SMALL:
        return None
    try:
        with opener() as fh:
            return fh.read(MAX_SMALL).decode("utf-8", "replace")
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return None


def _bounded_blocks(tree: NodeTree, rel: str):
    """Byte blocks of one file, never past the size recorded when the bundle was listed."""
    size, opener = tree.files[rel]
    with opener() as fh:
        left = size
        while left > 0:
            block = fh.read(min(KERNEL_CHUNK, left))
            if not block:
                return
            left -= len(block)
            yield block


def _kernel_sources(tree: NodeTree, rels: List[str]):
    """(one byte-block iterator per kernel log read, oldest first: kernel.log.2, kernel.log.1, kernel.log;
    the logs left out for their size)."""
    def rank(rel):
        m = re.search(r"\.(\d+)$", rel)
        return -int(m.group(1)) if m else 0
    kept = [rel for rel in sorted(rels, key=rank) if tree.files[rel][0] <= MAX_KERNEL_LOG]
    return [_bounded_blocks(tree, rel) for rel in kept], [rel for rel in sorted(rels) if rel not in kept]


def read_node(tree: NodeTree, capture: Optional[str]) -> Tuple[dict, List[dict]]:
    """Facts of one node and its partial errors (kind HostFiles, target the host)."""
    facts: dict = {"bundle_parts": []}
    errors: List[dict] = []
    host = tree.host

    def err(code, message):
        errors.append(make_error(code, "%s: %s" % (host, message), kind="HostFiles", target=host))

    scc = sorted(r for r in tree.files if SCC_RE.search(r))
    if scc:
        size, opener = tree.files[scc[0]]
        if size > MAX_ARCHIVE:
            err("host_files_too_large", "supportconfig archive above %d MiB" % (MAX_ARCHIVE // 1048576))
        else:
            try:
                with opener() as fh:
                    data = fh.read(MAX_ARCHIVE + 1)
                sc = read_supportconfig(data, streamed={"messages.txt": parse_journal, "boot.txt": parse_boot})
                del data
                facts.update(parse_supportconfig(sc))
                for code, message in sc.problems:
                    err(code, message)
                del sc
                facts["bundle_parts"].append("supportconfig")
            except UnsafeArchive as exc:
                err("host_files_unsafe" if "unsafe" in str(exc) else "host_files_unreadable", str(exc))
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                err("host_files_unreadable", "supportconfig: %s" % exc)
    logs = [r for r in tree.files if KERNEL_LOG_RE.search(r)]
    if logs:
        sources, skipped = _kernel_sources(tree, logs)
        for rel in skipped:
            err("host_files_too_large", "%s above %d MiB, not read" % (rel, MAX_KERNEL_LOG // 1048576))
        current = [r for r in logs if re.search(r"(^|/)kernel\.log$", r)]
        if not current:
            facts["kernel_log_incomplete"] = "current kernel.log absent (only rotated logs)"
        elif current[0] in skipped:
            facts["kernel_log_incomplete"] = "current kernel.log not read (above %d MiB)" % (MAX_KERNEL_LOG // 1048576)
        try:
            if sources:
                kernel = parse_kernel_log(sources[0], capture, *sources[1:])
                facts.update(kernel)
                facts["bundle_parts"].append("kernel log")
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            facts.pop("kernel_events", None)
            for key in ("kernel_link_flaps", "kernel_link_times", "kernel_event_times", "kernel_oom_kills",
                        "kernel_qemu_oom_dropped"):
                facts.pop(key, None)
            err("host_files_unreadable", "kernel log: %s" % exc)
        except Exception as exc:  # a parser bug or an unexpected layout: the other host data is kept
            facts.pop("kernel_events", None)
            for key in ("kernel_link_flaps", "kernel_link_times", "kernel_event_times", "kernel_oom_kills",
                        "kernel_qemu_oom_dropped"):
                facts.pop(key, None)
            err("host_files_unreadable", "kernel log parser failed: %s" % _exc_text(exc))
    runtime = sorted(r for r in tree.files if RUNTIME_LOG_RE.search(r) and tree.files[r][0] <= MAX_KERNEL_LOG)
    if runtime:
        try:
            found = parse_runtime_logs([(rel, _bounded_blocks(tree, rel)) for rel in runtime])
            facts["runtime_erofs"] = found["runtime_erofs"]
            # only the sandboxes of pods whose qemu the OOM killer chose are kept (VM-QEMU-OOM)
            killed = {k.get("pod_uid") for k in facts.get("kernel_oom_kills") or [] if k.get("pod_uid")}
            facts["launcher_sandboxes"] = {u: n for u, n in found["launcher_sandboxes"].items() if u in killed}
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            err("host_files_unreadable", "runtime logs: %s" % exc)
        except Exception as exc:  # a parser bug: the other host data is kept
            err("host_files_unreadable", "runtime log parser failed: %s" % _exc_text(exc))
    # event times of the timeline: link downs per interface from the source the flap count is taken from
    journal_flaps, kernel_flaps = facts.get("journal_link_flaps"), facts.get("kernel_link_flaps")
    times = event_times(facts.pop("journal_event_times", None), facts.pop("journal_link_times", None), journal_flaps,
                        facts.pop("kernel_event_times", None), facts.pop("kernel_link_times", None), kernel_flaps)
    if times is not None:
        facts["event_times"] = times
    # link flaps: journal and kernel log overlap, merged per interface; NIC firmware: the last boot
    flaps = merge_link_flaps(facts.pop("journal_link_flaps", None), facts.pop("kernel_link_flaps", None))
    if flaps is not None:
        facts["link_flaps"] = flaps
    firmware = last_boot_firmware(facts.pop("boot_nic_firmware", None), facts.pop("journal_nic_firmware", None),
                                  facts.pop("kernel_nic_firmware", None))
    if firmware is not None:
        facts["nic_firmware"] = firmware
    oem = []
    for rel in sorted(r for r in tree.files if OEM_RE.search(r)):
        name = OEM_RE.search(rel).group(2)
        if name in OEM_IGNORED or rel.count("/") > 2:
            continue
        text = _read_small(tree, rel)
        oem.append({"name": name, "categories": oem_categories(text) if text is not None else []})
    if any(OEM_RE.search(r) or r.startswith("configs/") for r in tree.files):
        facts["oem_files"] = oem
        facts["bundle_parts"].append("OEM files")
    for rel in tree.files:
        if RESERVED_RE.search(rel):
            text = _read_small(tree, rel)
            if text:
                facts.setdefault("kubelet_reserved", {}).update(parse_reserved(text))
        elif GRUBENV_RE.search(rel):
            text = _read_small(tree, rel)
            if text is not None:
                facts["oem_kernel_args"] = parse_grubenv(text)
        elif HARVESTER_CONFIG_RE.search(rel):
            found = harvester_config_interfaces(_read_small(tree, rel) or "")
            if found is not None:
                facts["mgmt_interfaces"] = found
        elif RELEASE_RE.search(rel) and "harvester_version" not in facts:
            text = _read_small(tree, rel)
            m = re.search(r"^harvester:\s*['\"]?([^'\"\s]+)", text or "", re.M)
            if m:
                facts["harvester_version"] = m.group(1)
    _derive_host_extras(facts)
    return facts, errors


def _derive_host_extras(facts: dict) -> None:
    """ifname pins and module parameters, from the kernel command line and the OEM kernel arguments
    (the OEM ones apply at the next boot; the running command line usually holds them already)."""
    cmd, oem = facts.get("cmdline"), facts.get("oem_kernel_args")
    if cmd is not None or oem is not None:
        facts["ifname_pins"] = ifname_pins(cmd, oem)
    if cmd is not None or "modprobe_params" in facts:
        params = facts.pop("modprobe_params", {}) or {}
        for module, values in module_params(cmd).items():
            params.setdefault(module, {}).update(values)
        facts["module_params"] = params
    else:
        facts.pop("modprobe_params", None)


def _read_node_safe(tree: NodeTree, capture: Optional[str]) -> Tuple[dict, List[dict]]:
    """read_node, an unexpected failure of one node recorded as its error instead of stopping the audit."""
    try:
        return read_node(tree, capture)
    except Exception as exc:
        return {"bundle_parts": []}, [make_error("host_files_unreadable", "%s: host files not read: %s"
                                                 % (tree.host, _exc_text(exc)), kind="HostFiles", target=tree.host)]


def _workers(workers: Optional[int]) -> int:
    if workers is None:
        try:
            workers = int(os.environ.get("HARVESTER_REPORTS_NODE_WORKERS", WORKERS))
        except ValueError:
            workers = WORKERS
    return max(1, workers)


def load_bundle_hosts(path: str, capture: Optional[str] = None,
                      workers: Optional[int] = None) -> Tuple[Dict[str, dict], List[dict]]:
    """{host name as in the bundle: facts} and partial errors, for every node of the bundle. Nodes are
    read by a few worker threads (WORKERS); a node zip nested in a zipped bundle is loaded by the
    worker that reads it and released after, never all of them at once."""
    errors: List[dict] = []
    opened: List[zipfile.ZipFile] = []
    nested: list = []
    results: Dict[str, Tuple[dict, List[dict]]] = {}
    try:
        trees = node_trees(path, errors, opened, nested)
        pool_size = _workers(workers)
        lock = threading.Lock()

        def read_nested(item):
            outer, info, label = item
            inner = _open_nested_zip(outer.read(info), label, errors)
            local: Dict[str, NodeTree] = {}
            if inner is not None:
                _add_zip(local, inner, "", errors, label)
            out = []
            for host, tree in local.items():
                with lock:  # plain files of the same host in the outer zip complete it
                    plain = trees.pop(host, None)
                for rel, entry in (plain.files.items() if plain else ()):
                    tree.add(rel, *entry)
                out.append((host, _read_node_safe(tree, capture)))
            return out
        with ThreadPoolExecutor(max_workers=max(1, min(pool_size, len(nested) or 1))) as pool:
            for out in pool.map(read_nested, nested):
                for host, res in out:
                    results.setdefault(host, res)
        with ThreadPoolExecutor(max_workers=max(1, min(pool_size, len(trees) or 1))) as pool:
            for host, res in pool.map(lambda t: (t.host, _read_node_safe(t, capture)), list(trees.values())):
                results.setdefault(host, res)
    except (OSError, zipfile.BadZipFile) as exc:
        return {}, errors + [make_error("host_files_unreadable", "nodes of the bundle: %s" % exc, kind="HostFiles")]
    finally:
        for zf in opened:
            zf.close()
    hosts: Dict[str, dict] = {}
    for host in sorted(results):
        hosts[host], errs = results[host]
        errors.extend(errs)
    return hosts, errors
