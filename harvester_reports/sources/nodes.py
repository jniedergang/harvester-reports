"""Host data of a support bundle: the supportconfig archive, OEM files and kernel logs of each node.

Everything is read in memory and read-only: a supportconfig archive (.txz) is streamed with
tarfile, nothing is ever extracted to disk, member names that are absolute or contain ".." are
refused, and sizes are capped (a nested node zip, an archive, a member, a kernel log). Only the
files the host rules need are kept, and only their needed sections are parsed (lazily, by their
`# <command or file>` header). Secrets of the node configuration (harvester.config, tokens) are
never read: OEM files are reduced to their name and the categories of what they configure.
"""
import bisect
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
          "fs-smartmon.txt", "systemd.txt", "etc.txt")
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
OEM_RE = re.compile(r"(^|/)configs/oem/([^/]+\.ya?ml)$")
RESERVED_RE = re.compile(r"(^|/)configs/etc/rancher/rke2/config\.yaml\.d/[^/]*reserved[^/]*\.ya?ml$")
RELEASE_RE = re.compile(r"(^|/)configs/etc/harvester-release\.yaml$")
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
                       max_members: Optional[int] = None, max_total: Optional[int] = None) -> SupportConfig:
    """Stream a supportconfig .txz held in memory; keep only the wanted files (by base name). The
    tar headers are walked directly (tarfile's own stream mode is several times slower on the
    gigabytes of a large boot.txt, which is skipped unread). GNU long name / long link and pax
    headers (path, size) are applied to the next member. An unsafe member name or an unreadable
    stream refuses the archive (UnsafeArchive); a resource limit (a kept file above max_member, more
    than max_members members, more than max_total decompressed bytes) keeps what was read and is
    recorded in SupportConfig.problems as (error code, message)."""
    if len(data) > MAX_ARCHIVE:
        raise UnsafeArchive("supportconfig archive above %d MiB" % (MAX_ARCHIVE // 1048576))
    wanted = set(wanted)
    max_member = MAX_MEMBER if max_member is None else max_member
    max_members = MAX_MEMBERS if max_members is None else max_members
    files: Dict[str, str] = {}
    problems: List[Tuple[str, str]] = []
    stream = _XzStream(data, MAX_DECOMPRESSED if max_total is None else max_total)
    pending: Dict[str, str] = {}  # extended header values for the next member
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
    return sc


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
    """Host facts from one supportconfig; a missing section leaves its facts out (rules say na)."""
    out: dict = {"sections": {}}

    def note(key, present):
        out["sections"][key] = bool(present)

    lscpu = sc.section("hardware.txt", "/bin/lscpu") or sc.section("hardware.txt", "lscpu", prefix=True)
    note("lscpu", lscpu)
    if lscpu:
        out.update(parse_lscpu(lscpu))
    cmdline = sc.section("hardware.txt", "/proc/cmdline")
    note("cmdline", cmdline is not None)
    if cmdline is not None:
        out["cmdline"] = cmdline.strip().splitlines()[0].strip() if cmdline.strip() else ""
    out.update(parse_cpupower(sc.section("hardware.txt", "cpupower frequency-info"),
                              sc.section("hardware.txt", "cpupower idle-info")))
    note("cpupower", "governor" in out or "cstates" in out)
    meminfo = sc.section("memory.txt", "/proc/meminfo")
    note("meminfo", meminfo)
    if meminfo:
        out.update(parse_meminfo(meminfo))
    thp = sc.section("memory.txt", "/sys/kernel/mm/transparent_hugepage/enabled")
    note("thp", thp is not None)
    if selected(thp):
        out["thp"] = selected(thp)
    sysctl = sc.section("memory.txt", "/sbin/sysctl -a", prefix=True)
    note("sysctl", sysctl)
    if sysctl:
        out["sysctl"] = parse_sysctl(sysctl)
    lsblk = sc.section("fs-diskio.txt", "/bin/lsblk", prefix=True)
    note("lsblk", lsblk)
    if lsblk:
        disks, out["dm_schedulers"] = parse_lsblk(lsblk)
        smart = parse_smart(sc)
        for d in disks:
            d["smart"] = smart.get(d["name"], "")
        out["disks"] = group_disks(disks)
    note("iscsi", "fs-iscsi.txt" in sc.files)
    if "fs-iscsi.txt" in sc.files:
        out.update(parse_iscsi(sc))
    note("etc", "etc.txt" in sc.files)
    if "etc.txt" in sc.files:
        confs = _multipath_confs(sc)
        out["multipath"] = merge_multipath(confs) if confs else None
    td = sc.section("systemd.txt", "/bin/timedatectl", prefix=True)
    note("timedatectl", td)
    if td:
        out.update(parse_timedatectl(td))
    out.update(parse_basic_environment(sc))
    return out


# --- kernel log ------------------------------------------------------------------------------

MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                       "Dec"), 1)}
SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d)")
ISO_TS = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")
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
)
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
}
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


def _stamp(line: str, year: int) -> Optional[str]:
    m = ISO_TS.match(line)
    if m:
        return "%sT%sZ" % (m.group(1), m.group(2))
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
                    for match in device_re.finditer(block, 0, end):
                        name = _base_disk(match.group(1).decode("ascii", "replace"))
                        if name in devices or len(devices) < MAX_KERNEL_DEVICES:
                            devices[name] = devices.get(name, 0) + 1
            i = block.rfind(SWITCHED, 0, end)
            if i >= 0:
                cm = CLOCKSOURCE_RE.search(_line_at(block, i))
                if cm:
                    clocksource = cm.group(1)
        ts = stamp(last_line.decode("utf-8", "replace")) if last_line else None
        if ts:
            window.append(ts)
    out = {"kernel_events": events, "kernel_log_window": [min(window), max(window)] if window else ["", ""]}
    if clocksource:
        out["clocksource"] = clocksource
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
                sc = read_supportconfig(data)
                del data
                for code, message in sc.problems:
                    err(code, message)
                facts.update(parse_supportconfig(sc))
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
                if "clocksource" in kernel and "clocksource" in facts:
                    kernel.pop("clocksource")
                facts.update(kernel)
                facts["bundle_parts"].append("kernel log")
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            facts.pop("kernel_events", None)
            err("host_files_unreadable", "kernel log: %s" % exc)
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
        elif RELEASE_RE.search(rel) and "harvester_version" not in facts:
            text = _read_small(tree, rel)
            m = re.search(r"^harvester:\s*['\"]?([^'\"\s]+)", text or "", re.M)
            if m:
                facts["harvester_version"] = m.group(1)
    return facts, errors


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
                out.append((host, read_node(tree, capture)))
            return out
        with ThreadPoolExecutor(max_workers=max(1, min(pool_size, len(nested) or 1))) as pool:
            for out in pool.map(read_nested, nested):
                for host, res in out:
                    results.setdefault(host, res)
        with ThreadPoolExecutor(max_workers=max(1, min(pool_size, len(trees) or 1))) as pool:
            for host, res in pool.map(lambda t: (t.host, read_node(t, capture)), list(trees.values())):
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
