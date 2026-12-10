"""Known issues as data (0.13.0): a YAML table of issues tied to a version range and a condition,
evaluated like rules. The built-in table ships in the package (data/known_issues.yaml); --known-issues
FILE replaces it, so a new entry needs no new release. The schema is documented in
docs/known-issues.md.

Evaluation of one entry, three-valued (missing data is never a pass):
- finding when every listed version range holds and the condition holds;
- pass when a listed component's version is known and outside its range, or the condition is known false;
- na otherwise.
"""
import os
import pkgutil
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from harvester_reports.errors import ConfigError, make_error, read_error_reason

SCHEMA = 1
BUILTIN = "data/known_issues.yaml"
SEVERITIES = ("critical", "warning", "info")
COMPONENTS = ("harvester", "longhorn", "rke2", "kernel")
ID_RE = re.compile(r"^KI-[A-Z0-9][A-Z0-9-]*$")
SCOPE = "known issue"
ENTRY_KEYS = {"id", "severity", "title", "description", "versions", "condition", "refs", "fixed_in", "fix",
              "upgrade_blocker"}
COUNTS = ("vms", "images", "volumes")
ERROR_CODE = "known_issues_invalid"

# --- versions ----------------------------------------------------------------------------------

SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
CONSTRAINT_RE = re.compile(r"^(>=|<=|==|!=|>|<|=)?\s*(v?\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?)$")


def parse_version(text, component: str = "harvester") -> Optional[Tuple]:
    """A comparable version: Harvester, Longhorn and RKE2 need a semantic version (a dev build such as
    v1.8-head is unknown); a pre-release sorts before its release. A kernel version is every number
    of its release string (6.4.0-150600.23.53-default -> 6, 4, 0, 150600, 23, 53)."""
    s = str(text or "").strip()
    if component == "kernel":
        nums = re.findall(r"\d+", s.split("-default")[0])
        return tuple(int(n) for n in nums) + (1,) if nums else None
    m = SEMVER_RE.match(s)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if m.group(4) else 1)


def _pad(a: Tuple, b: Tuple) -> Tuple[Tuple, Tuple]:
    # the last element is the release marker: pad the numbers before it
    na, nb = list(a[:-1]), list(b[:-1])
    width = max(len(na), len(nb))
    return tuple(na + [0] * (width - len(na))) + a[-1:], tuple(nb + [0] * (width - len(nb))) + b[-1:]


def _constraint_version(text: str, component: str) -> Optional[Tuple]:
    if component == "kernel":
        return parse_version(text, component)
    t = text.lstrip("v")
    parts = t.split("-", 1)[0].split(".")
    while len(parts) < 3:
        parts.append("0")
    return parse_version(".".join(parts[:3]) + ("-" + t.split("-", 1)[1] if "-" in t else ""), component)


def parse_range(text: str, component: str) -> List[Tuple[str, Tuple]]:
    """">=1.7.0 <1.8.0" -> [(">=", v), ("<", v)]; a bare version means ==. ValueError when unreadable."""
    out = []
    for token in re.findall(r"(?:>=|<=|==|!=|>|<|=)?\s*v?\d[\w.+-]*", str(text)):
        m = CONSTRAINT_RE.match(token.strip())
        version = _constraint_version(m.group(2), component) if m else None
        if version is None:
            raise ValueError("unreadable version constraint %r" % token.strip())
        out.append((m.group(1) or "==", version))
    if not out or re.sub(r"(?:>=|<=|==|!=|>|<|=)?\s*v?\d[\w.+-]*|\s", "", str(text)):
        raise ValueError("unreadable version range %r" % text)
    return out


def in_range(version: Tuple, constraints) -> bool:
    for op, bound in constraints:
        a, b = _pad(version, bound)
        if op in ("==", "="):
            # == 1.7.0 also matches its pre-releases? no: an exact release
            ok = a == b
        else:
            ok = {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b, "!=": a != b}[op]
        if not ok:
            return False
    return True


def component_versions(cluster, component: str) -> Optional[List[str]]:
    """The versions of a component in the cluster (several for RKE2 and the kernel, one per node), None
    when unknown."""
    if component == "harvester":
        return [cluster.version] if cluster.version else None
    if component == "longhorn":
        value = cluster.setting("longhorn", "current-longhorn-version")
        return [value] if value else None
    key = "kubelet" if component == "rke2" else "kernel"
    found = sorted({n.get(key) for n in cluster.nodes if n.get(key)})
    return found or None


def versions_state(cluster, versions: Dict[str, List[list]]) -> Tuple[Optional[bool], str]:
    """(True every component in range | False one known out of range | None unknown, evidence)."""
    state, notes = True, []
    for component, ranges in versions.items():
        found = component_versions(cluster, component)
        parsed = [parse_version(v, component) for v in found or []]
        if not found or any(p is None for p in parsed):
            notes.append("%s version %s" % (component, "unknown" if not found else "not comparable (%s)"
                                            % ", ".join(found)))
            state = None if state is not False else False
            continue
        hits = [v for v, p in zip(found, parsed) if any(in_range(p, r) for r in ranges)]
        if not hits:
            notes.append("%s %s outside the affected range" % (component, ", ".join(found)))
            state = False
        else:
            notes.append("%s %s in the affected range" % (component, ", ".join(hits)))
    return state, "; ".join(notes)


# --- conditions --------------------------------------------------------------------------------

def _kind_names():
    from harvester_reports.snapshot import SLIM_KINDS
    return SLIM_KINDS


def _get_path(obj, path: str):
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _match_value(value, cond: dict) -> bool:
    if "equals" in cond:
        return _norm(value) == _norm(cond["equals"])
    if "in" in cond:
        return _norm(value) in [_norm(x) for x in cond["in"]]
    return bool(str(value or "").strip()) == bool(cond.get("non_empty", True))


def _norm(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _objects(cluster, cond):
    items = cluster.kind_items(cond["kind"])
    if items is None:
        return None
    return [o for o in items
            if ("name" not in cond or (o.get("metadata") or {}).get("name") == cond["name"])
            and ("namespace" not in cond or (o.get("metadata") or {}).get("namespace") == cond["namespace"])]


def _c_setting(cluster, vms, c):
    value = cluster.setting(c.get("source", "harvester"), c["name"])
    if value is None:
        return None, "%s settings not read" % c.get("source", "harvester")
    hit = _match_value(value, c)
    shown = "set" if value == "<set>" else (repr(value[:60]) if value else "empty")
    return hit, "setting %s %s" % (c["name"], shown)


def _c_addon(cluster, vms, c):
    name = c if isinstance(c, str) else c["name"]
    items = cluster.kind_items("Addon")
    if items is None:
        return None, "add-ons not read"
    on = [a for a in items if (a.get("metadata") or {}).get("name") == name and (a.get("spec") or {}).get("enabled")]
    return bool(on), "add-on %s %s" % (name, "enabled" if on else "not enabled")


def _c_kind_present(cluster, vms, c):
    found = _objects(cluster, c)
    what = c["kind"] + (" " + c["name"] if "name" in c else "")
    if found is None:
        return None, "%s not read" % c["kind"]
    return bool(found), "%s %s" % (what, "present" if found else "absent")


def _c_field_equals(cluster, vms, c):
    found = _objects(cluster, c)
    if found is None:
        return None, "%s not read" % c["kind"]
    hits = [o for o in found if _match_value(_get_path(o, c["field"]), c)]
    return bool(hits), "%s %s %s on %d of %d object(s)" % (
        c["kind"], c["field"], "matches" if hits else "does not match", len(hits), len(found))


def _c_module_param(cluster, vms, c):
    modules = [c["module"]] if isinstance(c["module"], str) else list(c["module"])
    modules = [m.replace("-", "_") for m in modules]
    want, default = _norm(c["equals"]), c.get("default")
    hosts, unknown = [], 0
    for h in cluster.hosts:
        if h.kernel_modules is None:
            unknown += 1
            continue
        for m in modules:
            if m not in h.kernel_modules:
                continue
            value = ((h.module_params or {}).get(m) or {}).get(c["param"], default)
            if value is None:
                unknown += 1
            elif _norm(value) == want:
                hosts.append("%s (%s.%s=%s)" % (h.name, m, c["param"], value))
    if hosts:
        return True, "on %s" % ", ".join(hosts[:5]) + (" and %d more" % (len(hosts) - 5) if len(hosts) > 5 else "")
    if unknown or not cluster.hosts:
        return None, "module parameters unknown on %d host(s)" % (unknown or len(cluster.hosts))
    return False, "%s %s not %s on any host" % ("/".join(modules), c["param"], c["equals"])


def _c_node_arch(cluster, vms, c):
    wanted = [c] if isinstance(c, str) else list(c.get("in") or [])
    archs = sorted({n["labels"].get("kubernetes.io/arch", "") for n in cluster.nodes})
    if not cluster.nodes or "" in archs:
        return None, "node architecture unknown"
    hit = [a for a in archs if a in wanted]
    return bool(hit), "node architecture %s" % ", ".join(archs)


def _c_count_above(cluster, vms, c):
    what = c["what"]
    # images: Harvester VM images are Longhorn backing images; volumes: Longhorn volumes
    n = len(vms) if what == "vms" else cluster.kinds_count.get(
        "LonghornBackingImage" if what == "images" else "LonghornVolume")
    if n is None:
        return None, "%s not read" % what
    return n > int(c["value"]), "%d %s (threshold %s)" % (n, what, c["value"])


def _c_version_in(cluster, vms, c):
    ranges = [parse_range(r, "harvester") for r in (c if isinstance(c, list) else [c])]
    return versions_state(cluster, {"harvester": ranges})


def _c_all(cluster, vms, c):
    results = [evaluate(cluster, vms, x) for x in c]
    if any(r[0] is False for r in results):
        return False, "; ".join(r[1] for r in results if r[0] is False)
    if any(r[0] is None for r in results):
        return None, "; ".join(r[1] for r in results if r[0] is None)
    return True, "; ".join(r[1] for r in results)


def _c_any(cluster, vms, c):
    results = [evaluate(cluster, vms, x) for x in c]
    if any(r[0] is True for r in results):
        return True, "; ".join(r[1] for r in results if r[0] is True)
    if any(r[0] is None for r in results):
        return None, "; ".join(r[1] for r in results if r[0] is None)
    return False, "; ".join(r[1] for r in results)


def _c_not(cluster, vms, c):
    state, text = evaluate(cluster, vms, c)
    return (None if state is None else not state), "not (%s)" % text


CONDITIONS: Dict[str, Callable] = {
    "all": _c_all, "any": _c_any, "not": _c_not, "setting": _c_setting, "addon_enabled": _c_addon,
    "kind_present": _c_kind_present, "field_equals": _c_field_equals, "host_module_param": _c_module_param,
    "node_arch": _c_node_arch, "count_above": _c_count_above, "harvester_version_in": _c_version_in,
}


def evaluate(cluster, vms, cond) -> Tuple[Optional[bool], str]:
    """(True | False | None, evidence) of a validated condition."""
    (key, value), = cond.items()
    return CONDITIONS[key](cluster, vms, value)


# --- validation --------------------------------------------------------------------------------

def _check_value_test(c: dict, where: str, sensitive_ok: bool = True) -> None:
    tests = [k for k in ("equals", "in", "non_empty") if k in c]
    if len(tests) != 1:
        raise ValueError("%s needs exactly one of equals, in, non_empty" % where)
    if "in" in c and not isinstance(c["in"], list):
        raise ValueError("%s: in must be a list" % where)
    if "non_empty" in c and not isinstance(c["non_empty"], bool):
        raise ValueError("%s: non_empty must be true or false" % where)
    if not sensitive_ok and tests[0] != "non_empty":
        raise ValueError("%s: a credential-bearing setting supports non_empty only" % where)


def _need(c, keys, where, optional=()):
    if not isinstance(c, dict):
        raise ValueError("%s must be a mapping" % where)
    missing = [k for k in keys if k not in c]
    extra = [k for k in c if k not in set(keys) | set(optional)]
    if missing or extra:
        raise ValueError("%s: %s" % (where, "missing " + ", ".join(missing) if missing else "unknown key "
                                     + ", ".join(map(str, extra))))


def validate_condition(cond, where: str = "condition") -> None:
    from harvester_reports.model import SENSITIVE_SETTINGS
    if not isinstance(cond, dict) or len(cond) != 1:
        raise ValueError("%s must be a mapping with exactly one key" % where)
    (key, c), = cond.items()
    where = "%s.%s" % (where, key)
    if key not in CONDITIONS:
        raise ValueError("%s: unknown condition (known: %s)" % (where, ", ".join(sorted(CONDITIONS))))
    if key in ("all", "any"):
        if not isinstance(c, list) or not c:
            raise ValueError("%s must be a non-empty list" % where)
        for i, sub in enumerate(c):
            validate_condition(sub, "%s[%d]" % (where, i))
    elif key == "not":
        validate_condition(c, where)
    elif key == "setting":
        _need(c, ("name",), where, ("source", "equals", "in", "non_empty"))
        if c.get("source", "harvester") not in ("harvester", "longhorn"):
            raise ValueError("%s: source must be harvester or longhorn" % where)
        _check_value_test(c, where, c["name"] not in SENSITIVE_SETTINGS.get(c.get("source", "harvester"), ()))
    elif key == "addon_enabled":
        if not (isinstance(c, str) and c) and not (isinstance(c, dict) and set(c) == {"name"}):
            raise ValueError("%s takes an add-on name" % where)
    elif key in ("kind_present", "field_equals"):
        if key == "kind_present":
            _need(c, ("kind",), where, ("name", "namespace"))
        else:
            _need(c, ("kind", "field"), where, ("name", "namespace", "equals", "in", "non_empty"))
            _check_value_test(c, where)
        if c["kind"] not in _kind_names():
            raise ValueError("%s: kind must be one of %s" % (where, ", ".join(_kind_names())))
    elif key == "host_module_param":
        _need(c, ("module", "param", "equals"), where, ("default",))
        if not (isinstance(c["module"], str) or (isinstance(c["module"], list) and c["module"])):
            raise ValueError("%s: module is a name or a list of names" % where)
    elif key == "node_arch":
        if not (isinstance(c, str) or (isinstance(c, dict) and set(c) == {"in"} and isinstance(c["in"], list))):
            raise ValueError("%s takes an architecture or {in: [...]}" % where)
    elif key == "count_above":
        _need(c, ("what", "value"), where)
        if c["what"] not in COUNTS or isinstance(c["value"], bool) or not isinstance(c["value"], int):
            raise ValueError("%s: what is one of %s and value an integer" % (where, ", ".join(COUNTS)))
    elif key == "harvester_version_in":
        for r in (c if isinstance(c, list) else [c]):
            parse_range(r, "harvester")


def validate_entry(e) -> dict:
    """The entry with defaults filled and ranges parsed; ValueError naming the first problem."""
    if not isinstance(e, dict):
        raise ValueError("an entry must be a mapping")
    extra = sorted(str(k) for k in set(e) - ENTRY_KEYS)
    if extra:
        raise ValueError("unknown key(s) %s" % ", ".join(extra))
    for k in ("id", "severity", "title"):
        if not isinstance(e.get(k), str) or not e[k].strip():
            raise ValueError("missing %s" % k)
    if not ID_RE.match(e["id"]):
        raise ValueError("id must look like KI-SOME-NAME")
    if e["severity"] not in SEVERITIES:
        raise ValueError("severity must be one of %s" % ", ".join(SEVERITIES))
    versions = e.get("versions") or {}
    if not isinstance(versions, dict):
        raise ValueError("versions must map a component to a list of ranges")
    parsed = {}
    for comp, ranges in versions.items():
        if comp not in COMPONENTS:
            raise ValueError("unknown component %r (known: %s)" % (comp, ", ".join(COMPONENTS)))
        ranges = [ranges] if isinstance(ranges, str) else ranges
        if not isinstance(ranges, list) or not ranges:
            raise ValueError("versions.%s must be a non-empty list of ranges" % comp)
        parsed[comp] = [parse_range(r, comp) for r in ranges]
    if "condition" in e:
        validate_condition(e["condition"])
    elif not parsed:
        raise ValueError("an entry needs versions, a condition, or both")
    refs = e.get("refs") or []
    if not isinstance(refs, list) or not all(isinstance(r, str) and r.startswith(("https://", "http://")) for r in refs):
        raise ValueError("refs must be a list of http(s) URLs")
    if not isinstance(e.get("upgrade_blocker", False), bool):
        raise ValueError("upgrade_blocker must be true or false")
    for k in ("fixed_in", "fix", "description"):
        if k in e and not isinstance(e[k], str):
            raise ValueError("%s must be a string" % k)
    return dict(e, _versions=parsed, refs=list(refs), upgrade_blocker=bool(e.get("upgrade_blocker", False)))


# --- table -------------------------------------------------------------------------------------

@dataclass
class KnownIssuesTable:
    source: str  # "built-in" | "file"
    path: str = ""  # file name (basename) of a replaced table
    version: str = ""
    entries: List[dict] = field(default_factory=list)  # validated entries
    errors: List[dict] = field(default_factory=list)  # one structured error per invalid entry

    def info(self) -> dict:
        """What the report shows and report.json records about the table used."""
        return {"source": self.source, "file": self.path, "version": self.version, "schema": SCHEMA,
                "entries": len(self.entries), "skipped": len(self.errors)}

    def rules(self) -> list:
        return [entry_rule(e) for e in self.entries]


def _parse_table(text: str, source: str, path: str = "") -> KnownIssuesTable:
    try:
        import yaml
    except ImportError:
        raise ConfigError("the known issues table needs PyYAML (pip install pyyaml)")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError("cannot read known issues %s: %s" % (path or source, read_error_reason(exc)))
    if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
        raise ConfigError("known issues %s: expected a mapping with an entries list" % (path or source))
    if doc.get("schema") != SCHEMA:
        raise ConfigError("known issues %s: unsupported schema %r (this version reads %d)"
                          % (path or source, doc.get("schema"), SCHEMA))
    table = KnownIssuesTable(source=source, path=os.path.basename(path), version=str(doc.get("version") or ""))
    seen = set()
    for i, raw in enumerate(doc["entries"]):
        label = raw.get("id") if isinstance(raw, dict) and isinstance(raw.get("id"), str) else "entry %d" % (i + 1)
        try:
            entry = validate_entry(raw)
            if entry["id"] in seen:
                raise ValueError("duplicate id")
        except ValueError as exc:
            table.errors.append(make_error(ERROR_CODE, "known issue %s skipped: %s" % (label, exc),
                                           kind="KnownIssues", target=str(label)[:80]))
            continue
        seen.add(entry["id"])
        table.entries.append(entry)
    return table


def load_table(path: Optional[str] = None) -> KnownIssuesTable:
    """The built-in table, or the file that replaces it. A file that cannot be read or is not a table
    raises ConfigError; an invalid entry is recorded in errors and skipped, never applied."""
    if path is None:
        data = pkgutil.get_data("harvester_reports", BUILTIN)
        return _parse_table(data.decode("utf-8"), "built-in")
    try:
        with open(os.fspath(path), encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError("cannot read known issues file %s: %s" % (path, read_error_reason(exc)))
    return _parse_table(text, "file", os.fspath(path))


# --- rules -------------------------------------------------------------------------------------

def _affected(entry) -> str:
    parts = ["%s %s" % (c, " or ".join(" ".join("%s%s" % (op, ".".join(str(x) for x in v[:-1]))
                                                     for op, v in r) for r in ranges))
             for c, ranges in entry["_versions"].items()]
    return ", ".join(parts)


def check_entry(entry, vms, cluster):
    """(findings, counts) of one entry, see the module docstring."""
    from harvester_reports.rules.base import Finding
    from harvester_reports.rules.common import counts
    vstate, vnote = versions_state(cluster, entry["_versions"]) if entry["_versions"] else (True, "")
    cstate, cnote = evaluate(cluster, vms, entry["condition"]) if "condition" in entry else (True, "")
    if vstate is False or cstate is False:
        return [], counts(p=1)
    if vstate is None or cstate is None:
        return [], counts(n=1)
    detail = "; ".join(x for x in (vnote, cnote) if x)
    fixed = entry.get("fixed_in") or ""
    detail += ". %s" % ("Fixed in %s." % fixed if fixed else "No fixed version.")
    return [Finding(entry["id"], entry["severity"], "known-issue/" + entry["id"], detail)], counts(f=1)


def entry_rule(entry):
    """The Rule of a table entry: it appears in Findings, Problems, the heatmap and the rule help like any rule."""
    from harvester_reports.rules.base import Rule
    affected = _affected(entry)
    rationale = (entry.get("description") or entry["title"]).strip()
    if affected:
        rationale += " Affected: %s." % affected
    fix = (entry.get("fix") or "").strip()
    if entry.get("fixed_in"):
        fix = ("Upgrade to %s or later. " % entry["fixed_in"]) + fix
    return Rule(entry["id"], entry["title"], entry["severity"], SCOPE, rationale, fix.strip() or "See the references.",
                False, list(entry["refs"]), check_fleet=lambda vms, cluster, cfg, e=entry: check_entry(e, vms, cluster),
                upgrade_blocker=entry["upgrade_blocker"])


def builtin_rules() -> list:
    """The rules of the built-in table (README rule table, catalog of a merged report); [] without PyYAML."""
    try:
        return load_table().rules()
    except ConfigError:
        return []
