# Known issues table

harvester-reports checks a cluster against a table of known issues: each entry ties an upstream issue to the
versions it affects and to a condition the tool can see (a setting, an add-on, an object, a kernel module
parameter...). An entry is evaluated like a rule: it appears in Findings, Problems, the heatmap and the rule help,
with its `KI-` id. The built-in table ships in the package (`harvester_reports/data/known_issues.yaml`, in the wheel
and in the zipapp); `--known-issues FILE` replaces it, so a new entry needs no new release.

## Quickstart

1. Copy the built-in table as a starting point:
   `python3 -c "import pkgutil; print(pkgutil.get_data('harvester_reports', 'data/known_issues.yaml').decode())" > site-ki.yaml`
2. Add or edit an entry (schema below), and give the table your own `version`.
3. Run the audit with it: `harvester-reports audit --bundle supportbundle.zip --known-issues site-ki.yaml --out out/`
4. Open `out/report.html`: the Collection tab names the table (source, version, entries, skipped entries); an
   invalid entry is skipped and listed in the errors with the code `known_issues_invalid`.

## File format

```yaml
schema: 1                 # required, only 1 is known
version: "2026.12.10"     # free text, shown in the report and in report.json
entries:
- id: KI-LH-PROXY-BACKING-IMAGE     # required, ^KI-[A-Z0-9][A-Z0-9-]*$, unique
  severity: critical                # required: critical, warning or info
  title: Backing image downloads fail with an HTTP proxy on Harvester 1.7   # required
  description: >-                   # optional, shown in the rule help
    ...
  versions:                         # optional: component -> list of ranges (any range may match)
    harvester: [">=1.7.0 <1.8.0"]
  condition:                        # optional: one condition (see below)
    setting: {name: http-proxy, non_empty: true}
  refs: [https://github.com/longhorn/longhorn/issues/12779]   # http(s) links only
  fixed_in: v1.8.0                  # optional, appended to the finding ("Fixed in v1.8.0")
  fix: ...                          # optional, the remediation shown with the finding
  upgrade_blocker: false            # optional, the entry is listed in the Upgrade tab when true
```

An entry needs `versions`, a `condition`, or both. Unknown keys are refused, so a typo does not silently disable
an entry.

### Versions

Components: `harvester` (the cluster version), `longhorn` (Longhorn setting `current-longhorn-version`), `rke2`
(the kubelet version of each node) and `kernel` (the kernel of each node). A range is a space-separated list of
constraints (`>=`, `>`, `<=`, `<`, `==`, `!=`; a bare version means `==`); `1.7` reads as `1.7.0`. A pre-release
sorts before its release (`v1.8.0-rc2` is `<1.8.0`). A development build (`v1.8-head`) is not comparable. Kernel
versions compare every number of the release string (`6.4.0-150600.23.53-default`).

## Conditions

| Condition | Form | True when |
|---|---|---|
| `setting` | `{name, source: harvester\|longhorn, equals \| in \| non_empty}` | the setting matches. A credential-bearing setting (backup-target, http-proxy, ssl-certificates, additional-ca, containerd-registry...) supports `non_empty` only: its value is never kept |
| `addon_enabled` | `name` or `{name}` | the Harvester add-on is enabled |
| `kind_present` | `{kind, name?, namespace?}` | an object of the collected kind exists |
| `field_equals` | `{kind, field, name?, namespace?, equals \| in \| non_empty}` | a dotted field of one object of the kind matches |
| `host_module_param` | `{module (name or list), param, equals, default?}` | on a host of the bundle, a loaded module has the parameter value (`default` when the bundle does not show it) |
| `node_arch` | `amd64` or `{in: [...]}` | a node has that architecture |
| `count_above` | `{what: vms\|images\|volumes, value}` | the count is above the value (images are Longhorn backing images) |
| `harvester_version_in` | range or list of ranges | the cluster version is in one range |
| `all`, `any` | list of conditions | every one / at least one holds |
| `not` | one condition | the condition is false |

`default` turns an unread module parameter into a value: since a support bundle never shows the running
value of a parameter left at its default, a `default` makes the entry decide on an assumption. The built-in
table uses none (`KI-KVM-NESTED-ENABLED` is not evaluable unless nested is set explicitly).

`kind` is one of the kinds the tool collects for these rules (`harvester_reports.snapshot.SLIM_KINDS`), on their
trimmed form: metadata, plus the spec and status fields the trimmers keep.

## Evaluation

Three-valued, and missing data is never a pass:

- **finding** when every listed version range holds and the condition holds;
- **pass** when a listed component's version is known and outside its ranges, or the condition is known false;
- **na** otherwise: version unknown or a dev build, kind not read (RBAC, older bundle), host data absent.

`all` is false as soon as one part is false, `any` true as soon as one part is true; otherwise an unknown part
makes the result unknown. `not` keeps unknown unknown.

## Errors

- A file that cannot be read, is not YAML, has no `entries` list or another `schema`: the audit stops with a
  configuration error.
- An invalid or duplicated entry: skipped, reported as `known_issues_invalid` with its id and the problem; the
  rest of the table runs. The report shows the count of skipped entries.
- PyYAML missing: the table is not loaded (`known_issues_invalid`), the other rules run.

## Adding an entry to the built-in table

Keep an entry only when its affected range and its fix are confirmed upstream (issue, release notes or
advisory), cite them in `refs`, and add a test with the extended bundle fixture (`tests/bundle_ext.py`) that
gives a finding, a pass and an na. The README rule table lists the built-in entries.
