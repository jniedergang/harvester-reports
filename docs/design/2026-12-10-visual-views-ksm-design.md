# harvester-reports 0.12.0: interactive visual views, help everywhere, dark mode, KSM, design

Date: 2026-12-10. Status: approved (maintainer decisions of 10/12/2026 on a mockup with synthetic data;
the mockup builder is kept outside the repository); implemented in 0.12.0 (see Implementation notes).

## Why

The report is complete but textual: an analyst reads tables to understand how a cluster is filled,
which hosts are under pressure and where problems cluster. Field users also asked for more
self-explanation: a rule id, a column name or a figure should explain itself where it is shown.

## Principles (apply to every new and existing view)

- Self-contained HTML as today: no library, no external resource. Charts are SVG generated in Python,
  so they are present without JavaScript and in print; JavaScript only adds hover, click, filters and
  the theme switch. Every chart has an equivalent table (the existing tables, or a `<details>` table
  under the chart).
- Help everywhere (maintainer request): a tooltip on a maximum of elements, shown on hover, keyboard
  focus and touch:
  - every rule id, wherever it appears (Problems, Findings, side panels, heatmap rows, charts):
    title, severity, scope and the first sentence of the description; click goes to the rule in the
    Findings tab;
  - every column header of every table: what the column measures, its unit and source;
  - every chart mark: the entity, the values behind it and the findings that colour it;
  - key figures (stat tiles), severity badges, host and VM names (one-line summary);
  - implemented once as a generic `data-tip` attribute and one script handler (no per-view code);
    the tooltip text comes from the rule catalogue and a small dictionary of column help, both in
    Python, escaped like every other string.
- Clickable everywhere it leads somewhere: a VM or host mark opens its side panel; a heatmap cell, a
  severity segment or a theme bar opens the Problems tab pre-filtered (existing hash routing); a rule
  id opens the rule.
- Colours by job (validated with a CVD and contrast checker, all pairs, both themes):
  - severity (reserved for findings, always with a label): light critical `#c62d2d`, warning
    `#f08a24`, info `#2453ff`, no finding `#30ba78` on `#ffffff`; dark `#b33736`, `#c17924`,
    `#4963b3`, `#3db07c` on `#0f1d1a`. The existing badges move to the same critical red, so the
    report has one colour code (decision 25 A);
  - magnitude (heatmap): one green ramp, light to dark (dark theme: its own steps);
  - neutral bars and meters below their threshold: muted ink; a meter takes the warning colour only
    above its threshold, with a "> threshold" label;
  - event kinds in the timeline: three categorical hues plus a distinct shape each.
- Dark theme (decision 23 B): follows the system setting, with a switch in the header (decision 28
  A); every colour has its own dark step, not an inversion; print is always light.

## Views (decision 20 B, placement decision 26 A)

- V1 Cluster map (Summary tab): one horizontal bar per host; each running VM is a segment sized by
  its memory (switch: vCPU), coloured by its worst finding; a dashed mark shows capacity (allocatable
  memory; for vCPU, threads x the overcommit-config cpu ratio) and a host above it is labelled
  ("116 % of capacity"); stopped VMs are listed under the map; hover and click as above.
- V2 Capacity per host (Hosts tab): one row per host, aligned meters for vCPU per thread (scale to
  the info threshold, not the 16x warning ratio, so the bar is readable), reserved memory /
  allocatable, 15-minute load per thread, storage used; threshold tick per meter.
- V3 Heatmap rules x hosts (Findings tab): VMs affected per rule and host (host rules count once);
  rows sorted by total; one green ramp; numbers in the cells; click filters Problems.
- V4 Visual summary (Summary tab): stat tiles, a segmented bar of findings by severity, ranked bars
  of findings by theme (rule scope).
- V5 Event timeline (Hosts tab): host journal events over the collected window, one row per host,
  shape and colour per kind (storage path, link flap, kernel errors and OOM, failed migrations when
  timed). Needs the time of each event (decision 27 A): the 0.9.0 journal parsers keep, per host and
  kind, at most 500 timestamps (the most recent), in addition to today's summaries; additive model
  fields, `report.json` grows by a bounded amount.

## KSM per node

- Harvester ships a `KSMtuned` object per node (`ksmtuneds.node.harvesterhci.io`, cluster scoped):
  `spec.run` (stop / run / prune), `spec.mode`, and `status` (`ksmdPhase`, `shared`, `sharing`,
  `unshared`, `fullScans`). Read in bundle mode (present in support bundles) and in live mode (new
  read-only kind: `examples/rbac-readonly.yaml` gains `get, list` on it; users re-apply the role on
  upgrade, the release notes say so; a Forbidden is recorded like the other optional kinds).
- Host panel and Hosts table: KSM state and pages shared / sharing (memory saved, in MiB).
- Rule `HOST-KSM-OFF-OVERCOMMIT` (info): KSM stopped on a host while the memory overcommit-config
  is above 100 % or the guest memory of running VMs exceeds the host's allocatable memory. Context,
  not a recommendation to enable it blindly (CPU cost of ksmd, and side-channel concerns for
  multi-tenant hosts); na without KSMtuned data.

## Other changes in 0.12.0

- `VM-OVERCOMMIT-STALE` fix text (decisions 17 B, 18 A), confirmed in a lab (1.8.2, KubeVirt 1.7.4):
  touch the limits so the webhook recomputes the requests, then stop and start the VM or use Restart
  in Harvester (the KubeVirt restart subresource recreates the VMI); a live migration, a Soft Reboot
  or a reboot inside the guest keeps the old requests. Stopgap: an in-place resize of the compute
  container's memory request fixes the scheduler accounting at once, but the next migration reverts
  it.

## Testing

- Python: SVG builders (geometry, escaping, empty and single-host clusters, a host above capacity,
  VMs without node), tooltip text from the catalogue, timeline timestamps cap, KSM parsing and rule
  (pass / finding / na), RBAC example contains the new kind, report.json size bound.
- Browser (Playwright): tooltips on hover and focus for a rule id, a column header and a chart mark;
  click on a VM segment opens its panel; heatmap click filters Problems; theme switch and system
  preference; print media is light; page readable without JS (charts present as SVG).
- Colour checks re-run with the validator for both themes when a colour changes.
- Screenshots regenerated in light and dark; looked at before release.

## Implementation notes (0.12.0)

- Code: `report/views.py` (the five views and their table twins), `report/help.py` (column, severity,
  status and tile help, rule and name tooltips), tokens and the tooltip layer in `report/assets.py`.
  Every view is markup written in Python; the script adds tooltips (one `#hr-tip` element,
  `role=tooltip`, `aria-describedby`), clicks (`data-mark`), the measure switch and the theme
  switch, and builds nodes with `createElement` / `textContent` only.
- Heatmap ramp: the first ramp failed the ordinal checks of the palette validator (light end too
  close to the surface, steps too close). It was replaced, per theme, by a one-hue ramp in OKLCH
  (light `#66c093` to `#00421e`, dark `#005e37` to `#94eebf`) that passes in both themes, with the
  cell ink chosen per step for contrast.
- Timeline: the fourth kind (failed migrations) uses the neutral grey with a triangle instead of a
  fourth categorical hue (the design names three hues plus a shape each); migrations are drawn on
  the VM's current node, the only node known. Events are grouped per 8 pixels; the window is the
  union of the journal and kernel log windows and the event times. The 500 times per kind are
  stored in `HostRecord.event_times` as `storage`, `link` and `kernel` (failed migrations come from
  the VMs); link downs per interface follow the same source choice as the flap counts.
- Problems filters from the views: `on=` (host of a heatmap cell, `~` for a VM without host) and
  `theme=` in the address; opening the Problems tab from its tab clears them.
- KSM: kind `Ksmtuned`, optional in live mode (absent API: no error; Forbidden: recorded); memory
  saved is `sharing` x 4 KiB. The rule's `pass` for `run` means ksmtuned runs (it starts KSM below its
  threshold), not that KSM is merging at that moment.
