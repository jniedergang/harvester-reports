# harvester-reports 0.7.0: interactive HTML report, design

Date: 2026-12-03. Status: approved (decisions 1 A, 2 six tabs, 3 side panel, 4 0.7.0, 5 straight to code).

## Goal

Make the HTML report easier to navigate for operators auditing 200+ VMs: tabs instead of one long
page, sortable and filterable tables, a per-VM detail view, and a "Collection" tab that explains
missing data and how to fix permissions (field feedback: a customer lost time on Forbidden
errors and a missing ClusterRole). CSV and JSON outputs and the library API do not change.

## Constraints (unchanged from earlier versions)

- One self-contained HTML file: no external resource (no CDN, font, image URL), inline CSS and
  vanilla JavaScript only, no third-party library.
- Readable without JavaScript: with scripts disabled, every section is shown stacked in order
  (like 0.6), tables in their default order; tabs, sorting, filters and the side panel are added
  by the script (progressive enhancement). No dead control without JS.
- All guest- and cluster-provided strings are HTML-escaped (XSS); the script never uses
  innerHTML with untrusted data (build DOM nodes or read already-escaped markup).
- SUSE palette as today; readable at 1280 px and usable on a laptop screen; print view expands
  everything and hides controls.
- Size: the script and CSS added stay small (target < 30 KB); report generation time unchanged.
- Accessibility: tabs follow the WAI-ARIA tabs pattern (role=tablist/tab/tabpanel, arrow keys,
  Home/End), sortable headers are buttons with aria-sort, the side panel is a dialog that traps
  focus and closes with Escape.

## Structure

Tab bar under the header (cluster selector at the right when the report merges several
clusters; "All clusters" by default; filters every tab).

1. **Summary**: key figures (VMs, Windows VMs, running VMs, findings by severity, not evaluable
   count), top 5 rules by affected VMs (click opens the rule in Findings), collection status
   badge (complete / partial with a link to Collection), tool version and capture time.
2. **Findings**: one row per rule (id, title, severity, scope, affected VMs, pass / finding / na
   counts). Filters: severity chips (critical, warning, info, not evaluable), scope, text. A row
   expands to rationale, fix, restart flag, references and the affected VMs (each VM name opens
   the side panel).
3. **Virtual machines**: the current VM table, every column sortable, text filter, column for the
   number of findings per severity. Clicking a VM opens the side panel: hardware summary (vCPU,
   memory, CPU model, disks, NICs, OS, agent, node), its findings grouped by severity with fix,
   its guest drivers.
4. **Guest drivers**: synthesis by driver and version (sortable) and the per-VM table (sortable,
   filterable), VMs without driver data with the reason.
5. **Cluster**: nodes (CPU, memory, allocatable, versions, labels of interest), relevant settings,
   overcommit, networks (NAD, VLAN configs) as already collected.
6. **Collection**: per kind, read / forbidden / absent / error with the message; for Forbidden
   errors the RBAC hint (re-apply examples/rbac-readonly.yaml; for exec, the guest-drivers
   RoleBinding per namespace and the `kubectl auth can-i create pods --subresource=exec` check);
   guest agent coverage (VMs without agent), driver collection errors per namespace.

## Behaviour

- Sorting: click a header to sort ascending, again descending; type-aware comparison: numbers
  (including quantities like 8 GiB), versions (2.6.1.51 > 2.6.1.9), severities (critical >
  warning > info > na), then case-insensitive text. Stable sort. The sort state is per table.
- The current tab and the open VM are kept in the URL hash (#tab=vms&vm=ns/name) so the back
  button and shared links work; loading a hash opens that tab.
- Filters and the cluster selector combine; counts in tab labels follow the filters.
- Print: all tabs shown in order, details expanded, controls hidden.

## CLI

- Progress on stderr during `--collect-guest-drivers`: `guest drivers: 57/190` updated in place
  on a TTY, one line every 10 % otherwise; silent with no Windows VM to query. Uses the existing
  progress callback of the library API.

## Testing

- Unit tests on the HTML structure (tabs, panels, data attributes for sorting, escaping of
  hostile strings in every new place, no external URL, script present once).
- JavaScript behaviour: a headless browser test (Chromium via Playwright if available on the
  machine, skipped otherwise) on a synthetic report: tab switching and hash, sorting of a version
  column and a numeric column, filters, side panel open/close with Escape, no console error;
  plus a no-JS check (JavaScript disabled: all sections visible).
- Screenshots of each tab for the README (docs/images/), replacing the old ones.
