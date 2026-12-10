"""The README rule table is documentation: keep it in sync with the actual rules."""
import os
import re

from harvester_reports.rules.base import all_rules

README = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")
ROW_RE = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")


def _table_rows():
    rows = []
    in_table = False
    with open(README, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("| ID "):
                in_table = True
                continue
            if not in_table:
                continue
            if line.startswith("|----") or line.startswith("| ---"):
                continue
            if not line.startswith("|"):
                break
            m = ROW_RE.match(line)
            assert m, "unparsable README rule table row: %r" % line
            rows.append(m.groups())
    return rows


def test_readme_rule_table_matches_all_rules():
    rows = _table_rows()
    assert rows, "no rule rows found in the README table"
    from harvester_reports.known_issues import builtin_rules
    rules = {r.id: r for r in all_rules() + builtin_rules()}  # 0.13.0: the built-in known issues too
    ids = [row[0] for row in rows]
    assert len(ids) == len(set(ids)), "rule listed twice in the README table: %s" % sorted(
        {i for i in ids if ids.count(i) > 1})
    assert set(ids) == set(rules)
    for rule_id, title, severity in rows:
        rule = rules[rule_id]
        assert title == rule.title, "README title for %s does not match the rule" % rule_id
        assert severity == rule.severity, "README severity for %s does not match the rule" % rule_id


def _readme():
    with open(README, encoding="utf-8") as fh:
        return fh.read()


def test_readme_documents_every_error_code():
    from harvester_reports.errors import ERROR_CODES
    text = _readme()
    api = text[text.index("## Library API"):]
    for code in ERROR_CODES:
        assert "`%s`" % code in api, code


def test_readme_documents_the_api_and_merge():
    text = _readme()
    for name in ("audit(", "merge(", "render_html(", "render_csv(", "render_json(", "AuditResult",
                 "ClusterAudit", "SourceError", "ConfigError", "HarvesterReportsError", "schema_version"):
        assert name in text, name
    assert "## Multi-cluster report" in text and "harvester-reports merge" in text


def test_readme_guest_drivers_section_matches_the_real_exec_command():
    text = _readme()
    section = text[text.index("### Guest drivers"):text.index("## Bundle audit")]
    # the agent call carries its own libvirt timeout
    assert "qemu-agent-command --timeout 10" in section
    # `virsh list --name` runs once per VM needing the fallback, not once for the whole audit
    assert "once to find the domain if the KubeVirt" not in section
    assert re.search(r"once per VM", section)
    # a Forbidden stops only the namespace it came from, not the whole audit
    assert "no other VM is tried" not in section
    assert "namespace" in section.split("exec_forbidden")[1][:200]


def test_readme_documents_an_unknown_guest_os_is_still_queried():
    text = _readme()
    section = text[text.index("### Guest drivers"):text.index("## Bundle audit")]
    assert "guest_drivers_failed" in section
    assert re.search(r"unknown", section, re.I)


def test_readme_documents_the_drivers_csv_cluster_column_behaviour():
    text = _readme()
    section = text[text.index("## Optional inputs"):text.index("## Multi-cluster report")]
    assert "cluster" in section and "--cluster-name" in section



def test_example_config_lists_every_threshold_with_its_default():
    import yaml
    from harvester_reports.config import DEFAULTS
    with open(os.path.join(os.path.dirname(README), "examples", "config.yaml"), encoding="utf-8") as fh:
        example = yaml.safe_load(fh)
    assert sorted(set(DEFAULTS) - set(example)) == [], "keys missing from examples/config.yaml"
    assert sorted(set(example) - set(DEFAULTS)) == [], "unknown keys in examples/config.yaml"


def test_known_issue_texts_name_only_shipped_rules():
    import re
    from harvester_reports.known_issues import builtin_rules
    ids = {r.id for r in all_rules() + builtin_rules()}
    for r in builtin_rules():
        for token in re.findall(r"\b[A-Z][A-Z0-9]+(?:-[A-Z0-9]+){1,}\b", r.rationale + " " + r.fix):
            if token.startswith(("CVE-", "KI-")) or not re.search(r"[A-Z]{3,}-[A-Z]", token):
                continue
            assert token in ids or not any(token.startswith(p) for p in ("HOST-", "VM-", "LONGHORN-", "UPGRADE-",
                                                                         "CLUSTER-", "MIGRATION-")), (r.id, token)
