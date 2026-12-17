"""The fixture bundle exercises every 0.4.0 rule with fictitious objects (see the fixture files)."""
import os

import pytest

from harvester_reports.api import audit

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


@pytest.fixture(scope="module")
def cluster():
    return audit(bundle=FIXTURE).clusters[0]


def findings(cluster, rule_id):
    return {f.target: f.severity for f in cluster.findings if f.rule_id == rule_id}


@pytest.mark.parametrize("rule_id, expected", [
    ("VM-NOT-MIGRATABLE", {"demo/win-legacy": "critical"}),
    ("VM-MIGRATION-TARGETS", {"demo/linux-app": "critical", "demo/win-dc01": "warning"}),
    ("EVICTION-STRATEGY-NONE", {"demo/win-legacy": "warning"}),
    ("CLUSTER-N1-HEADROOM", {"node-a": "warning"}),
    ("VMI-PAUSED-OR-ERROR", {"demo/win-legacy": "critical"}),
    # linux-app's 2 failed VMIMs and its VMI's own migrationState carry no timestamp in this fixture
    # (a real cluster always sets creationTimestamp): na, not a finding, since the age cannot be told.
    ("MIGRATION-FAILURE-HISTORY", {}),
    ("UPGRADE-MIGRATION-FAILURE-POLICY", {"settings/upgrade-config": "warning"}),
    ("VMI-OUTDATED-LAUNCHER", {"demo/linux-app": "warning"}),
    ("VM-RESTART-REQUIRED", {"demo/win-dc01": "info"}),
    # win-dc01 has maxGuest (16Gi) above guest memory (4Gi) but was never hot-added: no longer reported
    ("WIN-MEMORY-HOTPLUG-NO-DRIVER", {"demo/win-modern": "critical"}),
    ("WIN-SQL-SOCKET-LIMIT", {"demo/win-sql": "warning", "demo/win-legacy": "info"}),
    ("WIN-SQL-64LP-NUMA", {"demo/win-sql": "critical"}),
    # win-dc01 is Server 2022 (build unknown, name only): out of scope now, only Windows 11 / Server 2025 (win-modern)
    ("WIN-TPM-NOT-PERSISTENT", {"demo/win-modern": "info"}),
    ("WIN-LEFTOVER-DEVICES", {"demo/win-sql": "info"}),
    # linux-app and win-sql disks are all on ext-csi (no Longhorn disk at all): one fleet-level finding
    ("BACKUP-COVERAGE", {"demo/win-dc01": "warning", "demo/win-modern": "warning",
                         "fleet/external-storage": "info", "settings/csi-driver-config": "warning"}),
    ("SNAPSHOT-ACCUMULATION", {"demo/win-dc01": "info"}),
    ("LONGHORN-REDUNDANCY", {"demo/win-dc01": "warning", "demo/win-modern": "critical",
                             "longhorn/replica-soft-anti-affinity": "warning"}),
    ("NO-STORAGE-NETWORK", {"settings/storage-network": "warning"}),
    ("DISK-FILESYSTEM-MODE", {"demo/win-sql": "info"}),
    ("NET-MTU-CONSISTENCY", {"clusternetwork/vmnet": "warning"}),
    ("RUNSTRATEGY-HA-GAP", {"demo/win-legacy": "info"}),
    ("CLUSTER-RESILIENCE-SETTINGS", {"settings/auto-rotate-rke2-certs": "info", "settings/ntp-servers": "warning"}),
    ("NODE-HYGIENE", {"node-d": "info"}),
    # 0.8.0: node-d still runs the 1.7.0 kernel and OS image (moved here from NODE-HYGIENE)
    ("HOST-VERSION-SKEW", {"node-d": "info"}),
    # 0.5.0: win-dc01 sets clock.timezone, but its virt-launcher image (sles/16.0) has no time zone
    # data (launcher_images_without_tzdata), so the timezone is ignored. The other Windows VMs set
    # no timezone and the bundle has no live guest agent data, so their guest time zone is unknown
    # (a finding, not not-evaluable).
    ("WIN-CLOCK-UTC", {"demo/win-dc01": "warning", "demo/win-legacy": "warning", "demo/win-modern": "warning",
                       "demo/win-sql": "warning"}),
])

def test_fixture_findings(cluster, rule_id, expected):
    assert findings(cluster, rule_id) == expected


def test_fixture_cpu_model_tsx_case_and_heterogeneous_host_models(cluster):
    got = findings(cluster, "CPU-MODEL-NOT-PORTABLE")
    assert got["demo/win-dc01"] == "critical"  # named model missing on node-a and node-b
    assert set(got.values()) == {"critical"}  # node-c reports another host model


def test_fixture_migration_targets_na_without_launcher_pod(cluster):
    assert cluster.counts["VM-MIGRATION-TARGETS"] == {"pass": 2, "finding": 2, "na": 1}


def test_fixture_exercises_every_0_4_0_rule(cluster):
    from harvester_reports.rules.availability_rules import AVAILABILITY_RULES
    from harvester_reports.rules.cluster_rules import CLUSTER_RULES
    from harvester_reports.rules.storage_rules import STORAGE_RULES
    from harvester_reports.rules.windows_rules import WINDOWS_RULES
    # WIN-NIC-RX-BUFFERS (0.10.0) and the GUEST-* rules (0.15.0) live with the Windows rules but need the
    # guest NIC or software CSV, which a bundle alone never has
    new = [r for r in AVAILABILITY_RULES + WINDOWS_RULES + STORAGE_RULES + CLUSTER_RULES
           if r.id != "WIN-NIC-RX-BUFFERS" and not r.id.startswith("GUEST-")]
    assert len(new) == 24
    # MIGRATION-FAILURE-HISTORY: this fixture's failed migrations carry no timestamp (unlike a real
    # cluster), which demonstrates the na-when-unknown-age behaviour instead of a finding.
    for rule in new:
        key = "na" if rule.id == "MIGRATION-FAILURE-HISTORY" else "finding"
        assert cluster.counts[rule.id][key] >= 1, rule.id
