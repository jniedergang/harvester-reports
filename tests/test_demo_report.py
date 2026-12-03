"""The demo reports used for the README screenshots show what they are meant to show."""
from harvester_reports import render_html

from demo_report import demo_result


def _panel(html, tab):
    return html[html.index("id='p-%s'" % tab):html.index("<!--/p-%s-->" % tab)]


def test_demo_has_signed_drivers_and_a_capture_time():
    html = render_html(demo_result())
    drivers = _panel(html, "drivers")
    for sig in ("whql", "attestation", "vendor:SUSE LLC"):
        assert "<td>%s</td>" % sig in drivers
    assert "class='legend'" in drivers
    assert "captured 2026-11-30T09:15:00Z" in html
    assert "DRIVER-NOT-WHQL" in _panel(html, "findings")


def test_forbidden_variant_shows_the_rbac_hints():
    result = demo_result(forbidden=True)
    col = _panel(render_html(result), "collection")
    assert "Permission denied on Setting, LonghornVolume" in col
    assert "Exec forbidden in 1 namespace" in col
    assert "harvester-reports access create --admin-kubeconfig ./admin.yaml --guest-drivers" in col
    counts = result.clusters[0].counts
    assert counts["CLUSTER-RESILIENCE-SETTINGS"]["na"] >= 1  # settings not read: not evaluable
