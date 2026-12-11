"""0.14.0 lot S, nit N1: live mode lists the system pods per system namespace (never every pod of the
cluster) and reads the CRDs with only their name and the two ownership keys."""
import copy

from bundle_ext import HEALTHY, live_responses, obj
from harvester_reports.access import check_items, readonly_manifests
from harvester_reports.sources.live import CRD_JSONPATH, KubectlError, load_live
from test_live import fake_runner_factory

FORBIDDEN = "Error from server (Forbidden): namespaces is forbidden: User cannot list resource"


def _pod(name, ns):
    p = copy.deepcopy(obj("SystemPod"))
    p["metadata"].update(name=name, namespace=ns)
    return p


def _responses(namespaces, pods_by_ns, extra=None):
    out = live_responses()
    for k in [k for k in out if k.startswith("get pods ")]:
        if "kubevirt.io!=virt-launcher" in k:
            del out[k]
    out["get namespaces "] = {"items": [{"metadata": {"name": n}} for n in namespaces]}
    for ns, pods in pods_by_ns.items():
        out["get pods -n %s -l kubevirt.io!=virt-launcher " % ns] = {"items": pods}
    out.update(extra or {})
    return out


def test_system_pods_are_listed_per_system_namespace():
    pods = {"harvester-system": [_pod("a", "harvester-system")], "cattle-system": [_pod("b", "cattle-system")],
            "longhorn-system": [], "kube-system": [], "fleet-local": [_pod("c", "fleet-local")]}
    calls = []
    snap = load_live(guest=False, runner=fake_runner_factory(
        _responses(["default", "demo", "harvester-system", "cattle-system", "longhorn-system", "kube-system",
                    "fleet-local"], pods), calls))
    pod_calls = [c for c in calls if c[1] == "pods" and "kubevirt.io!=virt-launcher" in c]
    assert all("-A" not in c for c in pod_calls)
    assert sorted(c[c.index("-n") + 1] for c in pod_calls) == sorted(pods)  # never default nor demo
    assert sorted(p["metadata"]["name"] for p in snap.objects["SystemPod"]) == ["a", "b", "c"]
    assert "SystemPod" in snap.collected


def test_a_pod_answered_for_another_namespace_is_not_kept():
    pods = {"harvester-system": [_pod("a", "harvester-system"), _pod("x", "demo")]}
    snap = load_live(guest=False, runner=fake_runner_factory(_responses(["harvester-system", "demo"], pods), []))
    assert [p["metadata"]["name"] for p in snap.objects["SystemPod"]] == ["a"]


def test_namespaces_forbidden_falls_back_to_one_list():
    calls = []
    responses = _responses([], {}, {"get namespaces ": KubectlError(FORBIDDEN),
                                    "get pods -l kubevirt.io!=virt-launcher -A ": {"items": [_pod("a", "harvester-system")]}})
    snap = load_live(guest=False, runner=fake_runner_factory(responses, calls))
    assert [p["metadata"]["name"] for p in snap.objects["SystemPod"]] == ["a"]
    assert not [e for e in snap.errors if e.get("kind") in ("SystemPod", "Namespace")]


def test_system_pods_forbidden_is_recorded_per_kind():
    responses = _responses(["harvester-system"], {}, {
        "get pods -n harvester-system -l kubevirt.io!=virt-launcher ":
            KubectlError("Error from server (Forbidden): pods is forbidden")})
    snap = load_live(guest=False, runner=fake_runner_factory(responses, []))
    assert "SystemPod" not in snap.collected
    assert [e["kind"] for e in snap.errors if "forbidden" in e["message"].lower()] == ["SystemPod"]


def test_crds_are_read_with_names_and_ownership_keys_only():
    text = ("upgrades.harvesterhci.io\tHelm\tharvester-crd\n"
            "volumes.longhorn.io\t\t\n"
            "\n")
    calls = []
    snap = load_live(guest=False, runner=fake_runner_factory(
        _responses([], {}, {"get customresourcedefinitions.apiextensions.k8s.io ": text}), calls))
    crd_call = next(c for c in calls if c[1] == "customresourcedefinitions.apiextensions.k8s.io")
    assert "-o" in crd_call and crd_call[crd_call.index("-o") + 1] == CRD_JSONPATH
    assert snap.objects["CustomResourceDefinition"] == [
        {"metadata": {"name": "upgrades.harvesterhci.io", "namespace": "",
                      "labels": {"app.kubernetes.io/managed-by": "Helm"},
                      "annotations": {"meta.helm.sh/release-name": "harvester-crd"}}},
        {"metadata": {"name": "volumes.longhorn.io", "namespace": "", "labels": {}, "annotations": {}}}]


def test_crds_forbidden_or_absent_keep_the_optional_behaviour():
    snap = load_live(guest=False, runner=fake_runner_factory(_responses([], {}, {
        "get customresourcedefinitions.apiextensions.k8s.io ":
            KubectlError("Error from server (Forbidden): customresourcedefinitions is forbidden")}), []))
    assert "CustomResourceDefinition" not in snap.collected
    assert any(e["kind"] == "CustomResourceDefinition" for e in snap.errors)


def test_the_role_and_the_access_check_cover_namespaces():
    role = next(m for m in readonly_manifests() if m["kind"] == "ClusterRole")
    assert any("namespaces" in r["resources"] and r["apiGroups"] == [""] for r in role["rules"])
    assert ("list", "namespaces", "", "", "yes") in check_items(False, [])
    with open("examples/rbac-readonly.yaml") as fh:
        assert "namespaces" in fh.read()
