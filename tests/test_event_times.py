"""0.12.0 event times: the journal and kernel log parsers keep, per host and kind (storage, link,
kernel), the time of each event, at most EVENT_TIMES_MAX of them, the most recent."""
import io
import json

from harvester_reports.sources import nodes
from harvester_reports.sources.nodes import parse_journal, parse_kernel_log, read_node
from hostdata import journal, kernel_log, supportconfig_files, txz


def blocks(text, size=4096):
    data = text.encode()
    return (data[i:i + size] for i in range(0, len(data), size))


def _ts(i):
    return "2026-11-%02dT%02d:%02d:%02dZ" % (10 + i // 86400, i // 3600 % 24, i // 60 % 60, i % 60)


def test_journal_keeps_the_time_of_each_new_storage_event_not_of_repeats_or_context():
    lines = [("2026-11-07T15:51:50+00:00", "multipathd[3527]", "36aa: sdcd - tur checker reports path is down"),
             ("2026-11-07T15:51:52+00:00", "multipathd[3527]", "36aa: sdcd - tur checker reports path is down"),
             ("2026-11-07T16:03:05+01:00", "kernel", " connection6:0: detected conn error (1020)"),
             ("2026-11-08T09:10:00+00:00", "multipathd[3527]", "65:16: reinstated"),
             ("2026-11-08T09:11:00+00:00", "kubelet[1]", "eviction manager: must evict pod(s) to reclaim memory")]
    out = parse_journal(blocks(journal(lines=lines), 64))
    assert out["journal_event_times"]["storage"] == ["2026-11-07T15:03:05Z", "2026-11-07T15:51:50Z"]


def test_journal_and_kernel_log_keep_link_down_times():
    lines = [("2026-11-09T10:00:00+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Down"),
             ("2026-11-09T10:00:05+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Up, 25 Gbps"),
             ("2026-11-09T11:00:00+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Down"),
             ("2026-11-09T12:34:00+00:00", "kernel", "tap0001: Link is down")]
    out = parse_journal(blocks(journal(lines=lines)))
    assert out["journal_link_times"] == {"ens1f0": ["2026-11-09T10:00:00Z", "2026-11-09T11:00:00Z"]}
    log = kernel_log(["Nov 09 10:00:00.000001 node-a kernel: ice 0000:3b:00.0 eno1: NIC Link is Down"])
    k = parse_kernel_log([log], "2026-11-26T07:00:00Z")
    assert k["kernel_link_times"] == {"eno1": ["2026-11-09T10:00:00Z"]}


def test_kernel_log_keeps_kernel_error_and_oom_times_once_per_line():
    log = kernel_log(["Nov 10 01:00:00.000001 node-a kernel: mce: [Hardware Error]: Machine check: Uncorrected error",
                      "Nov 10 02:00:00.000001 node-a kernel: Out of memory: Killed process 42 (qemu)",
                      "Nov 10 03:00:00.000001 node-a kernel: sd 1:0:0:0: [sdb] I/O error",  # not an error kind of the timeline
                      "Nov 10 04:00:00.000001 node-a kernel: INFO: task kworker blocked for more than 120 seconds."])
    k = parse_kernel_log(blocks(log, 50), "2026-11-26T07:00:00Z")
    assert k["kernel_event_times"] == ["2026-11-10T01:00:00Z", "2026-11-10T02:00:00Z", "2026-11-10T04:00:00Z"]


def test_times_are_capped_to_the_most_recent(monkeypatch):
    monkeypatch.setattr(nodes, "EVENT_TIMES_MAX", 5)
    lines = [(_ts(i).replace("Z", "+00:00"), "kernel", " connection%d:0: detected conn error (1020)" % i) for i in range(40)]
    lines += [(_ts(100 + i).replace("Z", "+00:00"), "kernel", "ixgbe 0000:01:00.0 eno1: NIC Link is Down") for i in range(40)]
    out = parse_journal(blocks(journal(lines=lines), 128))
    assert out["journal_event_times"]["storage"] == [_ts(i) for i in range(35, 40)]
    assert out["journal_link_times"]["eno1"] == [_ts(100 + i) for i in range(35, 40)]
    log = kernel_log(["Nov %02d %02d:%02d:%02d.000001 node-a kernel: Out of memory: Killed process %d (x)"
                      % (10 + i // 86400, i // 3600 % 24, i // 60 % 60, i % 60, i) for i in range(40)])
    k = parse_kernel_log(blocks(log, 300), "2026-11-26T07:00:00Z")
    assert k["kernel_event_times"] == [_ts(i) for i in range(35, 40)]


def test_default_cap_is_500():
    assert nodes.EVENT_TIMES_MAX == 500


def test_read_node_merges_event_times_by_kind(tmp_path):
    files = supportconfig_files()
    files["messages.txt"] = journal(lines=[
        ("2026-11-09T10:00:00+00:00", "kernel", "i40e 0000:3b:00.0 ens1f0: NIC Link is Down"),
        ("2026-11-09T11:00:00+00:00", "multipathd[1]", "36aa: sdb - tur checker reports path is down")])
    tree = nodes.NodeTree("node-a")
    data = txz(files)
    tree.add("scc/scc_supportconfig_node-a-AbCd.txz", len(data), lambda: io.BytesIO(data))
    log = kernel_log(["Nov 09 09:00:00.000001 node-a kernel: ixgbe 0000:01:00.0 eno1: NIC Link is Down",
                      "Nov 09 10:00:00.000001 node-a kernel: i40e 0000:3b:00.0 ens1f0: NIC Link is Down",
                      "Nov 09 12:00:00.000001 node-a kernel: hard LOCKUP on cpu 3"]).encode()
    tree.add("logs/kernel.log", len(log), lambda: io.BytesIO(log))
    facts, errors = read_node(tree, "2026-11-26T07:00:00Z")
    assert errors == []
    assert facts["event_times"] == {"storage": ["2026-11-09T11:00:00Z"],
                                    "link": ["2026-11-09T09:00:00Z", "2026-11-09T10:00:00Z"],
                                    "kernel": ["2026-11-09T12:00:00Z"]}
    assert not any(k.endswith(("_link_times", "_event_times")) for k in facts)


def test_event_times_are_bounded_in_report_json():
    """Three kinds of 500 ISO times per host: report.json grows by a bounded amount per host, and the
    host round-trips through it."""
    from harvester_reports import render_json
    from demo_report import demo_result
    result = demo_result()
    before = len(render_json(result))
    hosts = result.clusters[0].cluster.hosts
    for h in hosts:
        h.event_times = {k: [_ts(i) for i in range(nodes.EVENT_TIMES_MAX)] for k in ("storage", "link", "kernel")}
    text = render_json(result)
    assert (len(text) - before) / len(hosts) < 64 * 1024  # indented JSON: about 40 bytes per time
    data = json.loads(text)
    assert len(data["clusters"][0]["cluster"]["hosts"][0]["event_times"]["link"]) == nodes.EVENT_TIMES_MAX
