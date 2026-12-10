"""0.13.0 host data: OEM kernel arguments and ifname pins, management interfaces, links of a full
supportconfig, PID 1 memory, mountinfo lines, loaded modules and module parameters."""
import json
import os
import shutil

from conftest import FIXTURE
from harvester_reports import audit, render_json
from harvester_reports.sources.nodes import (WANTED, SupportConfig, harvester_config_interfaces, ifname_pins,
                                             module_params, parse_grubenv, parse_host_extras, parse_ip_link)
from hostdata import basic_health, modules, section

GRUBENV = ("# GRUB Environment Block\nthird_party_kernel_args=multipath=off ifname=eno1:AA:BB:CC:00:00:01 "
           "ifname=eno2:aa:bb:cc:00:00:02 kvm_intel.nested=0\n" + "#" * 200)
HARVESTER_CONFIG = """
scheme_version: 1
token: TOKEN-SECRET-VALUE
os:
  password: $6$hash
install:
  mode: create
  managementinterface:
    interfaces:
    - name: eno1
      hwaddr: AA:BB:CC:00:00:01
    - name: eno2
      hwaddr: aa:bb:cc:00:00:02
    method: static
    bondoptions:
      mode: active-backup
"""
IP_LINK = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0
2: eno1: <BROADCAST,MULTICAST,SLAVE,UP,LOWER_UP> mtu 1500 qdisc mq master mgmt-bo state UP mode DEFAULT group default qlen 1000
    link/ether aa:bb:cc:00:00:01 brd ff:ff:ff:ff:ff:ff permaddr aa:bb:cc:00:00:01
3: mgmt-bo: <BROADCAST,MULTICAST,MASTER,UP,LOWER_UP> mtu 1500 qdisc noqueue master mgmt-br state UP mode DEFAULT
    link/ether aa:bb:cc:00:00:01 brd ff:ff:ff:ff:ff:ff
    bond mode active-backup miimon 100
4: mgmt-br: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000
    link/ether aa:bb:cc:00:00:09 brd ff:ff:ff:ff:ff:ff
5: mgmt-br.100@mgmt-br: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT
    link/ether aa:bb:cc:00:00:09 brd ff:ff:ff:ff:ff:ff
"""


def test_network_txt_is_wanted():
    assert "network.txt" in WANTED


def test_grubenv_and_ifname_pins():
    assert parse_grubenv(GRUBENV).startswith("multipath=off ifname=eno1:")
    assert parse_grubenv("# GRUB Environment Block\n####") == ""
    assert ifname_pins("console=tty1 ifname=eth9:00-11-22-33-44-55", parse_grubenv(GRUBENV)) == {
        "eth9": "00:11:22:33:44:55", "eno1": "aa:bb:cc:00:00:01", "eno2": "aa:bb:cc:00:00:02"}
    assert ifname_pins(None, "") == {}


def test_module_parameters_from_the_command_line_and_modprobe_d():
    params = module_params("root=x kvm_intel.nested=0 kvm-amd.nested=1",
                           ["options kvm_intel nested=1 enable_apicv=Y\n# comment\noptions bonding max_bonds=0"])
    assert params["kvm_intel"] == {"nested": "N", "enable_apicv": "Y"}  # the command line wins
    assert params["kvm_amd"] == {"nested": "Y"} and params["bonding"] == {"max_bonds": "N"}


def test_ip_link_gives_mac_master_and_kind():
    links = {x["name"]: x for x in parse_ip_link(IP_LINK)}
    assert links["eno1"] == {"name": "eno1", "mac": "aa:bb:cc:00:00:01", "master": "mgmt-bo", "state": "UP",
                             "mtu": 1500, "kind": "ether"}
    assert links["mgmt-bo"]["master"] == "mgmt-br" and links["mgmt-br"]["mac"] == "aa:bb:cc:00:00:09"
    assert links["mgmt-br.100"]["master"] == "" and links["lo"]["kind"] == "loopback"


def test_management_interfaces_keep_names_and_macs_only():
    found = harvester_config_interfaces(HARVESTER_CONFIG)
    assert found == [{"name": "eno1", "mac": "aa:bb:cc:00:00:01"}, {"name": "eno2", "mac": "aa:bb:cc:00:00:02"}]
    assert "SECRET" not in json.dumps(found)
    assert harvester_config_interfaces(": not yaml [") is None and harvester_config_interfaces("a: 1") == []


def test_supportconfig_extras():
    ps = ["root           1       0  0.1  0.0 171234 23456 Ss   01:02:03 /usr/lib/systemd/systemd --switched-root",
          "root           2       0  0.0  0.0      0     0 S    00:00:00 [kthreadd]"]
    files = {"basic-health-check.txt": basic_health(ps_all=ps),
             "fs-diskio.txt": section("/proc/mounts", "a / ext2 ro 0 0\nb /oem ext4 rw 0 0\n\nc /run tmpfs rw 0 0", conf=True),
             "modules.txt": modules([("kvm_intel", {}), ("kvm", {}), ("dm-multipath", {})])
             + section("/etc/modprobe.d/50-kvm.conf", "options kvm_intel nested=0", conf=True),
             "network.txt": section("/sbin/ip -d link", IP_LINK)}
    out = parse_host_extras(SupportConfig(files))
    assert out["pid1_rss_kib"] == 23456 and out["mountinfo_lines"] == 3
    assert out["kernel_modules"] == ["dm_multipath", "kvm", "kvm_intel"]
    assert out["modprobe_params"] == {"kvm_intel": {"nested": "N"}}
    assert [x["name"] for x in out["links"]][:3] == ["lo", "eno1", "mgmt-bo"]
    # /proc/1/status and mountinfo win when present; nothing at all gives no key (unknown, never 0)
    files = {"basic-health-check.txt": section("/proc/1/status", "Name:\tsystemd\nVmRSS:\t   81234 kB", conf=True)
             + section("/proc/1/mountinfo", "1 2 3\n4 5 6", conf=True)}
    out = parse_host_extras(SupportConfig(files))
    assert out["pid1_rss_kib"] == 81234 and out["mountinfo_lines"] == 2
    assert {"pid1_rss_kib", "mountinfo_lines", "links", "kernel_modules"}.isdisjoint(parse_host_extras(SupportConfig({})))


def test_bundle_host_records_get_the_new_fields(tmp_path):
    root = tmp_path / "supportbundle_demo_2026-11-30T09-15-00Z"
    shutil.copytree(FIXTURE, str(root))
    oem = root / "nodes" / "node-a" / "configs" / "oem"
    (oem / "grubenv").write_text(GRUBENV)
    (oem / "harvester.config").write_text(HARVESTER_CONFIG)
    result = audit(bundle=str(root), cluster_name="demo")
    hosts = {h.name: h for h in result.clusters[0].cluster.hosts}
    a = hosts["node-a"]
    assert a.oem_kernel_args.startswith("multipath=off") and a.ifname_pins["eno1"] == "aa:bb:cc:00:00:01"
    assert a.mgmt_interfaces[1]["name"] == "eno2" and a.data_sources["oem_kernel_args"][0] == "bundle"
    # module parameters come from the running command line only: OEM arguments apply at the next boot
    assert "kvm_intel" not in a.module_params
    assert hosts["node-b"].oem_kernel_args is None and hosts["node-b"].ifname_pins == {}
    text = render_json(result)
    assert "TOKEN-SECRET-VALUE" not in text and "$6$hash" not in text
