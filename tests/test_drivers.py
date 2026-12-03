import json
import os

import pytest

from harvester_reports.drivers import (driver_family, format_pci_id, is_virtio, is_vmdp, load_driver_csv,
                                      normalise_driver, parse_guest_devices, version_tuple)

SAMPLE = os.path.join(os.path.dirname(__file__), "fixtures", "guest-get-devices-ws2025.json")


def test_load_driver_csv_reports_missing_columns_clearly(tmp_path):
    f = tmp_path / "bad.csv"
    f.write_text("namespace,vm,driver_name\nns,a,Foo\n")
    with pytest.raises(ValueError, match="driver_version"):
        load_driver_csv(str(f))


def test_load_driver_csv_reports_all_missing_columns(tmp_path):
    f = tmp_path / "bad.csv"
    f.write_text("driver_name,driver_version\nFoo,1.0\n")
    with pytest.raises(ValueError, match="namespace"):
        load_driver_csv(str(f))


def test_load_driver_csv_works_with_all_required_columns(tmp_path):
    f = tmp_path / "good.csv"
    f.write_text("namespace,vm,driver_name,driver_version\nns,a,Foo,1.0\n")
    out = load_driver_csv(str(f))
    assert out[("ns", "a")] == [{"name": "Foo", "version": "1.0", "date": "", "vendor_id": None,
                                 "device_id": None, "source": "csv", "signature": ""}]


def test_version_tuple_parses_leading_digits_of_each_part():
    assert version_tuple("2.6.1.51") == (2, 6, 1, 51)
    assert version_tuple("2.6.1.51rc1") == (2, 6, 1, 51)
    assert version_tuple("2.6.1.51-rc1") == (2, 6, 1, 51)
    assert version_tuple("100.94.104.24200") == (100, 94, 104, 24200)


def _sample_text():
    with open(SAMPLE, encoding="utf-8") as fh:
        return fh.read()


def test_parse_guest_devices_real_windows_reply():
    out = parse_guest_devices(_sample_text())
    # five devices, two identical block devices (two disks) collapse into one entry
    assert [d["name"] for d in out] == ["SUSE Serial Driver for Windows", "SUSE Bus/Balloon Driver for Windows",
                                        "SUSE SCSI Driver for Windows", "SUSE Block Driver for Windows"]
    block = out[-1]
    assert block == {"name": "SUSE Block Driver for Windows", "version": "2.6.0.24", "date": "2026-10-19",
                     "vendor_id": 0x1af4, "device_id": 0x1042, "source": "agent", "signature": ""}
    assert out[1]["date"] == "2025-10-13"
    assert all(is_virtio(d) and is_vmdp(d) for d in out)


def test_parse_guest_devices_keeps_pci_devices_with_a_driver_name_only():
    reply = {"return": [
        {"driver-name": "Intel(R) PRO/1000 MT Network Connection", "driver-version": "8.4.13.0",
         "id": {"type": "pci", "vendor-id": 0x8086, "device-id": 0x100e}},
        {"driver-name": "", "driver-version": "1.0", "id": {"type": "pci", "vendor-id": 6900, "device-id": 1}},
        {"driver-version": "1.0", "id": {"type": "pci", "vendor-id": 6900, "device-id": 1}},
        {"driver-name": "Something", "driver-version": "1.0", "id": {"type": "unknown"}},
        {"driver-name": "No date", "driver-version": "1.0", "id": {"type": "pci", "vendor-id": 6966, "device-id": 13}},
    ]}
    out = parse_guest_devices(json.dumps(reply))
    assert [d["name"] for d in out] == ["Intel(R) PRO/1000 MT Network Connection", "No date"]
    assert not is_virtio(out[0]) and out[0]["date"] == ""
    assert not is_virtio(out[1]) and not is_vmdp(out[1])  # 0x1b36: QEMU platform device, Microsoft inbox driver


@pytest.mark.parametrize("text", ["not json", "[]", '{"return": {}}', '{"error": {"class": "CommandNotFound"}}',
                                  '{"return": ["x"]}'])
def test_parse_guest_devices_rejects_bad_replies(text):
    with pytest.raises(ValueError):
        parse_guest_devices(text)


def test_parse_guest_devices_ignores_a_bad_date():
    reply = {"return": [{"driver-name": "SUSE Block Driver for Windows", "driver-version": "1",
                         "driver-date": "soon", "id": {"type": "pci", "vendor-id": 6900, "device-id": 4162}}]}
    assert parse_guest_devices(json.dumps(reply))[0]["date"] == ""


def test_normalise_driver_fills_defaults_for_older_entries():
    assert normalise_driver({"name": "SUSE Network Driver for Windows", "version": "2.6.1.51"}) == {
        "name": "SUSE Network Driver for Windows", "version": "2.6.1.51", "date": "", "vendor_id": None,
        "device_id": None, "source": "csv", "signature": ""}


def test_load_driver_csv_optional_date_and_ids_and_duplicates(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version,driver_date,vendor_id,device_id\n"
                 "ns,a,SUSE Block Driver for Windows,2.6.0.24,2026-10-19,0x1af4,0x1042\n"
                 "ns,a,SUSE Block Driver for Windows,2.6.0.24,2026-10-19,0x1af4,0x1042\n"
                 "ns,a,Other,1.0,,6900,bad\n")
    out = load_driver_csv(str(f))[("ns", "a")]
    assert out == [{"name": "SUSE Block Driver for Windows", "version": "2.6.0.24", "date": "2026-10-19",
                    "vendor_id": 0x1af4, "device_id": 0x1042, "source": "csv", "signature": ""},
                   {"name": "Other", "version": "1.0", "date": "", "vendor_id": 6900, "device_id": None,
                    "source": "csv", "signature": ""}]


def test_driver_family_and_pci_id_format():
    assert driver_family("SUSE Block Driver for Windows #2") == "SUSE Block Driver for Windows"
    assert format_pci_id(0x1af4) == "0x1af4" and format_pci_id(None) == ""


def test_load_driver_csv_strips_the_formula_escape_quote(tmp_path):
    # render_csv's _csv_safe prefixes a cell a spreadsheet would read as a formula with "'": a
    # drivers.csv fed back with --drivers-csv must recover the original name and version.
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version\nns,a,'=HYPERLINK(1),'-1.0\n")
    out = load_driver_csv(str(f))[("ns", "a")][0]
    assert out["name"] == "=HYPERLINK(1)" and out["version"] == "-1.0"


def test_load_driver_csv_leaves_an_unrelated_leading_quote_alone(tmp_path):
    # A leading quote not followed by a formula character is not render_csv's escape: keep it.
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version\nns,a,'Driver,1.0\n")
    assert load_driver_csv(str(f))[("ns", "a")][0]["name"] == "'Driver"


def test_load_driver_csv_cluster_column_is_ignored_without_a_cluster_name(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("cluster,namespace,vm,driver_name,driver_version\n"
                 "prod,ns,a,SUSE Block Driver for Windows,2.6.0.20\n"
                 "dr,ns,a,SUSE Block Driver for Windows,1.0.0.1\n")
    out = load_driver_csv(str(f))[("ns", "a")]
    assert [d["version"] for d in out] == ["2.6.0.20", "1.0.0.1"]


def test_load_driver_csv_cluster_column_filters_by_cluster_name(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("cluster,namespace,vm,driver_name,driver_version\n"
                 "prod,ns,a,SUSE Block Driver for Windows,2.6.0.20\n"
                 "dr,ns,a,SUSE Block Driver for Windows,1.0.0.1\n")
    out = load_driver_csv(str(f), cluster_name="prod")[("ns", "a")]
    assert [d["version"] for d in out] == ["2.6.0.20"]
    assert ("ns", "a") in load_driver_csv(str(f), cluster_name="dr")
    assert load_driver_csv(str(f), cluster_name="other") == {}


def test_load_driver_csv_cluster_name_is_ignored_without_a_cluster_column(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version\nns,a,Foo,1.0\n")
    assert ("ns", "a") in load_driver_csv(str(f), cluster_name="prod")
