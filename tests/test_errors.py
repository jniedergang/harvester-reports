from harvester_reports.errors import (ERROR_CODES, ConfigError, HarvesterReportsError, SourceError,
                                      make_error)


def test_exception_hierarchy_and_code():
    assert issubclass(SourceError, HarvesterReportsError)
    assert issubclass(ConfigError, HarvesterReportsError)
    assert issubclass(HarvesterReportsError, Exception)
    exc = SourceError("kubectl not found", code="kubectl_missing")
    assert str(exc) == "kubectl not found" and exc.code == "kubectl_missing"
    assert ConfigError("bad").code is None


def test_config_error_stays_a_value_error_for_older_callers():
    assert issubclass(ConfigError, ValueError)


def test_make_error_shape():
    assert make_error("read_failed", "Node: Forbidden") == {"code": "read_failed", "message": "Node: Forbidden"}
    assert make_error("vm_parse_failed", "m", kind="VirtualMachine", target="ns/vm") == {
        "code": "vm_parse_failed", "message": "m", "kind": "VirtualMachine", "target": "ns/vm"}


def test_stable_codes():
    assert set(ERROR_CODES) == {"kubectl_missing", "read_failed", "read_timeout", "guest_info_failed",
                                "guest_drivers_failed", "exec_forbidden",
                                "bundle_no_yamls", "bundle_file_unreadable", "vm_parse_failed",
                                "metrics_failed", "metrics_timeout", "host_files_unreadable", "host_files_unsafe",
                                "host_files_too_large", "host_files_no_match", "known_issues_invalid"}
