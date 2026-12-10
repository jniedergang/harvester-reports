"""Exceptions raised by the library and structured partial errors.

A partial error is a dict {"code", "message"} plus optional "kind" (resource kind) and
"target" (namespace/name). Messages never contain kubeconfig content, tokens or file contents.
"""
from typing import Optional

ERROR_CODES = (
    "kubectl_missing",         # kubectl is not installed
    "read_failed",             # a resource list could not be read
    "read_timeout",            # a kubectl call timed out
    "guest_info_failed",       # the guest OS info of one VM could not be read
    "bundle_no_yamls",         # the support bundle has no yamls/ directory
    "bundle_file_unreadable",  # one bundle file could not be read or parsed
    "vm_parse_failed",         # one VM object could not be normalised
    "metrics_failed",          # a Prometheus query failed
    "metrics_timeout",         # a Prometheus query timed out
    "guest_drivers_failed",    # the guest agent of one VM did not return its device drivers
    "exec_forbidden",          # pods/exec is not granted: guest driver collection stopped
    # 0.8.0: host files of a support bundle
    "host_files_unreadable",   # a node archive, supportconfig or kernel log could not be read
    "host_files_unsafe",       # an archive member with an absolute path or "..", refused
    "host_files_too_large",    # a node archive or file above its size cap, skipped
    "host_files_no_match",     # no node of the cluster matches a host of the bundle (combined mode)
    # 0.13.0
    "known_issues_invalid",    # a known issues entry is invalid (skipped), or the table could not be loaded
)


class HarvesterReportsError(Exception):
    """Base class of every error raised by harvester-reports."""

    def __init__(self, message: str, code: Optional[str] = None):
        super().__init__(message)
        self.code = code


class SourceError(HarvesterReportsError):
    """The cluster or bundle could not be read at all."""


class ConfigError(HarvesterReportsError, ValueError):
    """Invalid arguments, configuration or input file."""


def make_error(code: str, message: str, kind: Optional[str] = None, target: Optional[str] = None) -> dict:
    err = {"code": code, "message": message}
    if kind:
        err["kind"] = kind
    if target:
        err["target"] = target
    return err


def read_error_reason(exc: Exception) -> str:
    """Describe a file read error without quoting the file content (YAML errors embed a snippet)."""
    if isinstance(exc, OSError):
        return exc.strerror or type(exc).__name__
    if isinstance(exc, UnicodeDecodeError):
        return "not valid UTF-8"
    mark = getattr(exc, "problem_mark", None)
    if mark is not None:
        return "invalid YAML at line %d" % (mark.line + 1)
    return "invalid content (%s)" % type(exc).__name__
