"""An event reader can stop early when no later success needs correlating."""
import sys
from functools import partial

from tests.test_kerberos import event, rules
from voyager.analyzers.incident import coverage, kerberos


def test_spilled_preauth_failures_finish_without_a_late_cursor_error(monkeypatch):
    monkeypatch.setattr(coverage, "DiskBackedEventSpool", partial(coverage.DiskBackedEventSpool, mem_limit=1000))
    errors = []
    monkeypatch.setattr(sys, "unraisablehook", lambda error: errors.append(error.exc_value))
    events = (event(4771, i, TargetUserName="alice", IpAddress="192.0.2.9", FailureCode="0x18")
              for i in range(1, 1002))
    result = kerberos.analyze_kerberos(raw_events=events)
    assert [(f["count"], f["severity"]) for f in rules(result, "preauth_burst")] == [(1001, "medium")]
    assert not errors
