"""Synthetic Linux audit evidence and whole-record encoding parity."""
import base64
import json
from pathlib import Path

import pytest

from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.families import read
from voyager.families.base import decoded_records

FIXTURE = Path(__file__).parent / "fixtures" / "linux"
RECORDS = json.loads((FIXTURE / "records.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIXTURE / "encoded.json").read_text(encoding="utf-8"))
ENCODINGS = ("plain", "base64", "url")
EXECUTION = ("syscall", "argv", "cwd", "exe-path", "title", "eoe")
EXPECTED = {
    "syscall": dict(audit_type="SYSCALL", process="/usr/bin/example-reader", pid="511", user="alice", uid="1001",
                    action="accepted", time="1772694100.012", host="exec.example.net"),
    "title": dict(audit_type="PROCTITLE", command="example-reader --quiet"),
    "coalesced": dict(audit_type="SYSCALL", command="example-reader --quiet", user="alice", process="/usr/bin/example-reader"),
    "sshd": dict(program="sshd", action="accepted", user="alice", src_ip="203.0.113.17", src_port="51007",
                 time="2026-03-05T07:02:00Z", host="exec.example.net"),
    "sudo": dict(program="sudo", action="command", user="alice", command="/usr/bin/id"),
    "su": dict(program="su", action="opened", user="root", uid="0"),
    "cron": dict(program="CRON", action="command", user="alice", command="/usr/bin/example-job --daily"),
}


def raw(name, encoding):
    return RECORDS[name] if encoding == "plain" else ENCODED[name][encoding]


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("name", tuple(EXPECTED))
def test_public_unix_reader_preserves_evidence_across_encodings(name, encoding):
    parser, event = read({"_raw": raw(name, encoding)}, "unix")
    assert parser.name == "unix"
    assert {key: event.get(key) for key in EXPECTED[name]} == EXPECTED[name]
    assert event == read({"_raw": RECORDS[name]}, "unix")[1]


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(("name", "field", "expected"), [
    pytest.param("syscall", "euid", "0", marks=pytest.mark.xfail(strict=True, reason="Scalar reader omits effective UID")),
    pytest.param("coalesced", "cwd", "/home/alice", marks=pytest.mark.xfail(strict=True, reason="Grouped JSON omits CWD")),
    pytest.param("sudo", "target_account", "root", marks=pytest.mark.xfail(strict=True, reason="Sudo omits run-as account")),
    pytest.param("sudo", "tty", "pts/2", marks=pytest.mark.xfail(strict=True, reason="Sudo omits tty and session metadata")),
    pytest.param("su", "actor", "alice", marks=pytest.mark.xfail(strict=True, reason="PAM su omits invoking account")),
    pytest.param("history", "command", "/usr/bin/example-job --daily",
                 marks=pytest.mark.xfail(strict=True, reason="History needs trusted source binding; not a log execution record")),
])
def test_existing_scalar_reader_gaps(name, field, expected, encoding):
    if encoding != "plain":
        assert list(decoded_records(raw(name, encoding))) == [RECORDS[name]]
    _, event = read({"_raw": raw(name, encoding)}, "unix")
    assert (event or {}).get(field) == expected


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_compound_audit_decodes_owned_records_and_masks_command(encoding):
    from voyager.cred_seeds import masker
    from voyager.families.unix_audit import AuditAssembler, coalesce

    stream = AuditAssembler(timeout=5)
    groups = []
    # The relay does not own the event host. A duplicate wrapper is only one part of this event.
    for i, name in enumerate(EXECUTION):
        record = raw(name, encoding)
        if name == "syscall" and encoding == "plain":
            record = f"<85>1 2026-03-05T07:02:00Z relay.example.net auditd 1 - - {record}"
        groups.extend(stream.add(record, source="stream-a", evidence=name, now=i / 4))
        if name == "argv":
            groups.extend(stream.add(RECORDS[name], source="stream-a", evidence="duplicate", now=i / 4))
    assert len(groups) == 1 and groups[0].reason == "eoe"
    event = coalesce(groups[0], mask_command=masker(["fixture marker"]))
    assert event["key"] == ("stream-a", "exec.example.net", "1772694100.012", 81)
    assert event["actor"] == {"login_user": "alice", "auid": 1001, "uid": 1001, "euid": 0}
    assert event["process"] == {"pid": 511, "ppid": 410, "exe": "/usr/bin/example-reader", "cwd": "/home/alice"}
    assert event["session"] == {"id": 7, "tty": "pts2"}
    assert event["action"] == "execve" and event["outcome"] == "success" and event["exit"] == 0
    assert event["command"].startswith("example-reader --password ")
    assert "fixture marker" not in event["command"] and "--quiet" not in event["command"]
    assert event["evidence"] == EXECUTION[:-1]
    assert event["paths"] == (("/usr/bin/example-reader", "NORMAL"),)


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_interleaved_audit_timeout_keeps_socket_paths_and_privilege_separate(encoding):
    from voyager.families.unix_audit import AuditAssembler, coalesce

    stream = AuditAssembler(timeout=2)
    names = ("network", "write", "setuid", "sockaddr", "cron-path", "unit-path", "keys-path", "profile-path")
    for i, name in enumerate(names):
        assert not stream.add(raw(name, encoding), source="stream-a", evidence=name, now=i / 10)
    assert not stream.add(raw("syscall", encoding), source="stream-b", evidence="other", now=0.8)
    rows = {group.key[-1]: coalesce(group) for group in stream.expire(now=2.5)}
    assert set(rows) == {82, 83, 84}
    assert rows[82]["action"] == "connect" and rows[82]["outcome"] == "failure" and rows[82]["exit"] == -111
    assert rows[82]["destination"] == ("198.51.100.25", 443)
    assert rows[82]["paths"] == ()
    assert rows[83]["action"] == "openat" and rows[83]["outcome"] == "success"
    assert rows[83]["paths"] == (("/etc/cron.d/example-task", "CREATE"), ("/etc/systemd/system/example.service", "CREATE"),
                                 ("/home/alice/.ssh/authorized_keys", "CREATE"), ("/home/alice/.profile", "CREATE"))
    assert rows[84]["action"] == "setuid" and rows[84]["actor"]["euid"] == 0
    assert rows[84]["destination"] is None
    assert [group.key[0] for group in stream.finish()] == ["stream-b"]


@pytest.mark.parametrize("encoding", ("base64", "url"))
def test_history_wrapper_decodes_without_claiming_execution(encoding):
    assert list(decoded_records(raw("history", encoding))) == [RECORDS["history"]]


def test_same_serial_on_different_hosts_and_clocks_cannot_supply_process_fields():
    from voyager.families.unix_audit import AuditAssembler, coalesce

    stream = AuditAssembler(timeout=5)
    source = "multi-host-stream"
    records = (RECORDS["syscall"], RECORDS["cwd"].replace("exec.example.net", "other.example.net"),
               RECORDS["cwd"].replace("1772694100.012", "1772694101.012"), RECORDS["title"], RECORDS["eoe"])
    for i, record in enumerate(records[:-1]):
        assert not stream.add(record, source=source, evidence=str(i), now=i)
    completed, = stream.add(records[-1], source=source, evidence="end", now=4)
    assert coalesce(completed)["command"] is None
    observation = coalesce(completed, mask_command=str)
    assert observation["process"]["cwd"] is None
    assert observation["command"] == "example-reader --quiet"
    assert len(stream.finish()) == 2


def test_bounded_audit_groups_do_not_mix_sources_serials_or_malformed_records():
    from voyager.families.unix_audit import AuditAssembler, coalesce

    stream = AuditAssembler(timeout=8, max_pending=2)
    for value in (RECORDS["malformed"], "base64:" + "YWJj" * (MAX_TEXT // 4 + 1)):
        assert not stream.add(value, source="stream-a", evidence="invalid", now=0)
        assert read({"_raw": value}, "unix") == (None, None)
    for name in ("syscall", "network"):
        assert not stream.add(raw(name, "plain"), source="stream-a", evidence=name, now=0)
    evicted, = stream.add(raw("argv", "plain"), source="stream-b", evidence="different stream", now=1)
    assert (evicted.key[0], evicted.key[-1], evicted.reason) == ("stream-a", 81, "capacity")
    final = list(stream.finish())
    assert [(group.key[0], group.key[-1]) for group in final] == [("stream-a", 82), ("stream-b", 81)]
    assert coalesce(final[-1])["process"] == {"pid": None, "ppid": None, "exe": None, "cwd": None}


def audit_observation(records):
    from voyager.families.unix_audit import AuditAssembler, coalesce

    stream = AuditAssembler(timeout=60)
    groups = [group for i, record in enumerate((*records, RECORDS["eoe"]))
              for group in stream.add(record, source="example-stream", evidence=str(i), now=i)]
    group, = groups
    return coalesce(group)


def test_conflicting_scalar_and_path_slots_are_incomplete():
    syscall = RECORDS["syscall"]
    prefix = RECORDS["exe-path"].split("item=")[0]

    def path(slot, name):
        return f'{prefix}item={slot} name="/{name}" nametype=CREATE'
    for first, second in ((0, 1001), (1001, 0)):
        event = audit_observation((syscall.replace("euid=0", f"euid={first} euid={second}"),
                                   path(0, "first"), path(0, "second"), path(1, "outside")))
        assert event["actor"]["euid"] is None
        assert event["paths"] == ()
        assert event["incomplete"]
    event = audit_observation((syscall.replace("items=1", "items=2").replace("euid=0", "euid=0 euid=0"),
                               path(1, "second"), path(0, "first"), path(0, "first")))
    assert event["actor"]["euid"] == 0
    assert event["paths"] == (("/first", "CREATE"), ("/second", "CREATE"))
    assert not event["incomplete"]


def test_group_budget_applies_after_wire_decoding_and_reports_loss():
    prefix = RECORDS["cwd"].split("cwd=")[0]
    cwd = prefix + 'cwd="/' + "x" * 25_000 + '"'
    encoded = "base64:" + base64.b64encode(cwd.encode()).decode()
    plain = audit_observation((RECORDS["syscall"], cwd))
    wrapped = audit_observation((RECORDS["syscall"], encoded))
    assert wrapped == plain and plain["process"]["cwd"] == "/" + "x" * 25_000
    oversized = audit_observation((RECORDS["syscall"], cwd.replace("x" * 25_000, "x" * 33_000)))
    assert oversized["process"]["cwd"] is None and oversized["truncated"]


@pytest.mark.parametrize("count,paths", ((2, (RECORDS["exe-path"],)), (1, ())))
def test_eoe_with_missing_declared_paths_is_incomplete(count, paths):
    syscall = RECORDS["syscall"].replace("items=1", f"items={count}")
    event = audit_observation((syscall, *paths))
    assert event["reason"] == "eoe" and event["incomplete"]


@pytest.mark.parametrize("reason", ("timeout", "capacity", "end"))
def test_close_without_eoe_is_incomplete(reason):
    from voyager.families.unix_audit import AuditAssembler, coalesce

    stream = AuditAssembler(timeout=2, max_pending=1)
    syscall = RECORDS["syscall"].replace("items=1", "items=0")
    assert not stream.add(syscall, source="example-stream", evidence="syscall", now=0)
    if reason == "timeout":
        group, = stream.expire(now=2)
    elif reason == "capacity":
        group, = stream.add(RECORDS["network"], source="example-stream", evidence="network", now=1)
        stream.finish()
    else:
        group, = stream.finish()
    event = coalesce(group)
    assert event["reason"] == reason and event["incomplete"]
