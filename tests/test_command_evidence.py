"""Focused Stage A (A1 + A2) tests for canonical command evidence, compact explicit-credential rows,
safe bounded encoded matching, reversible-token redaction, 4688 PID/same-event semantics, unlinked launches,
late exceptions, producer->snapshot->export->digest flow, and rendered artifacts."""
import base64
import json
import zipfile


def _b64_utf16le(text: str) -> str:
    return base64.b64encode(text.encode("utf-16le")).decode("ascii")


def _sample_ka(n_repeats=10, late_exception=False):
    """Synthetic kerberos_analysis with repeated 4648 commands, one exception, one same-event proof, and gaps."""
    base_t = 1770000000.0
    enc_secret = _b64_utf16le("Write-Host 'ping' -Password 'Sup3rSecretValue123!'")
    cmds = [
        {
            "command": "powershell.exe -NoProfile -File C:\\Scripts\\sync.ps1 -Target 192.0.2.50",
            "how": "process launch",
            "host": "wkst01.example.test",
            "source": "win_sec",
            "t": base_t + i * 300,
            "event_t": base_t + i * 300 + 1,
            "pid": str(4000 + i),
            "ref": f"ref-sync-{i}",
            "count": 10 if not late_exception else 1,
        }
        for i in range(n_repeats)
    ]
    cmds.append({
        "command": f"powershell.exe -NoProfile -EncodedCommand {enc_secret}",
        "how": "process launch",
        "host": "wkst01.example.test",
        "source": "win_sec",
        "t": base_t + (n_repeats + 2) * 300,
        "event_t": base_t + (n_repeats + 2) * 300 + 1,
        "pid": "9999",
        "ref": "ref-exc-late",
        "count": 1,
    })
    return enc_secret, {
        "stats": {
            "total_auth_events": 120,
            "tgt_requests": 0,
            "tgs_requests": 0,
            "ticket_renewals": 0,
            "preauth_failures": 0,
            "rc4_tickets": 0,
            "aes_tickets": 0,
            "kerb_logons": 0,
            "ntlm_logons": 0,
            "explicit_4648": 115,
            "elevated_logons": 0,
            "distinct_spns": 0,
            "distinct_explicit_targets": 2,
            "findings_high": 0,
            "findings_medium": 1,
            "removed_window": 0,
            "unknown_window": 0,
        },
        "coverage": {"status": "ok", "eligible": 120, "scanned": 120, "skipped": 0, "failed": 0, "found": 1, "reason": ""},
        "command_reason": "history-gap",
        "explicit_targets": [
            {
                "target_server": "app01.example.test",
                "target_info": "cifs/app01.example.test",
                "subject_account": "svc_runner",
                "target_account": "svc_deploy",
                "process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "hosts": ["wkst01.example.test"],
                "src_ips": ["192.0.2.10"],
                "t0": base_t,
                "t1": base_t + (n_repeats + 3) * 300,
                "count": sum(c["count"] for c in cmds) + 4,
                "launch_history_gap": True,
                "commands": cmds,
                "command_gaps": [
                    {
                        "reason": "incomplete process launch history",
                        "host": "wkst01.example.test",
                        "t0": base_t + 3550,
                        "t1": base_t + 3600,
                        "count": 4,
                    }
                ],
                "unmatched": [],
            },
            {
                "target_server": "db01.example.test",
                "target_info": "db01.example.test",
                "subject_account": "alice",
                "target_account": "dba_admin",
                "process": "C:\\Windows\\System32\\cmd.exe",
                "hosts": ["wkst02.example.test"],
                "src_ips": ["192.0.2.20"],
                "t0": base_t + 100,
                "t1": base_t + 200,
                "count": 12,
                "launch_history_gap": False,
                "commands": [
                    {
                        "command": "cmd.exe /c dir \\\\db01.example.test\\share",
                        "how": "same event",
                        "host": "wkst02.example.test",
                        "source": "win_sec",
                        "t": base_t + 110,
                        "event_t": base_t + 110,
                        "pid": "5150",
                        "ref": "ref-same-1",
                        "count": 2,
                    }
                ],
                "command_gaps": [
                    {
                        "reason": "no matching launch in the pulled data",
                        "host": "wkst02.example.test",
                        "t0": base_t + 100,
                        "t1": base_t + 200,
                        "count": 10,
                    }
                ],
                "unmatched": [],
            },
        ],
        "spn_targets": [],
        "kerb_failures": [],
        "findings": [],
        "blind_spots": [],
        "encryption_breakdown": [],
        "auth_packages": [],
        "logon_types": [],
        "account_summary": [],
    }


def _sample_unlinked_episodes():
    base_t = 1770000000.0
    return [
        {
            "id": "E1",
            "t": base_t + 50,
            "t1": base_t + 55,
            "source": "linux_audit",
            "hosts": ["srv01.example.test"],
            "events": [
                [
                    base_t + 50,
                    "srv01.example.test",
                    "type=EXECVE cmd=curl -s https://updates.example.test/check",
                    "linux_audit",
                    {
                        "command": "curl -s https://updates.example.test/check",
                        "user": "ops_user",
                        "pid": "1234",
                    },
                ]
            ],
            "kinds": [],
            "ents": [],
        }
    ]


def test_reversible_encoded_secret_never_leaks_and_lone_quote_safe():
    from voyager.analyzers.incident import command_evidence as ce

    case_secret = "CaseOnlyTok987!"
    enc_case = _b64_utf16le(f"Invoke-RestMethod https://api.example.test/{case_secret}")
    def scrubber(s):
        return str(s).replace(case_secret, "[case-secret]")

    ka = {
        "explicit_targets": [{
            "target_server": "api.example.test",
            "target_info": "api.example.test",
            "subject_account": "svc_a",
            "target_account": "svc_b",
            "process": "powershell.exe",
            "hosts": ["wkst01.example.test"],
            "src_ips": ["192.0.2.11"],
            "t0": 1770000000.0,
            "t1": 1770000010.0,
            "count": 2,
            "commands": [
                {
                    "command": f"powershell.exe -EncodedCommand {enc_case}",
                    "how": "process launch",
                    "host": "wkst01.example.test",
                    "source": "win_sec",
                    "t": 1770000000.0,
                    "pid": "2222",
                    "ref": "ref-enc-case",
                    "count": 1,
                },
                {
                    "command": '"powershell.exe',
                    "how": "process launch",
                    "host": "wkst01.example.test",
                    "source": "win_sec",
                    "t": 1770000005.0,
                    "pid": "2223",
                    "ref": "ref-quote",
                    "count": 1,
                },
            ],
            "command_gaps": [],
            "unmatched": [],
        }]
    }
    ka["explicit_targets"][0]["unmatched"] = [{"command": f"powershell.exe -enc {enc_case}"}]
    model = ce.build_command_evidence(None, ka, [], scrubber=scrubber)
    dumped = json.dumps([model, ka])
    assert case_secret not in dumped
    assert enc_case not in dumped  # reversible encoded token MUST be redacted!
    for prefix in ("x" * 8200, "-enc " + _b64_utf16le("Write-Host example")):
        value = ce.decode_and_mask_command(f"powershell.exe {prefix} -enc {enc_case}", scrubber)
        assert enc_case not in json.dumps(value)
    assert ce._executable_of("'") == "unknown"


def test_4688_uses_new_process_id_and_same_event_not_launch_and_unlinked_is_executions(monkeypatch):
    from voyager.analyzers.incident import command_evidence as ce
    from voyager.analyzers.base import Analyzer

    fake_obs = [
        {
            "t": 1770000500.0,
            "ref": b"\x01\x02\x03\x04",
            "body": {
                "action": "4688",
                "host": "wkst09.example.test",
                "source": "win_sec",
                "command_fp": "fp-whoami-001",
                "fields": {
                    "computer": "wkst09.example.test",
                    "process_id": "100",        # creator PID - must NOT be used!
                    "new_process_id": "4242",   # new process PID - MUST be used!
                    "process": "C:\\Windows\\System32\\whoami.exe",
                    "command_line": "whoami /all",
                    "user": "bob",
                },
            },
        },
        # Duplicate of same launch in another observation should dedup
        {
            "t": 1770000500.0,
            "ref": b"\x01\x02\x03\x04",
            "body": {
                "action": "4688",
                "host": "wkst09.example.test",
                "source": "win_sec",
                "command_fp": "fp-whoami-001",
                "fields": {
                    "computer": "wkst09.example.test",
                    "process_id": "100",
                    "new_process_id": "4242",
                    "process": "C:\\Windows\\System32\\whoami.exe",
                    "command_line": "whoami /all",
                    "user": "bob",
                },
            },
        },
    ]
    monkeypatch.setattr(Analyzer, "observations", lambda self, ed, kind, analyzer=None: iter(fake_obs))

    _, ka = _sample_ka()
    model = ce.build_command_evidence("fake_ed", ka, _sample_unlinked_episodes())

    # 1. 4688 unlinked launch uses new_process_id=4242, executable=whoami.exe, retains command_fp, counts as execution not attempt
    whoami_groups = [g for g in model["groups"] if g["executable"] == "whoami.exe"]
    assert len(whoami_groups) == 1
    wg = whoami_groups[0]
    assert wg["linked"] is False
    assert wg["attempts"] == 0
    assert wg["executions"] == 1
    wv = wg["variants"][0]
    assert wv["command_fp"] and "fp-whoami-001" not in json.dumps(model)
    assert wv["attempts"] == 0
    assert wv["executions"] == 1
    assert any(inst["pid"] == "4242" and inst["instance_id"].startswith("CI-") for inst in wv["instances"])
    assert not any(inst["pid"] == "100" for inst in wv["instances"])

    # 2. Same-event proof on row 1 (db01) is NOT counted as a process launch instance
    row1 = ka["explicit_targets"][1]
    assert row1["command_summary"]["process_instances"] == 0
    assert row1["command_summary"]["same_event_proofs"] == 1


def test_late_exception_over_512_retained_and_structural_grouping():
    from voyager.analyzers.incident import command_evidence as ce

    enc_secret, ka = _sample_ka(n_repeats=550, late_exception=True)
    model = ce.build_command_evidence(None, ka, [])
    dumped = json.dumps(model)
    assert "Sup3rSecretValue123!" not in dumped
    assert enc_secret not in dumped

    # Structural grouping: sync.ps1 vs -EncodedCommand are distinct structural groups
    ps_groups = [g for g in model["groups"] if g["executable"] == "powershell.exe"]
    assert len(ps_groups) == 2
    exc_groups = [g for g in ps_groups if g["exception_variants"] > 0]
    assert len(exc_groups) == 1
    exc_v = exc_groups[0]["variants"][0]
    assert exc_v["is_exception"] is True
    assert exc_v["suspicious"] is True
    # Late exception instance (after 550 repeats) and its timestamp MUST be retained
    assert any(inst["ref"] == "ref-exc-late" and inst["instance_id"].startswith("CI-") for inst in exc_v["instances"])
    assert exc_v["last_t"] is not None
    # Periodic group (550 repeats) still recognized as periodic
    sync_groups = [g for g in ps_groups if g["attempts"] == 550]
    assert len(sync_groups) == 1
    assert sync_groups[0]["periodicity"] == "periodic"


def test_command_only_unlinked_case_snapshot_pdf_workbook_digest(tmp_path):
    from voyager.analyzers.incident import command_evidence as ce
    from voyager.analyzers.incident.pdf_report.analyses import _sec_kerberos_auth
    from voyager.analyzers.incident import exports
    from voyager.sources import digest as digest_mod

    empty_ka = {"stats": {"total_auth_events": 0}, "explicit_targets": [], "spn_targets": [], "kerb_failures": [], "findings": []}
    eps = _sample_unlinked_episodes()
    cmd_ev = ce.build_command_evidence(None, empty_ka, eps)
    snap = {
        "kerberos_analysis": empty_ka,
        "command_evidence": cmd_ev,
        "assessment": {},
        "coverage": {},
        "gaps": [],
    }

    # PDF renders Command Evidence Summary even with 0 auth events!
    html, count = _sec_kerberos_auth(snap, lambda s: s)
    assert count > 0
    assert "Command Evidence Summary" in html
    assert "curl" in html

    # Workbook contains Command evidence sheet
    ed = tmp_path / "entities"
    ed.mkdir()
    xlsx_path = tmp_path / "incident_events.xlsx"
    res = {"findings": [], "hits": [], "windows": {}, "coverage": {}}
    exports.write_workbook(xlsx_path, res, [], ed, snap=snap)
    with zipfile.ZipFile(xlsx_path) as zf:
        assert "Command evidence" in zf.read("xl/workbook.xml").decode("utf-8", "replace")

    # Digest _workspace_triage does NOT early-return on command-only case
    ws_lines, _, _, _ = digest_mod._workspace_triage(
        ed, res, {"creds": [], "keys": []}, {}, snap=snap, base=1770000000.0, allow_snapshot=False
    )
    joined = "\n".join(ws_lines)
    assert "Command evidence" in joined
    assert "updates.example.test" not in joined  # sanitized digest never leaks raw command bodies


def test_launch_identity_survives_masking_without_exporting_fingerprints():
    from test_kerberos import ExplicitTargetCommandTest as sample
    from voyager.analyzers.incident import command_evidence as ce, kerberos
    events = [sample.launch(10, "tool.exe --password MarkerA1 run"), sample.explicit(15),
              sample.explicit(20), sample.launch(30, "tool.exe --password MarkerB2 run"), sample.explicit(35)]
    ka = kerberos.analyze_kerberos(raw_events=events)
    model = ce.build_command_evidence(None, ka)
    summary = ka["explicit_targets"][0]["command_summary"]
    assert (summary["attempts"], summary["process_instances"], summary["distinct_commands"]) == (3, 2, 2)
    assert "Marker" not in json.dumps([ka, model])
    assert "Command FP" not in ce.WORKBOOK_COLS


def test_exact_launch_cadence_after_thousands_of_repetitions():
    from voyager.analyzers.incident.command_evidence import _TimingAcc
    clock = _TimingAcc()
    for i in range(4097):
        clock.add(i * 600)
    assert clock.summary()["median_interval_s"] == 600


def test_partial_url_encoding_masks_the_whole_secret():
    from voyager.analyzers.incident.command_evidence import decode_and_mask_command
    data = decode_and_mask_command("tool%20--password%20MarkerA1")
    assert "MarkerA1" not in json.dumps(data)


def test_pdf_no_arbitrary_variant_truncation():
    from voyager.analyzers.incident import command_evidence as ce
    from voyager.analyzers.incident.pdf_report.analyses import _sec_kerberos_auth

    base_t = 1770000000.0
    # 6 distinct suspicious variants in one explicit target
    cmds = [
        {
            "command": f"powershell.exe -ExecutionPolicy Bypass -File C:\\Temp\\task_{i}.ps1 -Id {i}",
            "how": "process launch",
            "host": "wkst01.example.test",
            "source": "win_sec",
            "t": base_t + i * 10,
            "pid": str(3000 + i),
            "ref": f"ref-s-{i}",
            "count": 1,
        }
        for i in range(6)
    ]
    ka = {
        "stats": {"total_auth_events": 6, "explicit_4648": 6},
        "explicit_targets": [{
            "target_server": "srv01.example.test",
            "target_info": "srv01.example.test",
            "subject_account": "u1",
            "target_account": "u2",
            "process": "powershell.exe",
            "hosts": ["wkst01.example.test"],
            "src_ips": ["192.0.2.30"],
            "t0": base_t,
            "t1": base_t + 60,
            "count": 6,
            "commands": cmds,
            "command_gaps": [],
            "unmatched": [],
        }],
        "spn_targets": [],
        "kerb_failures": [],
        "findings": [],
    }
    cmd_ev = ce.build_command_evidence(None, ka, [])
    html, _ = _sec_kerberos_auth({"kerberos_analysis": ka, "command_evidence": cmd_ev}, lambda s: s)
    for i in range(6):
        assert f"task_{i}.ps1" in html


def test_multiple_and_nested_carriers_fail_closed():
    from voyager.analyzers.incident.command_evidence import decode_and_mask_command
    secret = 'SyntheticHiddenValue77'
    b = base64.b64encode(('task --password ' + secret).encode()).decode()
    benign = _b64_utf16le('Write-Host example')
    for cmd in ('tool LongDirectoryIdentifierWithoutSpaces ' + b,
                'tool -enc ' + benign + ' ' + b + ' task%20--password%20' + secret,
                'tool -enc ' + _b64_utf16le('tool ' + b), 'tool ' + 'x' * 8300 + ' ' + b):
        dumped = json.dumps(decode_and_mask_command(cmd))
        assert secret not in dumped and b.rstrip('=') not in dumped


def test_request_exhibit_is_not_a_launch():
    from voyager.analyzers.incident import command_evidence as ce, command_assessment as ca
    ep = {'id': 'E7', 'source': 'request', 'events': [[12, 'server.example.com', '', '', {'command': 'sync example'}]]}
    result = ce.build_command_evidence(None, {}, [ep])
    ca.assess_command_evidence(result)
    g, = result['groups']
    assert g['process_instances'] == g['executions'] == 0
    assert g['records'] == 1 and g['assessment']['observed_impact']['status'] == 'record_only'
    assert 'E7' in g['witnesses']


def test_missing_evidence_in_pdf_is_not_cut():
    from voyager.analyzers.incident import command_evidence as ce
    from voyager.analyzers.incident.pdf_report.analyses import _sec_kerberos_auth
    ev = ce.build_command_evidence(None, {}, _sample_unlinked_episodes())
    ev['groups'][0]['assessment'] = {'missing_evidence': ['first', 'second', 'last limit']}
    assert 'last limit' in _sec_kerberos_auth({'command_evidence': ev}, str)[0]


def test_encoded_episode_copies_and_workbook_are_safe():
    from voyager.analyzers.incident import command_evidence as ce
    from voyager.analyzers.incident.pdf_report.analyses import _sec_kerberos_auth
    payload = base64.b64encode(b'task --password SampleOnlyValue77').decode()
    cmd = 'task --label IdentifierThatIsMoreThanThirtyCharacters ' + payload
    ep = {'id': 'E8', 'source': 'request', 'events': [[12, 'server.example.com', 'request ' + cmd, cmd, {'command': cmd}]]}
    result = ce.build_command_evidence(None, {}, [ep])
    pdf, _ = _sec_kerberos_auth({'command_evidence': result}, str)
    assert payload not in json.dumps([result, list(ce.workbook_rows(result)), pdf, ep])


def test_full_template_distinguishes_late_arguments():
    from voyager.analyzers.incident import command_evidence as ce
    prefix = 'task ' + 'ordinary option ' * 25
    events = [[i, 'node.example.com', '', '', {'command': prefix + action}]
              for i, action in enumerate(('read', 'write'))]
    result = ce.build_command_evidence(None, {}, [{'events': events}])
    assert len(result['groups']) == 2


def test_command_variables_and_spaces_are_not_payloads():
    from voyager.analyzers.incident.command_evidence import decode_and_mask_command
    for text in ('task %DATE% %CD% %DEBUG%', 'task report%20file', 'task %20'):
        view = decode_and_mask_command(text)
        assert not view['encoded'] and not view['suspicious_reasons']
        assert text in view['command_masked']
    for text in ('task%20--password%20PrivateExample', 'task+--password%20PrivateExample',
                 'task%20--password+PrivateExample', 'task+--password%3DPrivateExample'):
        assert 'PrivateExample' not in json.dumps(decode_and_mask_command(text))


def test_scan_tail_and_large_decoded_payload_without_negative_claims():
    from voyager.analyzers.incident import command_evidence as ce, command_correlation as cc, command_assessment as ca
    text = 'task ' + 'ordinary ' * 8200 + 'https://late.example.com/run'
    assert ce._extract_destinations(text) == ['late.example.com']
    assert 'late.example.com' in {o['value'] for o in cc.extract_observables({'command_masked': text})}
    view = ce.decode_and_mask_command('pwsh -enc ' + _b64_utf16le(text + ' downloadstring'))
    assert 'download_cradle' in view['suspicious_reasons']
    assert 'late.example.com' in {o['value'] for o in cc.extract_observables(view)}
    ev = ce.build_command_evidence(None, {}, [{'events': [[1, 'node.example.com', '', '', {'command': 'task -EncodedCommand A'}]]}])
    ca.assess_command_evidence(ev)
    assess = ev['groups'][0]['assessment']
    assert 'No active credential' not in json.dumps(assess)
    assert 'incomplete' in str(assess['missing_evidence']).lower()
    mixed = ce.decode_and_mask_command('tool base64:SGVsbG8= base64:!')
    assert mixed['scan_incomplete']
    assert ce.decode_and_mask_command('tool -EncodedCommand QQBhAA== -EncodedCommand !')['scan_incomplete']


def test_routine_variants_are_spooled_and_workbook_stays_complete(tmp_path, monkeypatch):
    from test_explicit_accounts import _ready
    from voyager import published
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace, command_evidence as ce
    from voyager.analyzers.incident.command_spool import proofs
    d, ed, sp = _ready(tmp_path, monkeypatch)
    def commands(*args):
        for i in range(120):
            yield {'command': 'inventory --job ' + str(10000+i), 'command_fp': '', 'process': 'inventory',
                   'host': 'node.example.com', 'pid': str(100+i), 't': 100+i, 'event_t': None,
                   'source': 'corp', 'ref': str(i), 'caller': 'alice', 'supplied_identity': '', 'destination': '',
                   'linked': False, 'explicit_id': '', 'count': 1, 'how': 'retained process launch'}
    monkeypatch.setattr(ce, '_reconciled_actions', commands)
    with proofs() as db:
        g, = ce.build_command_evidence(None, {}, proof_db=db)['groups']
        assert not isinstance(g['variants'], list)
        assert sum(1 for _ in g['variants']) == 120
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    snap = workspace.read(ed)
    g, = [g for g in snap['command_evidence']['groups'] if g['executable'] == 'inventory']
    assert g['variant_count'] == 120 and g['variants'] == []
    assert 'inventory --job 10119' not in json.dumps(g)
    with zipfile.ZipFile(published.path(ed, 'incident_events.xlsx')) as z:
        assert sum(z.read(n).count(b'inventory --job ') for n in z.namelist() if n.startswith('xl/worksheets/')) == 120


def test_compact_command_pdf_points_to_workbook():
    from voyager.analyzers.incident.pdf_report.analyses import _sec_kerberos_auth
    g = {'group_id': 'CG-1', 'template': 'inventory --job <num>', 'variants': [], 'variant_count': 120}
    html, _ = _sec_kerberos_auth({'command_evidence': {'groups': [g]}}, str)
    assert 'inventory --job &lt;num&gt;' in html and '120 additional routine variants' in html


def test_short_options_require_a_powershell_executable():
    from voyager.analyzers.incident import command_evidence as ce
    for text in ('grep -e error app.log', "sed -e 's/a/b/' file", 'ssh -e none host', 'echo -e text',
                 'grep -ec error', 'echo -en hello', 'other -enc value', 'grep -e powershell.exe'):
        view = ce.decode_and_mask_command(text)
        assert view['command_masked'] == text
        assert not view['encoded'] and not view['scan_incomplete'] and not view['suspicious_reasons']
    payload = _b64_utf16le('hello')
    for exe in ('pwsh', '/usr/bin/pwsh', 'PowerShell.EXE', r'"C:\Program Files\Shell\pwsh.exe"'):
        for opt in ('-e', '-ec', '-en', '-enc'):
            view = ce.decode_and_mask_command(f'{exe} {opt} {payload}')
            assert view['encoded'] and 'encoded_command' in view['suspicious_reasons']
            assert 'hello' in view['decoded_masked'] and payload not in str(view)
    for text in ('task -EncodedCommand ' + payload, 'task FromBase64String("SGVsbG8=")'):
        assert ce.decode_and_mask_command(text)['encoded']
    assert ce.decode_and_mask_command('pwsh -en !')['scan_incomplete']
    result = ce.build_command_evidence(None, {'explicit_targets': [{'process': 'pwsh.exe', 'commands': [
        {'command': '-ec ' + payload, 'pid': '12', 't': 11}]}]})
    assert payload not in json.dumps(result) and result['groups'][0]['suspicious_variants'] == 1


def test_wrapped_and_unquoted_shell_short_payloads():
    from voyager.analyzers.incident import command_evidence as ce
    payload = _b64_utf16le('hello')
    for prefix in (
        'cmd /c powershell',
        'cmd /q /c powershell',
        'cmd /c /s /d powershell',
        'cmd /d /s /e:on /v:off /c pwsh',
        'cmd /q /c cmd /s /c powershell',
        r'C:\Program Files\Shell\pwsh.exe',
    ):
        for opt in ('-e', '-enc'):
            view = ce.decode_and_mask_command(f'{prefix} -e {payload}' if opt == '-e' else f'{prefix} {opt} {payload}')
            assert view['encoded'] and 'hello' in view['decoded_masked'] and payload not in str(view)
    nested_quoted = ce.decode_and_mask_command(f'cmd /q /c "cmd /s /c powershell -e {payload}"')
    assert nested_quoted['encoded'] and 'hello' in nested_quoted['decoded_masked'] and payload not in str(nested_quoted)
    for prefix in ('cmd /c grep', 'cmd /q /c grep', 'echo powershell', r'C:\tools\grep.exe -e C:\tools\pwsh.exe'):
        text = f'{prefix} -e error'
        assert ce.decode_and_mask_command(text)['command_masked'] == text
    assert ce._image(r'C:\tools\mytool -e C:\tools\pwsh.exe') == ('mytool', r'-e C:\tools\pwsh.exe')
    assert ce._image(r'C:\tools\mytool arg C:\tools\pwsh.exe') == ('mytool', r'arg C:\tools\pwsh.exe')
    assert ce._image(r'C:\Program Files\My Tools\run.bat /arg') == ('run.bat', '/arg')
    text = r'C:\tools\mytool -e C:\tools\pwsh.exe'
    assert ce.decode_and_mask_command(text)['command_masked'] == text


def _inventory_report(monkeypatch, lines):
    from voyager.analyzers.incident import command_assessment as ca, command_evidence as ce, command_spool, process_lineage
    def commands(*args):
        for i, line in enumerate(lines):
            yield {'command': line,
                   'command_fp': '', 'process': 'inventory', 'host': 'node.example.com', 'pid': str(100+i),
                   't': 100+i, 'event_t': None, 'source': 'corp', 'ref': str(i), 'caller': '',
                   'supplied_identity': '', 'destination': '', 'linked': False, 'explicit_id': '',
                   'count': 1, 'how': 'retained process launch'}
    monkeypatch.setattr(ce, '_reconciled_actions', commands)
    with command_spool.proofs() as db:
        ev = ce.build_command_evidence(None, {}, proof_db=db)
        process_lineage.reconstruct_process_lineage(None, ev)
        ca.assess_command_evidence(ev)
        command_spool.compact(ev)
    return ev


def test_plain_exception_beside_500_repeats_reaches_report(monkeypatch):
    ev = _inventory_report(monkeypatch, ['inventory status'] * 500 + ['inventory export'])
    group, = [g for g in ev['groups'] if g['executions'] == 1]
    assert group['exception_variants'] == 1 and not group['suspicious_variants']
    variant, = group['variants']
    deviation, = group['assessment']['variant_deviations']
    assert variant['is_exception'] and deviation['is_rare'] and deviation['variant_id'] == variant['variant_id']
    highlight, = ev['assessment']['highlights']
    marker, = ev['assessment']['timeline_markers']
    assert highlight['group_id'] == marker['group_id'] == group['group_id'] and marker['t'] == 600
    tree, = group['process_lineage']['trees']
    assert 'suspicious_deviation' in tree['why_sampled']
    from voyager.analyzers.incident import command_assessment as ca
    after = ca._assess_group(group, {'exposure_relation': 'after_exposure_only', 'exposure_refs': ['K1']}, {})
    assert after['category'] == 'unauthorized_or_suspicious'
    assert 'Suspicious command content' not in after['most_plausible']


def test_rare_family_uses_one_witness_only_while_neighbours_are_rare_together(monkeypatch):
    lines = ['inventory status'] * 20 + ['inventory --job 12345', 'inventory --job 23456', 'inventory export']
    ev = _inventory_report(monkeypatch, lines)
    family, = [g for g in ev['groups'] if g['variant_count'] == 2]
    assert len(family['variants']) == 2 and len(family['assessment']['variant_deviations']) == 1
    assert len(ev['assessment']['highlights']) == 2
    crowded = _inventory_report(monkeypatch, lines + ['inventory view', 'inventory list'])
    assert not crowded['assessment']['highlights']


def test_one_off_neighbour_is_one_group_note_not_a_tree_per_variant(monkeypatch):
    ev = _inventory_report(monkeypatch, ['inventory status'] * 200 + [f'inventory --job {10000+i}' for i in range(120)])
    group, = [g for g in ev['groups'] if g['variant_count'] == 120]
    assert group['exception_variants'] == 0 and not group['variants']
    assert not group['assessment']['variant_deviations'] and not ev['assessment']['highlights']
    notes = [s for s in group['assessment']['supporting_evidence'] if 'one-off' in s]
    assert len(notes) == 1 and '120' in notes[0]
    assert group['process_lineage']['sampled_count'] < 10


def test_many_one_off_arguments_inside_repeated_family_are_one_note(monkeypatch):
    ev = _inventory_report(monkeypatch, ['inventory --job 99999'] * 3 + [f'inventory --job {10000+i}' for i in range(1000)])
    group, = ev['groups']
    assert group['exception_variants'] == 0 and not group['variants']
    assert not group['assessment']['variant_deviations'] and not ev['assessment']['highlights']
    notes = [s for s in group['assessment']['supporting_evidence'] if 'one-off' in s]
    assert len(notes) == 1 and '1,000' in notes[0]
    assert group['process_lineage']['sampled_count'] < 10
