"""Spec R4: a logon keeps its whole context - how it was made (logon type), the OS users, the failure codes, a
success after a lockout and the raw events - and the report shows them."""
import unittest

HOST = "srv-1"
SRC = "203.0.113.7"


def ev(t, result, code, meaning, via="network (3)", os_user="", account="jdoe"):
    raw = (f"EventCode={code.split()[0]} TargetUserName={account} LogonType={via.split('(')[-1].rstrip(')')} "
           f"IpAddress={SRC} Status={code} marker-{t}")
    return {"t": t, "kind": "logon", "result": result, "code": code, "meaning": meaning, "account": account,
            "target": "", "target_host": HOST, "src_ip": SRC, "src_port": "", "src_host": "", "os_user": os_user,
            "program": "", "privilege": "", "auth": "", "via": via, "sourcetype": "wineventlog", "host": HOST,
            "raw": raw}


def case():
    lg = [ev(i * 30, "invalid credentials", "4625 0xC000006A", "bad password") for i in range(12)]
    lg.append(ev(400, "locked", "4625 0xC0000234", "account locked"))
    lg.append(ev(1000, "success", "4624", "logged on", via="remote interactive (10)", os_user="jdoe-ws"))
    return lg


def model_of(lg):
    from voyager.analyzers import incident
    from voyager.analyzers.incident import logons
    res = {"period": [0, 1000], "hits": [],
           "findings": [dict(f, id=f"l{i + 1}") for i, f in enumerate(logons.steps(lg))]}
    an = logons.analysis(lg)
    res["logons"] = {"analysis": an, "after": logons.after_failures(lg), "rows": logons.account_rows(an),
                     "times": [], "src_hosts": []}
    return res, incident.build(res, set())


class LogonContextTest(unittest.TestCase):
    def test_the_logons_table_tells_how_and_why(self):
        from voyager.analyzers import incident
        res, model = model_of(case())
        md = incident.markdown("Case", res, model)
        sec = md.split("## Logons", 1)[1].split("## ", 1)[0]
        for head in ("Logon via", "OS users", "Failure codes", "Success after lockout"):
            self.assertIn(head, sec)
        row = next(ln for ln in sec.splitlines() if ln.startswith("| jdoe"))
        self.assertIn("remote interactive (10)", row)
        self.assertIn("network (3)", row)
        self.assertIn("jdoe-ws", row)
        self.assertIn("0xC000006A bad password (12)", row)
        self.assertIn("0xC0000234 account locked (1)", row)
        html = incident.render_html("Case", res, model)
        self.assertIn("<th>Success after lockout</th>", html)
        self.assertIn("0xC000006A bad password (12)", html)

    def test_a_logon_step_names_its_logon_type_and_failure_codes(self):
        from voyager.analyzers.incident import logons
        valid = next(f for f in logons.steps(case()) if f["rule"] == "auth.valid")
        self.assertIn("remote interactive (10)", valid["detail"])
        self.assertIn("0xC000006A bad password", valid["detail"])
        self.assertIn("after a lockout", valid["detail"])

    def test_a_logon_step_carries_its_raw_events(self):
        from voyager.analyzers import incident
        res, model = model_of(case())
        s = next(s for s in model["steps"] if s["f"]["rule"] == "auth.valid")
        self.assertEqual(len(s["events"]), 14)
        self.assertIn("marker-1000", s["events"][-1][2])
        html = incident.render_html("Case", res, model)
        self.assertIn("marker-1000", html.split("Events behind each episode", 1)[1])

    def test_the_workbook_logon_sheet_keeps_the_raw_event(self):
        import shutil
        import tempfile
        import zipfile
        from pathlib import Path
        from unittest import mock

        from voyager.analyzers import incident
        from voyager.analyzers.auth import store
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        ed = tmp / "entities"
        ed.mkdir()
        res, _ = model_of(case())
        with mock.patch.object(store, "events", lambda _ed, **_kw: iter(case())):
            incident.write_workbook(tmp / "w.xlsx", res, [], ed)
        with zipfile.ZipFile(tmp / "w.xlsx") as z:
            book = "\n".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))
        self.assertIn("marker-1000", book)
        self.assertIn("remote interactive (10)", book)


if __name__ == "__main__":
    unittest.main()
