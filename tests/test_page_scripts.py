"""Stage 5 (A7): the page scripts share one namespace. main.js adds window.Voyager with the shared helpers; every
page script keeps its names to itself (only Voyager, and WB for the investigations pages, are global); templates
reach page code only through Voyager.* and WB.*."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "app" / "static" / "js"
NODE = shutil.which("node")
HELPERS = ["apiRequest", "showError", "showSuccess", "escapeHTML", "formatDate", "formatJSON", "exportData",
           "copyToClipboard", "getCookie", "vConfirm", "updateUserDropdown"]


def globals_of(page=None):
    argv = [NODE, str(ROOT / "tests" / "page_globals.js"), str(JS / "main.js")] + ([str(page)] if page else [])
    r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@unittest.skipUnless(NODE, "needs node")
class GlobalsTest(unittest.TestCase):
    def test_every_script_parses(self):
        for f in sorted(JS.glob("*.js")):
            r = subprocess.run([NODE, "--check", str(f)], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, (f.name, r.stderr))

    def test_main_adds_only_voyager(self):
        out = globals_of()
        self.assertEqual(out["main"]["added"], ["Voyager"], out)
        self.assertIsNone(out["main"]["error"])

    def test_main_exposes_the_shared_helpers(self):
        code = ("const vm=require('vm'),fs=require('fs');const c={document:{addEventListener(){},querySelector:()=>null,"
                "querySelectorAll:()=>[],createElement:()=>({style:{}}),head:{appendChild(){}}}};c.window=c;"
                "vm.createContext(c);vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),c);"
                "process.stdout.write(JSON.stringify(Object.keys(c.Voyager).filter(k=>typeof c.Voyager[k]==='function')))")
        r = subprocess.run([NODE, "-e", code, str(JS / "main.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(set(HELPERS) - set(json.loads(r.stdout))), [])

    def test_page_scripts_add_nothing_else(self):
        for f in sorted(JS.glob("*.js")):
            if f.name == "main.js":
                continue
            out = globals_of(f)
            allowed = ["Voyager", "WB"] if f.name == "workbench.js" else []
            self.assertEqual([n for n in out["page"]["added"] if n not in allowed], [], (f.name, out))
            if f.name == "workbench.js":
                self.assertEqual(out["page"]["added"], ["WB"], out)



class HelperUseTest(unittest.TestCase):
    def test_bare_helpers_come_from_voyager(self):
        """main.js keeps its helpers inside its IIFE: a page script that calls one by its bare name must take it
        from window.Voyager (const {...} = window.Voyager) or define its own."""
        found = []
        for f in sorted(JS.glob("*.js")):
            if f.name == "main.js":
                continue
            s = f.read_text(encoding="utf-8")
            code = re.sub(r"//[^\n]*", "", s)
            taken = set()
            for m in re.finditer(r"const\s*\{([^}]*)\}\s*=\s*(?:window\.)?Voyager\b", code):
                taken |= {n.strip() for n in m.group(1).split(",")}
            own = set(re.findall(r"(?:function\s+|(?:const|let|var)\s+)([A-Za-z_$][\w$]*)", code))
            for h in HELPERS:
                if re.search(rf"(?<![\w$.]){h}\b(?!\s*:)", code) and h not in taken and h not in own:
                    found.append(f"{f.name}: {h}")
        self.assertEqual(found, [])

class TemplatesTest(unittest.TestCase):
    INLINE = re.compile(r"<script(?![^>]*\bsrc=)(?![^>]*application/json)[^>]*>(.*?)</script>", re.S)

    def test_inline_scripts_use_the_namespace(self):
        """An inline script declares nothing and calls nothing but Voyager.* / WB.* (and methods of its values)."""
        found = []
        for t in sorted((ROOT / "app" / "templates").glob("*.html")):
            for body in self.INLINE.findall(t.read_text(encoding="utf-8")):
                code = re.sub(r"\{\{.*?\}\}", "0", body, flags=re.S)                 # Jinja values
                code = re.sub(r"//[^\n]*", "", code)
                code = re.sub(r"'[^']*'|\"[^\"]*\"", "''", code)                  # string literals
                if re.search(r"\b(const|let|var|function)\b", code):
                    found.append(f"{t.name}: declares a name")
                for head in re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?=[\w$.]*\s*\()", code):
                    if head not in ("Voyager", "WB", "window"):
                        found.append(f"{t.name}: calls {head}")
                if re.search(r"window\.(?!Voyager\b)", code):
                    found.append(f"{t.name}: uses window outside Voyager")
        self.assertEqual(found, [])



@unittest.skipUnless(NODE, "needs node")
class RenderedConfigTest(unittest.TestCase):
    """The detail pages hand their values to the page script as JSON: quotes, ampersands and </script> in them
    arrive unchanged, and the results come with the configuration."""
    ODD = 'a"b\'c&d</script><x>'

    @classmethod
    def setUpClass(cls):
        import sys
        import tempfile
        sys.path.insert(0, str(ROOT))
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs, cls._orig = voyager_settings, voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        with cls.app.app_context():
            cls.sid = _db.Session.create("splunk.example.com", cls.ODD, True)
            did, _ = _db.QueryDefinition.create_pending("search " + cls.ODD)
            _db.QueryDefinition.update_status(did, "completed", {"results": [{"f": cls.ODD}]})
            cls.eid = _db.QueryExecution.record_execution(did, cls.ODD, "splunk.example.com", cls.sid)

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def config_of(self, path, name):
        page = self.app.test_client().get(path, headers={"X-Voyager-Token": self.token})
        self.assertEqual(page.status_code, 200, path)
        html = page.get_data(as_text=True)
        bodies = [b for b in TemplatesTest.INLINE.findall(html) if name in b]
        self.assertEqual(len(bodies), 1, html)
        code = ("const vm=require('vm');const c={Voyager:{}};c.window=c;vm.createContext(c);"
                "vm.runInContext(process.argv[1],c);process.stdout.write(JSON.stringify(c.window.Voyager." + name + "))")
        r = subprocess.run([NODE, "-e", code, bodies[0]],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_execution_detail_config(self):
        cfg = self.config_of(f"/query/execution/{self.eid}", "executionDetailConfig")
        self.assertEqual(cfg["executionId"], self.eid)
        self.assertEqual(cfg["sessionId"], self.sid)
        self.assertEqual(cfg["results"], {"results": [{"f": self.ODD}]})
        self.assertTrue(cfg["sessionDetailUrl"].endswith(f"/{self.sid}"), cfg)

    def test_session_detail_config(self):
        cfg = self.config_of(f"/session/{self.sid}", "sessionDetailConfig")
        self.assertEqual(cfg["sessionId"], self.sid)
        self.assertNotIn("/0", cfg["sessionDetailUrl"] + cfg["executionDetailUrl"])


if __name__ == "__main__":
    unittest.main()
