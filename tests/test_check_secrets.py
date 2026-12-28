import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "tools/check_secrets.py"
spec = importlib.util.spec_from_file_location("gate", SCRIPT)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
def fake_google(): return b"AI" + b"za" + b"A"*35
def fake_github(): return b"gh" + b"p_" + b"Z"*36
def fake_jwt(role):
    b64 = lambda v: base64.urlsafe_b64encode(json.dumps(v).encode()).rstrip(b"=")
    return b64({"alg": "HS256", "typ": "JWT"}) + b"." + b64({"role": role}) + b"." + b"Z"*20
class GateTest(unittest.TestCase):
    def test_credential_types(self):
        for value, tag in [(fake_google(), "google_web_key"), (fake_github(), "github_token"), (b"sb_" + b"secret_" + b"-"*25, "supabase_secret"), (fake_jwt("service_role"), "jwt_token"), (b"-----BEGIN " + b"PRIVATE KEY-----", "private_key")]:
            self.assertIn(tag, gate.found("app.js", value))
    def test_public_identifiers_and_secret_placeholders(self):
        self.assertEqual(gate.found("app.js", b"sb_publishable_example123456789 " + fake_jwt("anon")), set())
        self.assertEqual(gate.found("workflow.yml", b"private-key: ${{ secrets.PRIVATE_KEY }}"), set())
    def test_vendor_exception_is_narrow(self):
        value = b"a"*128 + fake_google() + b"b"*128
        self.assertIn("google_web_key",gate.found("app.js",value))
        self.assertEqual(gate.found("vendor/ocr/tesseract-core-lstm.wasm.js",value),set())
        self.assertIn("google_web_key",gate.found("vendor/ocr/tesseract-core-lstm.wasm.js",fake_google()))
    def test_filenames(self):
        self.assertIn("sensitive_filename",gate.found(".env",b""))
        self.assertIn("backup_candidate",gate.found("data/backup.json",b"{}"))
    def test_index_and_redacted_output(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            subprocess.run(["git","init","-q",d],check=True)
            (p/"config.js").write_bytes(fake_google())
            subprocess.run(["git","-C",d,"add","config.js"],check=True)
            (p/"config.js").write_text("no secret in working tree")
            r=subprocess.run(["python3",str(SCRIPT),"--repo",d,"--staged"],capture_output=True)
            self.assertEqual(r.returncode,1)
            self.assertNotIn(fake_google(),r.stdout+r.stderr)
            subprocess.run(["git","-C",d,"add","config.js"],check=True)
            self.assertEqual(subprocess.run(["python3",str(SCRIPT),"--repo",d,"--staged"],capture_output=True).returncode,0)
    def test_history_range_blocks_removal_after_secret(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            subprocess.run(["git","init","-q",d],check=True)
            def commit(message, value):
                (p/"x.js").write_bytes(value)
                subprocess.run(["git","-C",d,"add","x.js"],check=True)
                subprocess.run(["git","-C",d,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm",message],check=True)
            commit("base",b"safe")
            commit("bad",fake_google())
            commit("removed",b"safe")
            args=["python3",str(SCRIPT),"--repo",d]
            self.assertEqual(subprocess.run(args+["--tree","HEAD"],capture_output=True).returncode,0)
            r=subprocess.run(args+["--range","HEAD~2..HEAD"],capture_output=True)
            self.assertEqual(r.returncode,1)
            self.assertNotIn(fake_google(),r.stdout+r.stderr)
    def test_artifact_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            self.assertEqual(subprocess.run(["python3",str(SCRIPT),"--artifact",d],capture_output=True).returncode,2)
            (p/"app.js").write_bytes(fake_github())
            r=subprocess.run(["python3",str(SCRIPT),"--artifact",d],capture_output=True)
            self.assertEqual(r.returncode,1)
            self.assertNotIn(fake_github(),r.stdout+r.stderr)
if __name__ == "__main__":
    unittest.main()
