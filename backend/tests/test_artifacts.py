import io,json,zipfile,unittest,hashlib,httpx
from secureflow.artifacts import minimize,decode_archive,fetch_reports,ingest,choose_artifact,latest_run
import test_secureflow as tests
from test_secureflow import envelope,semgrep_report
SHA="a"*40
REPO="example/secureflow"
RUN={"id":20,"head_branch":"main","head_repository":{"full_name":REPO},"event":"push","status":"completed",
     "path":".github/workflows/security.yml","head_sha":SHA}
def reports():
    f=envelope(semgrep_report("fixture-rule"))
    f.update(project="secureflow")
    f["duration_seconds"]=1
    f["report"]["results"][0]["extra"]["message"]="PRIVATE RAW MESSAGE"
    f["report"]["results"][0]["extra"]["metavars"]={"foo":"PRIVATE METAVAR"}
    o=dict(f,tool="osv",scope="npm",report={"results":[]})
    return {"semgrep.json":f,"osv.json":o}
def archive(report_map):
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED) as z:
        for k,v in report_map.items():z.writestr(k,json.dumps(v))
    return b.getvalue()
class ArtifactParser(unittest.TestCase):
    def test_minimization_and_archive(self):
        r=reports();data=archive({k:minimize(v) for k,v in r.items()})
        out=decode_archive(data,REPO,8,SHA)
        self.assertEqual(len(out),2)
        self.assertNotIn("PRIVATE",str(out));self.assertNotIn("NOT STORED",str(out))
        self.assertEqual(out[0]["source_id"],"github:example/secureflow:8:semgrep.json")
    def test_reject_extra_or_mismatched_commit(self):
        r=reports();r["../escape.json"]={}
        with self.assertRaises(ValueError):decode_archive(archive(r),REPO,8,SHA)
        with self.assertRaises(ValueError):decode_archive(archive(reports()),REPO,8,"b"*40)
    def test_reject_untrusted_run(self):
        r=dict(RUN,head_repository={"full_name":"someone/fork"})
        with self.assertRaises(ValueError):choose_artifact(r,[],REPO)
    def test_remote_flow_token_not_forwarded(self):
        payload=archive({k:minimize(v) for k,v in reports().items()})
        def handler(req):
            if req.url.host=="api.github.com":
                self.assertEqual(req.headers.get("authorization"),"Bearer test-only")
                if req.url.path.endswith("/runs/20"):return httpx.Response(200,json=RUN)
                if req.url.path.endswith("/runs/20/artifacts"):return httpx.Response(200,json={"artifacts":[{"id":8,"name":"secureflow-reports","expired":False,"size_in_bytes":len(payload),"digest":"sha256:"+hashlib.sha256(payload).hexdigest()}]})
                if req.url.path.endswith("/artifacts/8/zip"):return httpx.Response(302,headers={"Location":"https://test.blob.core.windows.net/example?temporary=fixture"})
            if req.url.host=="test.blob.core.windows.net":
                self.assertNotIn("authorization",req.headers)
                return httpx.Response(200,content=payload)
            return httpx.Response(404)
        with httpx.Client(transport=httpx.MockTransport(handler)) as c:
            self.assertEqual(len(fetch_reports(c,REPO,"test-only",20)),2)
    def test_latest_selects_own_push(self):
        later=dict(RUN,id=21,created_at="2026-01-02T00:00:00Z")
        older=dict(RUN,id=20,created_at="2026-01-01T00:00:00Z")
        fork=dict(later,id=22,head_repository={"full_name":"external/fork"},created_at="2026-01-03T00:00:00Z")
        with httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,json={"workflow_runs":[fork,older,later]}))) as c:
            self.assertEqual(latest_run(c,REPO,"fixture-token"),21)
    def test_non_local_ingest_rejected(self):
        with httpx.Client(transport=httpx.MockTransport(lambda _:httpx.Response(500))) as c:
            with self.assertRaises(ValueError):ingest(c,[],"https://example.org")
# Reuse DB setup without inheriting duplicate test methods.
class Idempotent(unittest.TestCase):
    setUp=tests.Workflows.setUp
    tearDown=tests.Workflows.tearDown
    def test_artifact_idempotency_conflict(self):
        d=decode_archive(archive(reports()),REPO,8,SHA)[0]
        a=self.client.post("/api/scans",json=d);self.assertEqual(a.status_code,201,a.text)
        b=self.client.post("/api/scans",json=d);self.assertEqual(a.json()["scan_id"],b.json()["scan_id"])
        self.assertTrue(b.json()["duplicate"])
        d["duration_seconds"]=2
        self.assertEqual(self.client.post("/api/scans",json=d).status_code,409)
        self.assertEqual(len(self.client.get("/api/scans").json()),1)
