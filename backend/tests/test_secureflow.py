import unittest, tempfile, os, uuid
from urllib.parse import urlsplit,urlunsplit,parse_qsl,urlencode,quote
from fastapi.testclient import TestClient
from secureflow.app import app
from secureflow.normalize import normalize,deduplicate

def semgrep_report(*ids):
    return {"results":[{"check_id":i,"path":"src/sample.ts","start":{"line":5},
        "extra":{"severity":"ERROR","metadata":{"cwe":"CWE-95"},"lines":"NOT STORED"}} for i in ids],"errors":[]}
def envelope(raw,sha="a"*40,status="success",scope="test"):
    return {"project":"Synthetic fixture","commit_sha":sha,"tool":"semgrep","tool_version":"fixture-v1",
        "status":status,"scope":scope,"report":raw}

class Workflows(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.original_db=os.environ.pop("DATABASE_URL",None)
        self.original_sqlite=os.environ.get("SECUREFLOW_DB")
        self.pg_url=os.environ.get("SECUREFLOW_TEST_POSTGRES_URL")
        self.schema=None
        if self.pg_url:
            import psycopg
            from psycopg import sql
            self.schema="sf_test_"+uuid.uuid4().hex
            with psycopg.connect(self.pg_url,autocommit=True) as pg:
                pg.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            parts=urlsplit(self.pg_url)
            query=dict(parse_qsl(parts.query));query["options"]="-c search_path="+self.schema
            os.environ["DATABASE_URL"]=urlunsplit((parts.scheme,parts.netloc,parts.path,urlencode(query,quote_via=quote),parts.fragment))
        else:
            os.environ["SECUREFLOW_DB"]=self.tmp.name+"/db.sqlite"
        self.client=TestClient(app);self.client.__enter__()
    def tearDown(self):
        try:
            self.client.__exit__(None,None,None)
            if self.pg_url and self.schema:
                import psycopg
                from psycopg import sql
                with psycopg.connect(self.pg_url,autocommit=True) as pg:
                    pg.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(self.schema)))
        finally:
            self.tmp.cleanup()
            if self.original_db is not None: os.environ["DATABASE_URL"]=self.original_db
            else: os.environ.pop("DATABASE_URL",None)
            if self.original_sqlite is not None: os.environ["SECUREFLOW_DB"]=self.original_sqlite
            else: os.environ.pop("SECUREFLOW_DB",None)
    def scan(self,raw,**kw):
        r=self.client.post("/api/scans",json=envelope(raw,**kw));self.assertEqual(r.status_code,201,r.text);return r.json()
    def test_dedup_and_failure(self):
        s=self.scan(semgrep_report("fixture-a","fixture-a"));self.assertEqual(s["findings"],1)
        f=self.client.get("/api/findings").json()[0];self.assertNotIn("NOT STORED",str(f))
        failed=self.scan({"results":[],"errors":[{"type":"parse"}]},sha="b"*40)
        self.assertEqual(failed["status"],"failed");self.assertIsNone(failed["findings"])
        self.assertEqual(self.client.get("/api/policy",params={"scan_id":failed["scan_id"]}).json()["decision"],"BLOCK")
        self.assertEqual(self.client.get("/api/findings").json()[0]["status"],"open")
        self.assertEqual(self.client.get("/api/compare",params={"old":s["scan_id"],"new":failed["scan_id"]}).status_code,409)
    def test_policy_and_revalidation(self):
        baseline=self.scan(semgrep_report("fixture-a"))
        self.assertEqual(self.client.get("/api/policy",params={"scan_id":baseline["scan_id"]}).json()["decision"],"REVIEW")
        later=self.scan(semgrep_report("fixture-b"),sha="b"*40)
        d=self.client.get("/api/compare",params={"old":baseline["scan_id"],"new":later["scan_id"]}).json()
        self.assertEqual(len(d["new"]),1);self.assertEqual(len(d["not_seen"]),1)
        self.assertEqual(self.client.get("/api/policy",params={"scan_id":later["scan_id"]}).json()["decision"],"BLOCK")
        a=d["not_seen"][0];b=d["new"][0]
        self.assertEqual(self.client.patch(f"/api/findings/{a}",json={"status":"exception","note":"temporary"}).status_code,422)
        self.assertEqual(self.client.patch(f"/api/findings/{b}",json={"status":"false_positive","note":"synthetic fixture false positive"}).status_code,200)
        self.assertEqual(self.client.get("/api/policy",params={"scan_id":later["scan_id"]}).json()["decision"],"PASS")
        self.assertEqual(self.client.post(f"/api/findings/{a}/revalidate",json={"prior_scan_id":baseline["scan_id"],"next_scan_id":later["scan_id"],"note":"synthetic correction reviewed"}).status_code,200)
        self.assertEqual(self.client.get(f"/api/findings/{a}/history").json()[0]["status"],"resolved")
        self.scan(semgrep_report("fixture-a"),sha="c"*40)
        self.assertEqual(next(x for x in self.client.get("/api/findings").json() if x["id"]==a)["status"],"open")
    def test_scope_changes_cannot_compare(self):
        a=self.scan(semgrep_report("fixture-a"));b=self.scan(semgrep_report(),sha="b"*40,scope="different")
        self.assertEqual(self.client.get("/api/compare",params={"old":a["scan_id"],"new":b["scan_id"]}).status_code,409)
    def test_cross_origin_and_invalid_input(self):
        self.assertEqual(self.client.post("/api/scans",json=envelope(semgrep_report()),headers={"Origin":"https://example.org"}).status_code,403)
        self.assertEqual(self.client.post("/api/scans",json={"bad":"value"}).status_code,422)
    def test_osv_alias_and_version(self):
        raw={"results":[{"source":{"path":"package-lock.json"},"packages":[{"package":{"name":"example","ecosystem":"npm","version":"1.0.0"},"vulnerabilities":[{"id":"SYNTH-A","aliases":["CVE-9999-0001"]},{"id":"SYNTH-B","aliases":["CVE-9999-0001"],"database_specific":{"severity":"HIGH"}}]}]}]}
        # Invalid real CVE year is intentional: synthetic parser test only.
        out=deduplicate(normalize("osv",raw));self.assertEqual(len(out),1)
        self.assertEqual(out[0]["severity"],"HIGH")
        raw["results"][0]["packages"][0]["package"]["version"]="2.0.0"
        self.assertEqual(deduplicate(normalize("osv",raw))[0]["fingerprint"],out[0]["fingerprint"])
    def test_sarif_failed(self):
        with self.assertRaises(ValueError): normalize("sarif",{"version":"2.1.0","runs":[{"invocations":[{"executionSuccessful":False}],"results":[]}]})
if __name__=="__main__":unittest.main()
