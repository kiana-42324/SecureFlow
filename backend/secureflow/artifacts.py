"""Privacy-minimized GitHub Actions report transport and bounded archive import.

The automated importer only trusts known workflow, repository, branch and commit
metadata; it never extracts archive members into the filesystem. Report data are
candidates, not proof of vulnerability reachability.
"""
import argparse, hashlib, io, json, os, re, zipfile, time
from urllib.parse import urlparse
from pathlib import Path
import httpx
from .normalize import normalize,path_of

MAX_BYTES=10*1024*1024
ARTIFACT="secureflow-reports"
ALLOWED_FILES={"semgrep.json","osv.json"}

def safe_report(tool,report):
    # Validate before selecting fields; never include scanner-provided message/source code.
    normalize(tool,report)
    if tool=="semgrep":
        return {"results":[{"check_id":str(r["check_id"])[:300],"path":path_of(r["path"]),
            "start":{"line":int(r["start"]["line"])},"extra":{"severity":r.get("extra",{}).get("severity"),
            "metadata":{"cwe":r.get("extra",{}).get("metadata",{}).get("cwe","")}}}
            for r in report["results"]],"errors":[]}
    if tool=="osv":
        return {"results":[{"source":{"path":path_of(r.get("source",{}).get("path",""))},
            "packages":[{"package":{k:str(p["package"].get(k,""))[:250] for k in ("name","ecosystem","version")},
             "vulnerabilities":[{"id":str(v["id"])[:300],"aliases":[str(a)[:150] for a in v.get("aliases",[])][:30],
              "database_specific":{"severity":v.get("database_specific",{}).get("severity")}}
             for v in p.get("vulnerabilities",[])]} for p in r.get("packages",[])]}
             for r in report["results"]]}
    raise ValueError("Only the configured transport scanners are allowed")

def minimize(envelope):
    out={k:envelope[k] for k in ("project","commit_sha","tool","tool_version","scope","status","duration_seconds")}
    if out["tool"] not in ("semgrep","osv"):raise ValueError("Unexpected scanner")
    if out["status"]=="success":
        try: out["report"]=safe_report(out["tool"],envelope["report"]);out["error"]=None
        except (ValueError,KeyError,TypeError,AttributeError,OverflowError):
            out.update(status="failed",error="report validation failed",report=None)
    elif out["status"]=="failed":
        out.update(report=None,error="scanner failed or incomplete")
    else:raise ValueError("Invalid scan status")
    return out

def decode_archive(content,repo,artifact_id,head_sha):
    if len(content)>MAX_BYTES:raise ValueError("Artifact exceeds byte limit")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo):raise ValueError("Invalid repository")
    if not re.fullmatch(r"[0-9a-f]{40}",head_sha):raise ValueError("Invalid expected commit")
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        info=z.infolist()
        names=[i.filename for i in info]
        if set(names)!=ALLOWED_FILES or len(names)!=2 or sum(i.file_size for i in info)>MAX_BYTES:
            raise ValueError("Archive must contain exactly two bounded report files")
        result=[]
        for i in info:
            if i.is_dir() or i.flag_bits & 1:raise ValueError("Unexpected archive member")
            raw=json.loads(z.read(i))
            if str(raw.get("tool"))+".json"!=i.filename or raw.get("commit_sha")!=head_sha:
                raise ValueError("Report tool or commit does not match artifact")
            report=minimize(raw)
            if report["project"]!=repo.rsplit("/",1)[-1]:raise ValueError("Report project does not match repository")
            report["project"]=repo
            report["source_id"]=f"github:{repo}:{artifact_id}:{i.filename}"
            result.append(report)
        return result

def choose_artifact(run,artifacts,repo,branch="main"):
    if (run.get("head_branch")!=branch or run.get("head_repository",{}).get("full_name")!=repo
        or run.get("event") not in ("push","workflow_dispatch") or run.get("status")!="completed"
        or run.get("path","").split("@")[0]!=".github/workflows/security.yml"):
        raise ValueError("Only completed runs from the configured own-repository branch and security workflow are accepted")
    matches=[a for a in artifacts if a.get("name")==ARTIFACT and not a.get("expired")]
    if len(matches)!=1:raise ValueError("Expected exactly one unexpired report artifact")
    a=matches[0]
    if not isinstance(a.get("id"),int) or a["id"]<1 or not 0<a.get("size_in_bytes",0)<=MAX_BYTES:
        raise ValueError("Invalid artifact metadata")
    embedded=a.get("workflow_run") or {}
    if embedded.get("head_sha") and embedded["head_sha"]!=run["head_sha"]:raise ValueError("Artifact commit mismatch")
    if embedded.get("id") and embedded["id"]!=run["id"]:raise ValueError("Artifact run mismatch")
    return a

def _bounded(response):
    response.raise_for_status()
    out=bytearray()
    for chunk in response.iter_bytes():
        out.extend(chunk)
        if len(out)>MAX_BYTES:raise ValueError("Download exceeds byte limit")
    return bytes(out)

def fetch_reports(client,repo,token,run_id,branch="main"):
    if not token or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo) or run_id<1:
        raise ValueError("A valid repository, run and read-only credential are required")
    base="https://api.github.com/repos/"+repo
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2026-03-10"}
    response=client.get(f"{base}/actions/runs/{run_id}",headers=headers);response.raise_for_status();run=response.json()
    if run.get("id")!=run_id:raise ValueError("Workflow run id mismatch")
    listing=client.get(f"{base}/actions/runs/{run_id}/artifacts",params={"name":ARTIFACT,"per_page":100},headers=headers)
    listing.raise_for_status();a=choose_artifact(run,listing.json()["artifacts"],repo,branch)
    with client.stream("GET",f"{base}/actions/artifacts/{a['id']}/zip",headers=headers,follow_redirects=False) as dl:
        if dl.status_code in (301,302,303,307,308):
            redirect=dl.headers.get("Location","");url=urlparse(redirect)
            host=url.hostname or ""
            if url.scheme!="https" or url.username or url.password or url.port not in (None,443) or not (host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com") or host.endswith(".githubusercontent.com")):
                raise ValueError("Unexpected artifact storage host")
            # Do not forward the repository token to blob storage.
            with client.stream("GET",redirect,follow_redirects=False) as final:content=_bounded(final)
        else:content=_bounded(dl)
    digest=a.get("digest")
    if digest and digest!="sha256:"+hashlib.sha256(content).hexdigest():raise ValueError("Artifact digest mismatch")
    return decode_archive(content,repo,a["id"],run["head_sha"])

def latest_run(client,repo,token,branch="main"):
    if not token or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo):
        raise ValueError("A valid repository and read-only credential are required")
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2026-03-10"}
    query=client.get("https://api.github.com/repos/"+repo+"/actions/workflows/security.yml/runs",
        params={"status":"completed","branch":branch,"per_page":20},headers=headers)
    query.raise_for_status()
    candidates=[r for r in query.json()["workflow_runs"] if r.get("event") in ("push","workflow_dispatch")
        and r.get("head_repository",{}).get("full_name")==repo and r.get("head_branch")==branch]
    if not candidates:raise ValueError("No completed own-repository workflow run available")
    return int(max(candidates,key=lambda r:r["created_at"])["id"])

def ingest(client,reports,base):
    parsed=urlparse(base)
    if parsed.scheme!="http" or parsed.hostname not in ("127.0.0.1","localhost") or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("","/"):
        raise ValueError("Importer only posts to the local SecureFlow API")
    result=[]
    for item in reports:
        response=client.post(base.rstrip("/")+"/api/scans",json=item);response.raise_for_status();result.append(response.json())
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True);p.add_argument("--run-id",type=int);p.add_argument("--branch",default="main")
    p.add_argument("--archive",type=Path);p.add_argument("--artifact-id",type=int);p.add_argument("--head-sha")
    p.add_argument("--api",default="http://127.0.0.1:8000")
    p.add_argument("--latest",action="store_true",help="Fetch the latest completed own-branch security run")
    p.add_argument("--watch",type=int,metavar="SECONDS",help="Repeat --latest every N seconds (minimum 60)")
    a=p.parse_args()
    if a.watch and (not a.latest or a.watch<60 or a.run_id or a.archive):p.error("--watch needs --latest and interval >=60 seconds")
    with httpx.Client(timeout=30,follow_redirects=False,trust_env=False) as local:
        if a.archive:
            if not a.artifact_id or not a.head_sha: p.error("Archive import requires verified artifact id and head sha")
            if a.archive.stat().st_size>MAX_BYTES:raise ValueError("Artifact exceeds limit")
            reports=decode_archive(a.archive.read_bytes(),a.repo,a.artifact_id,a.head_sha)
            print(json.dumps(ingest(local,reports,a.api)))
        elif a.run_id or a.latest:
            token=os.environ.get("SECUREFLOW_GITHUB_TOKEN","")
            # Honor network proxy configuration for GitHub only. Never send local API data through external proxies.
            with httpx.Client(timeout=30,follow_redirects=False) as remote:
                while True:
                    try:
                        run_id=a.run_id or latest_run(remote,a.repo,token,a.branch)
                        reports=fetch_reports(remote,a.repo,token,run_id,a.branch)
                        print(json.dumps(ingest(local,reports,a.api)),flush=True)
                    except (ValueError,httpx.HTTPError,zipfile.BadZipFile) as e:
                        if not a.watch:raise
                        print("Import deferred: "+type(e).__name__,file=os.sys.stderr,flush=True)
                    if not a.watch:return
                    time.sleep(a.watch)
        else: p.error("Provide --run-id, --latest or --archive")
if __name__=="__main__": main()
