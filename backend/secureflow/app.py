import json, os, re, uuid, hashlib
from contextlib import asynccontextmanager
from datetime import datetime,timezone,date
from fastapi import FastAPI, HTTPException, Request
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, ValidationError
from typing import Literal
from .db import connect,initialize
from .normalize import normalize,deduplicate,key

def now(): return datetime.now(timezone.utc).isoformat()
def uid(): return str(uuid.uuid4())
def row(r): return dict(r) if r is not None else None
def rows(cursor): return [dict(x) for x in cursor.fetchall()]

@asynccontextmanager
async def lifespan(app):
    initialize()
    yield
app=FastAPI(title="SecureFlow",version="0.1.0",lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost","127.0.0.1","testserver"])
# Local-only prototype: reject cross-origin mutation requests and cap request size.
@app.middleware("http")
async def local_requests(request: Request,call_next):
    origin=request.headers.get("origin")
    allowed={"http://127.0.0.1:5173","http://localhost:5173","http://127.0.0.1:8000","http://localhost:8000"}
    if origin and origin not in allowed:
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail":"Cross-origin requests are disabled"},status_code=403)
    return await call_next(request)

class Report(BaseModel):
    project: str=Field(min_length=1,max_length=100,pattern=r"^[\w ./-]+$")
    commit_sha: str=Field(pattern=r"^[a-fA-F0-9]{7,64}$")
    tool: Literal["semgrep","osv","sarif"]
    tool_version: str=Field(min_length=1,max_length=150)
    scope: str=Field(min_length=1,max_length=200)
    status: Literal["success","failed"]
    duration_seconds: float|None=Field(default=None,ge=0,le=86400)
    error: str|None=Field(default=None,max_length=300)
    report: dict|None=None
    source_id: str|None=Field(default=None,max_length=200,pattern=r"^[A-Za-z0-9_.:/-]+$")

class Triage(BaseModel):
    status: Literal["open","reviewing","fixing","false_positive","exception"]
    note: str=Field(min_length=3,max_length=1000)
    exception_until: date|None=None

class Revalidate(BaseModel):
    prior_scan_id: str
    next_scan_id: str
    note: str=Field(min_length=3,max_length=1000)

def active_status(f):
    if f["status"]=="exception" and (not f["exception_until"] or f["exception_until"]<date.today().isoformat()):
        return "open"
    return f["status"]

def cmp(db,old_id,new_id):
    a=row(db.execute("SELECT * FROM scans WHERE id=?",(old_id,)).fetchone())
    b=row(db.execute("SELECT * FROM scans WHERE id=?",(new_id,)).fetchone())
    if a is None or b is None: raise HTTPException(404,"Scan not found")
    if any(a[k]!=b[k] for k in ("project_id","tool","tool_version","scope")):
        raise HTTPException(409,"Compare successful scans with the same project, tool version and scope")
    if a["status"]!="success" or b["status"]!="success" or a["created_at"]>=b["created_at"]:
        raise HTTPException(409,"Comparison requires two ordered successful scans")
    old={x["finding_id"] for x in rows(db.execute("SELECT finding_id FROM observations WHERE scan_id=?",(old_id,)))}
    new={x["finding_id"] for x in rows(db.execute("SELECT finding_id FROM observations WHERE scan_id=?",(new_id,)))}
    return {"new":sorted(new-old),"not_seen":sorted(old-new),"persistent":sorted(old&new)}

@app.get("/api/health")
def health(): 
    with connect() as db: db.execute("SELECT 1")
    return {"status":"ok"}

@app.post("/api/scans",status_code=201)
async def ingest(request:Request):
    if "application/json" not in request.headers.get("content-type",""):
        raise HTTPException(415,"JSON only")
    body=bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body)>10*1024*1024: raise HTTPException(413,"Report exceeds 10 MiB")
    try: data=Report.model_validate_json(body)
    except ValidationError as e: raise HTTPException(422,"Invalid scan envelope")
    status=data.status; error=data.error; findings=[]
    if status=="success":
        try: findings=deduplicate(normalize(data.tool,data.report))
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
            status="failed";error="Invalid or incomplete scanner output"
        if len(findings)>10000: raise HTTPException(413,"Too many findings")
    t=now();sid=uid(); pid=key("project",data.project)
    digest=hashlib.sha256(json.dumps(data.model_dump(mode="json"),sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
    with connect() as db:
        db.execute("INSERT INTO projects VALUES(?,?,?) ON CONFLICT(id) DO NOTHING",(pid,data.project,t))
        db.execute("INSERT INTO scans VALUES(?,?,?,?,?,?,?,?,?,?)",
            (sid,pid,data.commit_sha.lower(),data.tool,data.tool_version,data.scope,status,data.duration_seconds,error,t))
        if data.source_id:
            inserted=db.execute("INSERT INTO artifact_imports VALUES(?,?,?) ON CONFLICT(source_id) DO NOTHING RETURNING scan_id",
                (data.source_id,digest,sid)).fetchone()
            if inserted is None:
                existing=row(db.execute("SELECT * FROM artifact_imports WHERE source_id=?",(data.source_id,)).fetchone())
                db.execute("DELETE FROM scans WHERE id=?",(sid,))
                if existing["digest"]!=digest:raise HTTPException(409,"Source identifier conflicts with another report")
                previous=row(db.execute("SELECT status FROM scans WHERE id=?",(existing["scan_id"],)).fetchone())
                count=row(db.execute("SELECT COUNT(*) AS total FROM observations WHERE scan_id=?",(existing["scan_id"],)).fetchone())["total"]
                return {"scan_id":existing["scan_id"],"status":previous["status"],"findings":count if previous["status"]=="success" else None,"duplicate":True}
        for f in findings:
            fid=key(pid,data.tool,data.scope,f["fingerprint"])
            db.execute("""INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,severity=excluded.severity,
                 component_version=excluded.component_version,
                 status=CASE WHEN findings.status='resolved' THEN 'open' ELSE findings.status END""",
                 (fid,pid,data.tool,data.scope,f["fingerprint"],f["rule"],f["location"],f["line"],f["severity"],
                  f["reference"],f["component_version"],"open",t,t,None))
            db.execute("INSERT INTO observations VALUES(?,?,?)",(sid,fid,f["severity"]))
    return {"scan_id":sid,"status":status,"findings":len(findings) if status=="success" else None}

@app.get("/api/projects")
def projects():
    with connect() as db: return rows(db.execute("SELECT * FROM projects ORDER BY name"))

@app.get("/api/scans")
def scans(project_id:str|None=None):
    with connect() as db:
        sql="SELECT s.*, p.name AS project FROM scans s JOIN projects p ON p.id=s.project_id"
        return rows(db.execute(sql+(" WHERE s.project_id=?" if project_id else "")+" ORDER BY s.created_at DESC",(project_id,) if project_id else ()))

@app.get("/api/findings")
def findings(project_id:str|None=None):
    with connect() as db:
        sql="SELECT f.*, p.name AS project FROM findings f JOIN projects p ON p.id=f.project_id"
        data=rows(db.execute(sql+(" WHERE f.project_id=?" if project_id else "")+" ORDER BY f.last_seen DESC",(project_id,) if project_id else ()))
        for f in data: f["effective_status"]=active_status(f)
        return data

@app.get("/api/findings/{fid}/history")
def history(fid:str):
    with connect() as db:
        return rows(db.execute("SELECT * FROM triage_events WHERE finding_id=? ORDER BY created_at DESC",(fid,)))

@app.patch("/api/findings/{fid}")
def triage(fid:str,data:Triage):
    if data.status=="exception" and (not data.exception_until or data.exception_until<=date.today()):
        raise HTTPException(422,"Exception requires a future expiry date")
    until=data.exception_until.isoformat() if data.status=="exception" else None
    with connect() as db:
        if not db.execute("SELECT id FROM findings WHERE id=?",(fid,)).fetchone():raise HTTPException(404,"Finding not found")
        db.execute("UPDATE findings SET status=?,exception_until=? WHERE id=?",(data.status,until,fid))
        db.execute("INSERT INTO triage_events VALUES(?,?,?,?,?,?)",(uid(),fid,data.status,data.note,None,now()))
    return {"updated":True}

@app.get("/api/compare")
def compare(old:str,new:str):
    with connect() as db:return cmp(db,old,new)

@app.post("/api/findings/{fid}/revalidate")
def revalidate(fid:str,data:Revalidate):
    with connect() as db:
        d=cmp(db,data.prior_scan_id,data.next_scan_id)
        if fid not in d["not_seen"]:raise HTTPException(409,"Finding must be observed before and absent in the successful later scan")
        latest=row(db.execute("SELECT last_seen FROM findings WHERE id=?",(fid,)).fetchone())
        test=row(db.execute("SELECT created_at FROM scans WHERE id=?",(data.next_scan_id,)).fetchone())
        if not latest or latest["last_seen"]>=test["created_at"]:raise HTTPException(409,"Finding was observed in a later scan")
        db.execute("UPDATE findings SET status='resolved',exception_until=NULL WHERE id=?",(fid,))
        db.execute("INSERT INTO triage_events VALUES(?,?,?,?,?,?)",(uid(),fid,"resolved",data.note,data.next_scan_id,now()))
    return {"updated":True}

@app.get("/api/policy")
def policy(scan_id:str):
    with connect() as db:
        s=row(db.execute("SELECT * FROM scans WHERE id=?",(scan_id,)).fetchone())
        if not s:raise HTTPException(404,"Scan not found")
        if s["status"]!="success":return {"decision":"BLOCK","reason":"scan incomplete","blocking":[]}
        prior=row(db.execute("""SELECT id FROM scans WHERE project_id=? AND tool=? AND scope=? AND tool_version=?
           AND status='success' AND created_at<? ORDER BY created_at DESC LIMIT 1""",
           (s["project_id"],s["tool"],s["scope"],s["tool_version"],s["created_at"])).fetchone())
        # The first scan is the baseline; no previous baseline is a review, not a pass.
        if not prior:return {"decision":"REVIEW","reason":"no comparable successful baseline","blocking":[]}
        new=set(cmp(db,prior["id"],scan_id)["new"])
        fs=rows(db.execute("SELECT f.*, o.severity AS observed_severity FROM findings f JOIN observations o ON o.finding_id=f.id WHERE o.scan_id=?",(scan_id,)))
        blocking=[f["id"] for f in fs if f["id"] in new and f["observed_severity"] in ("HIGH","CRITICAL") and active_status(f) not in ("false_positive","exception")]
        unknown=[f["id"] for f in fs if f["id"] in new and f["observed_severity"]=="UNKNOWN"]
        return {"decision":"BLOCK" if blocking else ("REVIEW" if unknown else "PASS"),
                "reason":"new high/critical findings" if blocking else ("new unclassified findings" if unknown else "no new high/critical findings"),
                "blocking":blocking,"unknown":unknown}
