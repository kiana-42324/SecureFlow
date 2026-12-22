import os, sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = (
"""CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
 commit_sha TEXT NOT NULL, tool TEXT NOT NULL, tool_version TEXT NOT NULL, scope TEXT NOT NULL,
 status TEXT NOT NULL, duration REAL, error TEXT, created_at TEXT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
 tool TEXT NOT NULL, scope TEXT NOT NULL, fingerprint TEXT NOT NULL, rule TEXT NOT NULL,
 location TEXT NOT NULL, line INTEGER, severity TEXT NOT NULL, reference TEXT,
 component_version TEXT, status TEXT NOT NULL, first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,
 exception_until TEXT, UNIQUE(project_id,tool,scope,fingerprint))""",
"""CREATE TABLE IF NOT EXISTS observations(scan_id TEXT NOT NULL REFERENCES scans(id),finding_id TEXT NOT NULL REFERENCES findings(id),
 severity TEXT NOT NULL, PRIMARY KEY(scan_id,finding_id))""",
"""CREATE TABLE IF NOT EXISTS artifact_imports(source_id TEXT PRIMARY KEY, digest TEXT NOT NULL, scan_id TEXT NOT NULL REFERENCES scans(id))""",
"""CREATE TABLE IF NOT EXISTS triage_events(id TEXT PRIMARY KEY,finding_id TEXT NOT NULL REFERENCES findings(id),
 status TEXT NOT NULL,note TEXT NOT NULL,scan_id TEXT, created_at TEXT NOT NULL)""",
)
class Connection:
    def __init__(self,c,pg): self.c=c;self.pg=pg
    def execute(self,sql,params=()):
        return self.c.execute(sql.replace("?","%s") if self.pg else sql,params)

@contextmanager
def connect():
    url=os.environ.get("DATABASE_URL","")
    pg=url.startswith(("postgresql://","postgres://"))
    if pg:
        import psycopg
        from psycopg.rows import dict_row
        c=psycopg.connect(url,row_factory=dict_row)
    else:
        path=Path(os.environ.get("SECUREFLOW_DB","data/secureflow.sqlite"))
        path.parent.mkdir(parents=True,exist_ok=True)
        c=sqlite3.connect(path,timeout=15);c.row_factory=sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
    try:
        yield Connection(c,pg)
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()

def initialize():
    with connect() as db:
        for sql in SCHEMA: db.execute(sql)
