"""Normalize scanner output without persisting source text or untrusted messages."""
import hashlib
from pathlib import PurePosixPath

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
def key(*values):
    return hashlib.sha256("\x1f".join(map(str, values)).encode()).hexdigest()

def severity(value):
    value = str(value or "").upper()
    return {"ERROR":"HIGH", "WARNING":"MEDIUM", "WARN":"MEDIUM",
            "INFO":"LOW", "NOTE":"LOW", "MODERATE":"MEDIUM"}.get(value, value if value in LEVELS else "UNKNOWN")

def path_of(value, root=None):
    p = str(value or "").replace("\\", "/")
    if root and p.startswith(root.rstrip("/") + "/"):
        p = p[len(root.rstrip("/"))+1:]
    # Scanner reports may be imported from another machine. Avoid exposing host paths.
    if p.startswith("/") or ":" in p.split("/")[0]:
        return PurePosixPath(p).name
    return p.removeprefix("./")[:400]

def normalize(tool, raw, root=None):
    if not isinstance(raw, dict):
        raise ValueError("Report must be an object")
    if tool == "semgrep":
        if not isinstance(raw.get("results"), list) or not isinstance(raw.get("errors"), list):
            raise ValueError("Invalid Semgrep report")
        if raw["errors"]:
            raise ValueError("Semgrep reported analysis errors; coverage is incomplete")
        rows = []
        for r in raw["results"]:
            rule = str(r["check_id"])[:300]
            path = path_of(r["path"], root)
            line = int(r["start"]["line"])
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            cwe = meta.get("cwe", "")
            if isinstance(cwe, list): cwe = ", ".join(map(str,cwe))
            rows.append(dict(fingerprint=key(tool,rule,path,line), rule=rule, location=path,
                             line=line, severity=severity(extra.get("severity")), reference=str(cwe)[:200],
                             component_version=None))
        return rows
    if tool == "sarif":
        if raw.get("version") != "2.1.0" or not isinstance(raw.get("runs"),list) or not raw["runs"]:
            raise ValueError("Expected SARIF 2.1.0 with runs")
        rows = []
        for run in raw["runs"]:
            if any(x.get("executionSuccessful") is False for x in run.get("invocations",[])):
                raise ValueError("SARIF invocation failed")
            driver = str(run.get("tool",{}).get("driver",{}).get("name","unknown"))[:80]
            if not isinstance(run.get("results"),list): raise ValueError("Missing SARIF results")
            for r in run["results"]:
                rule = str(r["ruleId"])[:300]
                pl = (r.get("locations") or [{}])[0].get("physicalLocation",{})
                path = path_of(pl.get("artifactLocation",{}).get("uri"), root)
                line = int(pl.get("region",{}).get("startLine",0))
                lev = severity(r.get("level"))
                rows.append(dict(fingerprint=key(tool,driver,rule,path,line),rule=rule,location=path,
                                 line=line,severity=lev,reference=driver,component_version=None))
        return rows
    if tool == "osv":
        if not isinstance(raw.get("results"), list):
            raise ValueError("Invalid OSV report")
        rows = []
        for result in raw["results"]:
            lock = path_of(result.get("source",{}).get("path"),root)
            for p in result.get("packages",[]):
                pkg = p["package"]
                name = str(pkg["name"])[:250]
                eco = str(pkg.get("ecosystem",""))[:50]
                version = str(pkg.get("version",""))[:100]
                for vuln in p.get("vulnerabilities",[]):
                    rule = str(vuln["id"])[:300]
                    aliases = sorted(map(str,vuln.get("aliases",[])))
                    canonical = next((a for a in sorted([rule,*aliases]) if a.startswith("CVE-")),rule)
                    lev = severity(vuln.get("database_specific",{}).get("severity"))
                    rows.append(dict(fingerprint=key(tool,lock,eco,name,canonical),
                        rule=canonical, location=f"{lock}: {eco}/{name}"[:500], line=None,
                        severity=lev,reference=", ".join([rule,*aliases])[:500],component_version=version))
        return rows
    raise ValueError("Unsupported scanner")

def deduplicate(rows):
    ranked={s:len(LEVELS)-i for i,s in enumerate(LEVELS)}
    result={}
    for r in rows:
        f=r["fingerprint"]
        if f not in result or ranked[r["severity"]] > ranked[result[f]["severity"]]:
            result[f]=r
    return list(result.values())
