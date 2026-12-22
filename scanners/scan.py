"""Run trusted scanners against an explicitly selected local, clean Git checkout.
Writes envelope reports to an ignored local directory; never pushes or deploys."""
import argparse, json, hashlib, os, subprocess, time
from pathlib import Path

def run(args, cwd, env, timeout=180):
    start=time.monotonic()
    try:
        p = subprocess.run(args,cwd=cwd,env=env,capture_output=True,text=True,timeout=timeout)
        return p.returncode,p.stdout,p.stderr,round(time.monotonic()-start,3)
    except (subprocess.TimeoutExpired,FileNotFoundError) as e:
        return 127,"",type(e).__name__,round(time.monotonic()-start,3)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--target",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--project",required=True);p.add_argument("--osv",default="osv-scanner")
    p.add_argument("--semgrep",default="semgrep")
    p.add_argument("--lockfile",default="package-lock.json")
    a=p.parse_args(); target=a.target.resolve(); out=a.output.resolve(); out.mkdir(parents=True,exist_ok=True)
    root=Path(__file__).resolve().parent
    lock=(target/a.lockfile).resolve()
    if not lock.is_relative_to(target) or not lock.is_file(): raise SystemExit("Lockfile must exist inside checkout")
    lock_rel=lock.relative_to(target).as_posix()
    if subprocess.check_output(["git","status","--porcelain"],cwd=target,text=True).strip():
        raise SystemExit("Use a clean checkout so commit attribution is reliable.")
    sha=subprocess.check_output(["git","rev-parse","HEAD"],cwd=target,text=True).strip()
    env=os.environ.copy()
    config=out/".config"; cache=out/".cache"; config.mkdir(exist_ok=True);cache.mkdir(exist_ok=True)
    env.update(XDG_CONFIG_HOME=str(config),XDG_CACHE_HOME=str(cache))
    specs=[("semgrep",a.semgrep,["scan","--config",str(root/"rules.yml"),"--metrics","off","--disable-version-check","--json","."],
            hashlib.sha256((root/"rules.yml").read_bytes()).hexdigest()), 
           ("osv",a.osv,["scan","source","--lockfile",lock_rel,"--format","json"],"npm-lockfile-v1:"+lock_rel)]
    bad=False
    import sys
    sys.path.insert(0,str(root.parent/"backend"))
    from secureflow.normalize import normalize,deduplicate
    for tool,exe,argv,scope in specs:
        vc,ver,_,_=run([exe,"--version"],target,env,30)
        rc,stdout,stderr,duration=run([exe,*argv],target,env)
        raw=None; status="failed"; reason="scanner exit or invalid output"
        try:
            raw=json.loads(stdout)
            if vc==0 and (rc==0 or (tool=="osv" and rc==1)):
                count=len(deduplicate(normalize(tool,raw,str(target))))
                status="success";reason=None
            else: count=None
        except (ValueError,KeyError,TypeError): count=None
        version=ver.strip().splitlines()[0][:150] if vc==0 and ver.strip() else "unavailable"
        envelope={"project":a.project,"commit_sha":sha,"tool":tool,"tool_version":version,
            "scope":scope,"status":status,"duration_seconds":duration,"exit_code":rc,"error":reason,
            "report":raw if status=="success" else None}
        (out/(tool+".json")).write_text(json.dumps(envelope,ensure_ascii=False),encoding="utf-8")
        print(f"{tool}: {status}, exit={rc}, findings={count}, {duration}s")
        bad |= status!="success"
    return int(bad)
if __name__=="__main__": raise SystemExit(main())
