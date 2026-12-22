"""CI gate: compare successful, equivalent baseline and candidate scan reports.
Unknown severity is REVIEW; scan failure or new HIGH/CRITICAL blocks release.
The gate does not assume non-detection proves absence of a vulnerability."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from secureflow.normalize import normalize,deduplicate

def assess(base,candidate):
    if any(base.get(k)!=candidate.get(k) for k in ("project","tool","tool_version","scope")):
        return "BLOCK", "non-comparable baseline and candidate", 0,0
    if base.get("status")!="success" or candidate.get("status")!="success":
        return "BLOCK","failed or incomplete scan",0,0
    try:
        old={r["fingerprint"] for r in normalize(base["tool"],base["report"])}
        new=[r for r in deduplicate(normalize(candidate["tool"],candidate["report"])) if r["fingerprint"] not in old]
    except (ValueError,TypeError,KeyError,AttributeError):
        return "BLOCK","invalid scanner output",0,0
    high=sum(r["severity"] in ("HIGH","CRITICAL") for r in new)
    unknown=sum(r["severity"]=="UNKNOWN" for r in new)
    return ("BLOCK" if high else "REVIEW" if unknown else "PASS"),"new candidates",high,unknown

def main():
    p=argparse.ArgumentParser();p.add_argument("baseline",type=Path);p.add_argument("candidate",type=Path);a=p.parse_args()
    verdict,reason,high,unknown=assess(json.loads(a.baseline.read_text()),json.loads(a.candidate.read_text()))
    print(f"{verdict}: {reason}; new_high={high}, new_unknown={unknown}")
    return 0 if verdict=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
