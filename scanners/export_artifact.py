"""Export only minimized fields, not raw scanner outputs, to a CI artifact."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from secureflow.artifacts import minimize

def main():
    p=argparse.ArgumentParser();p.add_argument("source",type=Path);p.add_argument("output",type=Path);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=True)
    for file in ("semgrep.json","osv.json"):
        envelope=json.loads((a.source/file).read_text())
        (a.output/file).write_text(json.dumps(minimize(envelope),ensure_ascii=False),encoding="utf-8")
if __name__=="__main__":main()
