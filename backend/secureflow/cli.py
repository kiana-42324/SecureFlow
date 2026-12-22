"""Import an envelope locally through the same API used by the UI."""
import argparse,urllib.request,json
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument("report",type=Path)
    p.add_argument("--base",default="http://127.0.0.1:8000");a=p.parse_args()
    data=a.report.read_bytes()
    req=urllib.request.Request(a.base.rstrip("/")+"/api/scans",data=data,headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=30) as response: print(json.load(response))
if __name__=="__main__":main()
