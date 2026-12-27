"""Check public app channels. No credentials, media, content titles or raw responses in CI."""
import re, json, urllib.request, urllib.error
from pathlib import Path
src=Path("src-tauri/src")
net=(src/"net.rs").read_text()
origin=re.search(r'pub const DEFAULT_BASE: &str = "([^"]+)"',net)[1]
ua=re.search(r'pub const UA: &str =\s*"([^"]+)"',net)[1]
endpoint=re.search(r'Self::Public => "(/[^"]+)"',(src/"edge_crypto.rs").read_text())[1]
assert endpoint.startswith("/api/") and origin.startswith("https://")
class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a):return None
def fetch(path,label):
    body=dict(method="GET",path=path,body="",content_type="")
    req=urllib.request.Request(origin+endpoint,json.dumps(body).encode(),headers={"User-Agent":ua,"Accept":"application/json","Referer":origin+"/","Content-Type":"application/json","X-HG-Public-JSON":"1"})
    try: response=urllib.request.build_opener(Strict).open(req,timeout=12)
    except urllib.error.HTTPError as err:response=err
    with response as r:
        try: val=json.loads(r.read(2**21))
        except ValueError: val={}
        msg=re.sub(r"[^\u4e00-\u9fff ，。！]","",str(val.get("msg",""))[:60]) if r.status==410 else ""
        data=val.get("data")
        print("report",label,r.status,"message",msg,"type",type(data).__name__,"shape",list(data.keys())[:10] if type(data)==dict else "-")
        return data
directory=fetch("/api/site/categories/video","catalog")
if isinstance(directory,dict):
    directory=next((v for v in directory.values() if isinstance(v,list)), [])
for i,entry in enumerate((directory or [])[:24]):
    if type(entry)!=dict:continue
    if i==0: print("report directory fields",list(entry.keys())[:25])
    print("report entry",i,{k:str(v)[:30] for k,v in entry.items() if k in ('id','name','title','route','slug','key','status','enabled','count','video_count','visible') and re.fullmatch(r'[a-zA-Z0-9_\-\u4e00-\u9fff ]{1,30}',str(v))})
channels=re.findall(r'cate: "([a-z-]+)"',Path("src/pages/Category.tsx").read_text())
for ch in channels:
    for size in ([8,20] if ch in ("ai-huanlian","ai-mogai") else [8]):
        data=fetch(f"/api/videos/category/{ch}?page=1&size={size}",ch+" "+str(size))
        if type(data)==dict:
            print("report number of cards", len(data.get("items") or []))
