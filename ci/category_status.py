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
menu=fetch("/api/site/menus","navigation")
assert isinstance(menu,dict)
for key in ("category","top"):
    group=menu.get(key,[])
    print("report group",key,type(group).__name__,len(group))
    if isinstance(group,list):
        for idx,item in enumerate(group[:10]):
            if not isinstance(item,dict):continue
            print("report fields",key,idx,list(item.keys())[:18])
            print("report menu",key,idx,{k:v for k,v in item.items() if isinstance(v,(str,int)) and re.fullmatch(r"[A-Za-z0-9_\-\u4e00-\u9fff /]{1,34}",str(v)) and not str(v).startswith("//")})
