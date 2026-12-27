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
assert isinstance(menu,dict) and isinstance(menu.get("category"),list)
codes=[d["cat_code"] for d in menu["category"] if isinstance(d,dict) and "cat_code" in d]
for key in ("ai-duanju","ai-manju","ai-huanlian","ai-mogai","long","community"):
    print("report menu", key, key in codes)
if "long" in codes:
    for size in (8,20):
        data=fetch(f"/api/videos/long?page=1&size={size}","long")
        items=(data or {}).get("items",[])
        print("report long",size,"cards",len(items),"fields",list(items[0].keys())[:26] if items else [])
        print("report long counts", {k:sum(bool(v.get(k)) for v in items) for k in ["id","title","cover","episode_count","total_episodes","is_finished"]})
