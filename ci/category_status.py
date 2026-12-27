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
menu=fetch("/api/site/menus","navigation")
def check_menu(d):
    if isinstance(d, list):
        for item in d: check_menu(item)
    if isinstance(d, dict):
        label=next((v for k,v in d.items() if k in ('name','title','label','text') and isinstance(v,str)), "")
        if label:
            text=" ".join(str(v) for v in d.values() if isinstance(v,str))
            match=re.findall(r"ai-[a-z-]{2,30}",text)
            tag=next((k for k in ("换脸","魔改","漫剧","短剧","吃瓜","排行","分类","视频","首页") if k in label),"other")
            print("report menu item",tag,match[:2])
        for child in d.values():
            if isinstance(child,(dict,list)):check_menu(child)
check_menu(menu)
for ch in ("ai-duanju","ai-manju"):
    v=fetch(f"/api/videos/category/{ch}?page=1&size=20",ch+" full")
    items=(v or {}).get("items",[])
    print("report full page",ch,"items",len(items),"with id, title and cover",sum(1 for card in items if card.get("id") and card.get("title") and card.get("cover")))
