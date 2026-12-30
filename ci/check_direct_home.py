"""Test the two built-in HTTPS routes. No URLs, credentials, media, or titles in logs."""
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request,build_opener,HTTPRedirectHandler
from urllib.error import HTTPError,URLError
import json, ssl, re, time
src = Path('src-tauri/src')
lines = (src/'lines.rs').read_text().split('pub const FIXED:')[1].split('];')[0]
origins = re.findall(r'"(https://[^"]+)"',lines)
assert len(origins) == 2
endpoint = re.search(r'Self::Public => "(/api/[^"]+)"',(src/'edge_crypto.rs').read_text())[1]
ua = re.search(r'pub const UA: &str =\s*"([^"]+)"',(src/'net.rs').read_text())[1]
class Strict(HTTPRedirectHandler):
    def redirect_request(self,*args): return None
for i,base in enumerate(origins,1):
    t = time.monotonic()
    assert urlsplit(base).path == ''
    req = Request(base + endpoint, json.dumps(dict(method='GET',path='/api/videos?page=1&size=10',body='',content_type='')).encode(),
        headers={'Accept':'application/json','Referer':base+'/','Content-Type':'application/json','X-HG-Public-JSON':'1','User-Agent':ua})
    try:
        with build_opener(Strict).open(req,timeout=10) as resp:
            status=resp.status
            data=json.loads(resp.read(2**21))
            rows=(data.get('data') or {}).get('items') or []
            ok=sum(bool(r.get('id') and r.get('cover') and r.get('title')) for r in rows)
            print('report fixed',i,'https',status,'valid cards',ok,'ms',round((time.monotonic()-t)*1000))
    except HTTPError as e:
        print('report fixed',i,'HTTP',e.code)
    except (URLError,ValueError,OSError,AttributeError) as e:
        cause=getattr(e,'reason',e)
        print('report fixed',i,'failed',type(cause).__name__,getattr(cause,'verify_code',None))
