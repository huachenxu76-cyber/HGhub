"""Build a verified offline route list without executing remote JS or printing hosts."""
import hashlib, re, sys, urllib.parse, urllib.request, zipfile
from pathlib import Path
root = Path(__file__).resolve().parents[1]
src = root / 'src-tauri' / 'src'
file = src / 'guest_routes.txt'
approved = (root / 'ci' / 'guest_routes.sha256').read_text().splitlines()
assert len(approved)==3 and all(re.fullmatch('[0-9a-f]{64}', h) for h in approved)
lines = (src / 'lines.rs').read_text()
page = re.search(r'const PUBLISH_PAGE: &str = "(https://[^"]+)"', lines)[1]
ua = re.search(r'pub const UA: &str =\s*"([^"]+)"',(src/'net.rs').read_text())[1]

class SameOrigin(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(page): return None
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def get(url):
    assert url.startswith(page)
    req = urllib.request.Request(url, headers={'User-Agent':ua})
    with urllib.request.build_opener(SameOrigin).open(req, timeout=12) as res:
        return res.read(1024*1024).decode()

def extract(js, key):
    m = re.search(r'var\s+'+key+r'\s*=\s*\[([^\]]*)\]', js)
    if not m: return []
    return re.findall(r"""["']([^"']+)["']""",m[1])

def digest(s):
    return hashlib.sha256(s.encode('ascii')).hexdigest()

def prepare():
    html = get(page)
    match = re.search(r'src="([^"]*publish\.js[^"]*)"',html)
    js = get(urllib.parse.urljoin(page, match[1] if match else 'publish.js'))
    names = extract(js,'highSpeedUrls')
    subs = extract(js,'subdomains') or ['']
    for domain in extract(js,'urls'):
        for sub in subs:
            names.append('https://'+(sub+'.' if sub else '')+domain)
    found = {}
    for raw in names:
        val = raw.rstrip('/').lower()
        if re.fullmatch(r'https://[a-z0-9.-]{3,253}',val) and digest(val) in approved:
            found[digest(val)] = val
    routes = [found[h] for h in approved if h in found]
    print('report matched verified guest routes',len(routes),'of',len(approved),flush=True)
    if len(routes)<2:
        raise SystemExit('Insufficient approved routes for this build')
    file.write_text('\n'.join(routes)+'\n')
    assert file.read_text().splitlines()==routes

def check_apk(apk):
    compiled = file.read_text().strip().splitlines()
    assert len(compiled)>=2 and all(digest(origin) in approved for origin in compiled)
    with zipfile.ZipFile(apk) as z:
        data = z.read('lib/arm64-v8a/libhuangguo_client_lib.so')
        assert all(origin.encode() in data for origin in compiled)
    print('report approved guest routes embedded in signed Android library',len(compiled))

if __name__=='__main__':
    if len(sys.argv)>1: check_apk(sys.argv[1])
    else: prepare()
