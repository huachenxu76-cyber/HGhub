"""Compare public navigation, public page redirects and guest category metadata.
No accounts, media, user data, titles, addresses or raw response text in the report.
"""
import json
import re
import time
import unicodedata
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, unquote, quote

src = Path('src-tauri/src')
net = (src/'net.rs').read_text()
origin = re.search(r'pub const DEFAULT_BASE: &str = "([^"]+)"', net)[1]
ua = re.search(r'pub const UA: &str =\s*"([^"]+)"', net)[1]
public = re.search(r'Self::Public => "(/[^"]+)"', (src/'edge_crypto.rs').read_text())[1]
assert public.startswith('/api/') and origin.startswith('https://') and urlsplit(origin).path == ''
targets = ('ai-huanlian', 'ai-mogai')
controls = ('ai-duanju', 'ai-manju')
terms = ('换脸|換臉|换面|换颜|huanlian|faceswap|swapface|换头|换人|deepfake',
         '魔改|魔改编|mogai|ai改编|魔剪|ai二创|恶搞|aiedit|airemix')
known = targets + controls + ('long', 'community')
retired = ('内容已下线', '频道已下线', '频道已关闭', '频道不存在', '页面不存在', '内容不存在', '页面已下线', '已停止运营')

def report(*parts):
    print('report', *parts, flush=True)

def matches(text):
    normalized = re.sub(r'[\s_.\-]+', '', unquote(str(text)).lower())
    return [k for k, pattern in zip(targets, terms) if re.search(pattern, normalized)]

class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

def visit(path, body=None):
    assert path.startswith('/') and not path.startswith('//')
    headers = {'User-Agent': ua, 'Referer': origin + '/', 'Accept': 'text/html'}
    if body is not None:
        headers.update({'X-HG-Public-JSON':'1', 'Content-Type':'application/json', 'Accept':'application/json'})
    req = urllib.request.Request(origin + path, body, headers)
    time.sleep(.35)
    try:
        try:
            res = urllib.request.build_opener(Strict).open(req, timeout=12)
        except urllib.error.HTTPError as e:
            res = e
        with res:
            return res.status, res.headers.get('Location',''), res.read(3*1024*1024).decode('utf8','replace')
    except (OSError, ValueError) as e:
        return type(e).__name__, '', ''

def classify(link, path):
    if not link:
        return 'none', ''
    full = urlsplit(urljoin(origin+path, link))
    if full.scheme != 'https' or full.netloc != urlsplit(origin).netloc:
        return 'external', ''
    dest = full.path or '/'
    route = dest.strip('/')
    label = 'home' if not route else route if route in known else 'other'
    if dest == path:
        label = 'self'
    if full.query:
        label += '-query'
    if not re.fullmatch(r'/[a-zA-Z0-9_/.-]{0,100}', dest) or '..' in dest or '//' in dest or full.query:
        return label, ''
    return label, dest

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.anchors, self.words = [], []
        self.anchor, self.canonical = None, ''
        self.skipping = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ('style','script','template'):
            self.skipping = True
        if tag == 'link' and a.get('rel') == 'canonical':
            self.canonical = a.get('href') or ''
        if tag == 'a':
            self.anchor = [a.get('href') or '', a.get('aria-label') or '']
            self.anchors.append(self.anchor)

    def handle_endtag(self, tag):
        if tag in ('style','script','template'):
            self.skipping = False
        if tag == 'a':
            self.anchor = None

    def handle_data(self, s):
        if not self.skipping:
            self.words.append(s.strip())
            if self.anchor is not None:
                self.anchor[1] += s

def webpage(code):
    path = '/' + code + '/' if code else '/'
    label = code or 'home'
    seen = set()
    for _ in range(3):
        if not path or path in seen:
            break
        seen.add(path)
        status, loc, html = visit(path)
        redirect, dest = classify(loc, path)
        page = Page()
        page.feed(html)
        words = ''.join(page.words)
        reasons = [v for v in retired if v in words]
        canonical = classify(page.canonical, path)[0]
        links = {key:0 for key in known}
        candidates = set()
        for href, desc in page.anchors:
            name = urlsplit(urljoin(origin+path, href)).path.strip('/')
            if name in links:
                links[name] += 1
            elif len(desc.strip()) <= 18:
                candidates.update(matches(desc+' '+name))
        report('web', label, status, 'redirect', redirect, 'canonical', canonical,
               'anchors', len(page.anchors), 'known', links, 'other-matches', sorted(candidates),
               'text-matches', matches(words), 'offline', reasons)
        if status not in (301,302,303,307,308) or dest == '/' or dest.strip('/') in controls:
            break
        path = dest

def walk(v):
    if isinstance(v, dict):
        yield v
        for sub in v.values():
            yield from walk(sub)
    if isinstance(v, list):
        for sub in v:
            yield from walk(sub)

def tag_summary(data, items, label):
    if not isinstance(items,list):
        return
    id_fields = ('category_id', 'cat_id', 'channel_id')
    route_fields = ('route','cat_code','channel','category_name','category_route','category_code','category','category_index')
    def groups(item):
        codes = [str(item.get(k,'')) for k in id_fields + route_fields]
        if isinstance(item.get('category'),dict):
            codes.extend(str(item['category'].get(k,'')) for k in ('name','id','route','index'))
        elif isinstance(item.get('category'),int):
            codes.append(str(item['category']))
        return [code for code,keys in zip(controls+targets,
                [('24','短剧'),('25','漫剧'),('26','AI换脸'),('27','AI魔改')])
                if set(codes).intersection(keys+(code,))]
    classified = [groups(item) for item in items if isinstance(item,dict)]
    fields = [k for k in id_fields + route_fields if items and isinstance(items[0],dict) and k in items[0]]
    pagination = data.get('pagination') if isinstance(data,dict) else {}
    total = pagination.get('total') if isinstance(pagination,dict) else None
    report('sample',label,'total',total if type(total)==int else None,'fields',fields,
           'categories',{k:sum(k in codes for codes in classified) for k in known},
           'unclassified',sum(not codes for codes in classified))

def api(path, label):
    payload = dict(method='GET', path=path, body='', content_type='')
    status, loc, raw = visit(public, json.dumps(payload).encode())
    try:
        value = json.loads(raw)
    except ValueError:
        value = {}
    data = value.get('data') if isinstance(value,dict) else None
    rows = list(walk(data))
    items = data.get('items') if isinstance(data,dict) else data
    count = len(items) if isinstance(items,list) else None
    reason = [v for v in retired if v in raw or v in str(value.get('msg','') if isinstance(value,dict) else '')]
    report(label, status, 'items', count, 'offline', reason, 'redirect', bool(loc))
    if path == '/api/tags':
        seen = set()
        for r in rows:
            for k in ('name','title','tag','slug','route','label','text','tag_name'):
                val = r.get(k)
                if not isinstance(val,str) or not matches(val) or val in seen:
                    continue
                seen.add(val)
                normal = re.sub(r'[^a-z0-9一-龥]', '', unicodedata.normalize('NFKC', val).lower())
                exact = normal in ('ai换脸','ai魔改','换脸','魔改','aihuanlian','aimogai')
                hit = [w for w in ('换脸','魔改','恶搞','魔剪','二创','改编','换面','换颜') if w in val]
                size = {k:n for k,n in r.items() if k in ('count','video_count','post_count','total','num') and type(n)==int}
                report('matched label',matches(val),'word',hit,'exact',exact,'chars',len(val),'counts',size)
                generic = [w for w in ('AI','动漫','漫画','电影','影视','歌曲','视频','游戏','剧情','经典','搞笑','动画','短剧','漫剧','综艺','电视剧','二次元','图片','小说','角色','名场面') if w.lower() in normal]
                report('related-tag',len(seen),'generic descriptors',generic)
                if k in ('name','tag','tag_name','title') and len(seen)<=4 and re.fullmatch(r'[\w\u4e00-\u9fff -]{1,30}',val):
                    api('/api/videos/tag/'+quote(val,safe='')+'?page=1&size=20', 'related-tag-'+str(len(seen)))
    if path.startswith('/api/videos/'):
        tag_summary(data,items,label)
        if label in ('ai-duanju size=8','ai-manju size=8') and isinstance(items,list):
            choices = {}
            for item in items:
                tags = item.get('tags') if isinstance(item,dict) else []
                for v in (tags if isinstance(tags,list) else []):
                    if isinstance(v,str) and re.fullmatch(r'[\w\u4e00-\u9fff -]{1,30}',v) and not matches(v):
                        choices[v] = choices.get(v,0) + 1
            report('control tags from',label,'available',len(choices))
            if choices:
                name = max(choices,key=choices.get)
                api('/api/videos/tag/'+quote(name,safe='')+'?page=1&size=20', 'control-tag-'+label.split()[0])
        return
    codes = [r.get('cat_code', r.get('route')) for r in rows]
    fields = ('route','name','label','title','index','slug','url','href','path','category','cat_code','code','tag','text')
    other = [r for r in rows if r.get('cat_code',r.get('route')) not in targets]
    found = [matches(' '.join(str(r.get(k,'')) for k in fields if isinstance(r.get(k),str))) for r in other]
    report('directory',label,'records',len(rows),'known',[k for k in known if k in codes],
           'other-labels',{k:sum(k in f for f in found) for k in targets},
           'any-field', matches(json.dumps(data,ensure_ascii=False)),
           'pages',[r.get('total_pages',r.get('pages')) for r in rows if isinstance(r.get('total_pages',r.get('pages')),int)][:1])

if __name__ == '__main__':
    for name in ('', *controls, *targets):
        webpage(name)
    for path in ('site/menus','site/categories/video','site/categories/post','site/sorts/video','site/pages','topics','tags'):
        api('/api/'+path, path)
    api('/api/topics?page=2', 'topics-page2')
    api('/api/search/tags/hot', 'hot-tags')
    for key in controls + targets:
        for size in ((8,20) if key in targets else (8,)):
            api(f'/api/videos/category/{key}?page=1&size={size}', key+' size='+str(size))
