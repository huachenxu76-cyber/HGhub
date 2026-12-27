"""Compare guest catalog filters. Keep addresses, titles and media out of logs."""
import json
from check_channel_migration import public, visit, report, controls, targets, retired

def get(path, label):
    body = json.dumps(dict(method='GET', path=path, body='', content_type='')).encode()
    status, _, raw = visit(public, body)
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = {}
    if not isinstance(obj,dict):
        obj = {}
    data = obj.get('data')
    if not isinstance(data,dict):
        data = {}
    rows = [v for v in (data.get('items') or []) if isinstance(v,dict)]
    why = [r for r in retired if r in str(obj.get('msg',''))]
    total = (data.get('pagination') or {}).get('total')
    report(label, 'HTTP',status,'items',len(rows),'total',total if type(total) is int else None,why)
    return rows

def ids(rows):
    return {str(r['id']) for r in rows if str(r.get('id','')).isdigit() and int(r['id'])>0}

def compare():
    directory = {i.get('route'):str(i.get('id')) for i in get('/api/site/categories/video','directory')}
    feed = ids(get('/api/videos?page=1&size=12','feed control'))
    samples = {}
    for key in controls + targets:
        num = directory.get(key)
        if not num or not num.isdigit():
            report(key,'no published category ID')
            continue
        # Historical web client: page=1 and category only, using server defaults.
        get(f'/api/videos?cate_id={num}&page=1',f'ID {num} {key} default page')
        for n in (1,12):
            rows = get(f'/api/videos?cate_id={num}&page=1&size={n}',f'ID {num} {key} size {n}')
            if n==12:
                samples[key] = ids(rows)
                fields = ['cate_id','category_id','cat_id','channel_id','cate_code','category_route']
                labelled = sum(any(str(row.get(f)) in (num,key) for f in fields) for row in rows)
                report('check',key,'label matches',labelled,'unique',len(samples[key]),
                       'feed overlap',len(feed & samples[key]))
        get(f'/api/videos/category/{key}?sort=hot&page=1&size=24', 'hot listing '+key)
    for key in targets:
        sample = samples.get(key,set())
        if sample:
            report(key,'same items as other categories',
                   [k for k,v in samples.items() if key!=k and sample==v])

if __name__=='__main__':
    compare()
