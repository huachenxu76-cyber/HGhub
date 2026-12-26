"""Compare the configured landing page and normal guest feed, without logging bodies, cookies or addresses."""
from pathlib import Path
import json, re, urllib.request as http, urllib.error
src = Path("src-tauri/src")
lines = (src/"lines.rs").read_text().split("pub const FIXED:")[1].split("];")[0]
origins = re.findall(r'"(https://[^"/]+)"', lines)
assert len(origins) == 2
ua = re.search(r'pub const UA: &str =\s*"([^"]+)"', (src/"net.rs").read_text())[1]
class NoRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

def report(origin, api):
    data = None
    headers = {"User-Agent": ua}
    if api:
        data = json.dumps(dict(method="GET", path="/api/videos?page=1&size=10", body="", content_type="")).encode()
        headers.update({"Content-Type":"application/json", "Referer":origin+"/", "Accept":"application/json"})
    req = http.Request(origin + ("/api/edge/request" if api else "/"), data, headers)
    try:
        response = http.build_opener(NoRedirect).open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        response = exc
    except Exception as exc:
        print(type(exc).__name__)
        return
    with response as r:
        text = r.read(1024*1024).decode("utf-8", errors="replace").lower()
        signals = ["edge/request","/api/videos","<script","<title","service unavailable","temporarily unavailable",
                   "gateway","maintenance","access denied","blocked","challenge","captcha","forbidden","cloudfront",
                   "cloudflare","nginx","request could not be satisfied","origin","unavailable","upstream","验证","维护",
                   "升级","错误","安全","请求","更新","繁忙","访问","失败","无效","签名","版本","暂时","不存在","暂停",
                   "unauthorized","invalid","not found","permission","authentication","missing","denied","disabled","outdated",
                   "not supported","timeout","expired","no healthy","sign","unreachable","offline","suspended"]
        print("feed" if api else "landing", r.status, "content", r.headers.get_content_type(), "chars",len(text),
              "retry_after",bool(r.headers.get("Retry-After")), "markers", [s for s in signals if s in text])
        if not api and r.status == 200:
            print("landing page structure", {key: text.count(key) for key in ["<video", "<img", "application/ld+json", "application/json", "data-id=", "data-video-id", "/api/videos", "href=\"/video", "href=\"/detail", '"episodes":', '"items":', '"title":', "浏览器", "已停止", "恢复时间", "维护中", "请稍后", "敬请期待", "维护公告", "停服", "停止服务", "服务调整", "升级中", "暂不开放", "开放平台", "开发文档"] if key in text})
        try:
            obj = json.loads(text)
            if isinstance(obj,dict):
                msg = obj.get("msg")
                if r.status == 503 and isinstance(msg, str):
                    brief = re.sub(r"[^a-z\u3400-\u9fff ，。！]+", " ", msg[:90])
                    print("feed service message", re.sub(r"[a-z]{17,}", "[redacted]", brief))
                print("known keys", [k for k in ["status","code","message","msg","error","data","reason","detail"] if k in obj],
                      "feed status", obj["status"] if type(obj.get("status")) is int else "-", "code",
                      obj["code"] if type(obj.get("code")) is int else "-")
        except ValueError:
            pass

for i,origin in enumerate(origins,1):
    print("Source",i)
    report(origin,False)
    report(origin,True)
