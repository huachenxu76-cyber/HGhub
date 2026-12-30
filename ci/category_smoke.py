"""ARM64 release upgrade and private category smoke test on a disposable emulator.
Use --retired only after confirming removal from the current server catalogue.
No screenshots, remote payloads, URLs, credentials, or media titles are logged.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

APP = "com.hghub.huangguo"
EPISODE = re.compile(r"详情[·•]?第[1-9]\d*集")
TABS = {"首页", "搜索", "分类", "我的"}
SOCIAL = {"全屏", "收藏", "分享", "评论"}
STATIC = TABS | SOCIAL | {"静音","取消静音","锁定播放控制","横屏全屏","放大铺满",
                           "完整适应","详情","选集","简介","作者","暂无简介","重试",
                           "HGhub","加载中","黄果短剧","关闭","黄果吃瓜","还原画面"}


class Failure(Exception):
    """Only constants and numeric status values are safe for this exception."""


def check(test, message):
    if not test:
        raise Failure(message)


def adb(*args, timeout=20, optional=False):
    try:
        result = subprocess.run(["adb", *args], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        if optional:
            return ""
        raise Failure("adb timeout") from None
    if result.returncode:
        if optional:
            return ""
        raise Failure("adb command failed")
    return result.stdout.decode("utf-8", "replace").strip()


def shell(*args, **kwargs):
    return adb("shell", *args, **kwargs)


def install(apk, upgrade=False):
    serial = adb("get-serialno")
    check(re.fullmatch(r"emulator-\d+",serial) and shell("getprop","ro.kernel.qemu")=="1",
          "a disposable emulator is required")
    check(shell("getprop","sys.boot_completed")=="1", "emulator not booted")
    check(shell("getprop","ro.product.cpu.abi")=="x86_64", "wrong emulator architecture")
    check(apk.is_file(), "APK missing")
    check(bool(shell("pm","path",APP,optional=True))==upgrade, "unexpected prior installation state")
    required = "arm64-v8a"
    check(apk.name.endswith("_arm64.apk"), "ARM64 release only")
    check(required in shell("getprop","ro.product.cpu.abilist").split(","), "unsupported ABI")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    if not upgrade:
        check(digest=="76027353f29e418658eac585e1ed08f8dcd6c47dd9acbefd480abd35ccfe6ff5", "wrong control APK")
    check("Success" in adb("install","-r",str(apk.resolve()),timeout=120), "install failed")
    remote = shell("pm","path",APP).removeprefix("package:")
    check(re.fullmatch(r"/data/app/[-_a-zA-Z0-9.~+=/]+/base\.apk",remote), "wrong installed package")
    check(shell("sha256sum",remote).startswith(digest+" "), "installed APK hash mismatch")
    shell("input","keyevent","KEYCODE_WAKEUP")
    shell("wm","dismiss-keyguard")
    print("Installed",required,"upgrade" if upgrade else "fresh", "SHA-256",digest,"matches installed APK",flush=True)
    expected = "1.2.4" if upgrade else "1.2.3"
    check(re.search(r"(?m)^\s*versionName="+re.escape(expected)+r"\s*$", shell("dumpsys","package",APP)), "wrong app version")
    log("Verified installed version",expected)


class Labels(list):
    """Record visible text centres and the rectangles of actionable ancestors."""
    def __init__(self,values=()):
        super().__init__(values)
        self.buttons=[]


def parse_xml(data):
    start, end = data.find("<hierarchy"), data.rfind("</hierarchy>")
    if start<0 or end<0:
        return []
    try:
        root = ET.fromstring(data[start:end+len("</hierarchy>")])
    except ET.ParseError:
        return []
    labels = Labels()
    for node in root.iter("node"):
        if node.get("package") != APP or node.get("visible-to-user") == "false":
            continue
        coords = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]",node.get("bounds",""))
        if not coords:
            continue
        x1,y1,x2,y2 = map(int,coords.groups())
        if x2<=x1 or y2<=y1:
            continue
        names = dict.fromkeys(re.sub(r"\s+","",node.get(key,"")) for key in ("text","content-desc"))
        if node.get("clickable")=="true" or (node.get("class") or "").endswith(".Button"):
            descendants = dict.fromkeys(re.sub(r"\s+","",n.get(k,"")) for n in node.iter("node")
                                        if n.get("visible-to-user")!="false" and n.get("package")==APP
                                        for k in ("text","content-desc"))
            labels.buttons.append(("".join(descendants),x1,y1,x2,y2))
        for name in names:
            if name:
                labels.append((name,(x1+x2)//2,(y1+y2)//2))
    return labels


def read_ui():
    # Android's uiautomator writes to a file. Keep it off shared storage and
    # unlink it on the emulator after every read, even on transient timeouts.
    remote = f"/data/local/tmp/hg-ui-{os.getpid()}.xml"
    try:
        shell("uiautomator","dump",remote,timeout=30,optional=True)
        return parse_xml(adb("exec-out","cat",remote,optional=True))
    finally:
        shell("rm","-f",remote,optional=True)


def inspect(labels):
    names = {name for name,_,_ in labels}
    if any("首页加载失败" in name for name in names):
        parts = " ".join(names).lower()
        reasons = ("dns","resolve","proxy","无法解析","证书","certificate","网络","connection","denied","超时","timeout","timedout","error","eof","error sending","格式","unauthorized","401","403","410","503","权限","连接","内网","重定向","无效")
        print("Home diagnostic codes", [k for k in reasons if k in parts], flush=True)
    for name in names:
        status = re.search(r"HTTP([45]\d{2})(?!\d)",name)
        if status:
            raise Failure("HTTP "+status[1]+" in app UI")
    for text, reason in (("首页加载失败","home load failed"),("暂无视频","empty feed"),
                         ("视频暂时无法加载","video error shown"),("暂无播放地址","no playback address"),
                         ("服务器请求失败","server request failed"),("网络连接中断","connection error")):
        check(not any(text in s for s in names),reason)
    return names


def home(labels,names):
    if len(names&SOCIAL)<3:
        return None
    for name,x,y in labels:
        if not EPISODE.fullmatch(name):
            continue
        # The current Feed renders an actual detail title immediately above its
        # episode button. Exclude chrome, controls, counters and WebView titles.
        candidates = {s for s,_,ty in labels if y*0.73<ty<y and s not in STATIC
                      and not EPISODE.search(s) and re.search(r"[\w\u3400-\u9fff]",s)
                      and "://" not in s and "HGhub" not in s and not s.startswith("还原缩放")}
        if candidates:
            return (x,y),candidates
    return None


def details(labels,names,titles):
    if not {"选集","详情","关闭"}<=names:
        return False
    if not {"作者","简介"}<=names:
        return False
    # Compare the card with the title between the tabs and the author,
    # excluding the previous layer of the WebView still visible to accessibility.
    top = min(y for s,_,y in labels if s=="选集")
    bottom = min(y for s,_,y in labels if s=="作者")
    return any(top<ty<bottom and title in titles for title,_,ty in labels)



def clocks(labels,names):
    if "退出全屏" not in names:
        return None
    values = []
    for s,x,_ in labels:
        m = re.fullmatch(r"(\d{1,4}):([0-5]\d)",s)
        if m:
            values.append((x,int(m[1])*60+int(m[2])))
    if len(values)==2:
        values.sort()
        if 0<=values[0][1]<values[1][1]:
            return values[0][1],values[1][1]
    return None


def tap(point):
    shell("input","tap",str(point[0]),str(point[1]))



TARGETS = {"short":"AI成人短剧", "comic":"AI成人漫剧", "long":"长视频"}
NORMAL = tuple(TARGETS.values())
AFFECTED = ("AI换脸", "AI魔改")
POSTS = "黄果吃瓜"
HEADERS = (*NORMAL,*AFFECTED,POSTS)
SORT = {"最新","最热","高分"}
NOTICE = "当前已下线·AI换脸、AI魔改"


def log(*args):
    print(*args,flush=True)


def start():
    shell("am","force-stop",APP)
    res=shell("am","start","-W","-n",APP+"/.MainActivity",timeout=55)
    check("Status: ok" in res and "Error:" not in res,"launch failed")
    pid=shell("pidof",APP,optional=True)
    check(pid,"no process")
    return pid


def size():
    values=re.findall(r"(\d+)x(\d+)",shell("wm","size"))
    check(values,"device dimensions unavailable")
    return tuple(map(int,values[-1]))


def snapshot(pid):
    labels=read_ui()
    check(adb("get-state",optional=True)=="device","emulator offline")
    check(shell("pidof",APP,optional=True)==pid,"process exited or restarted")
    return labels


def wait(pid,phase,condition,timeout=80,control=False):
    end=time.monotonic()+timeout
    last=[]
    while time.monotonic()<end:
        time.sleep(.8)
        labels=snapshot(pid)
        if not labels:
            continue
        last=labels
        names={s for s,_,_ in labels} if control else inspect(labels)
        result=condition(labels,names)
        if result:
            log("OK",phase)
            return result
    # Emit coordinates and safe shapes, never text received from the source.
    def shape(s):
        if any(s.startswith(t) for t in ("当前：","当前:","固定线路","镜像线路","线路","设置","网络")):
            return "settings-row"
        if s in TABS | SOCIAL | SORT | {"全部","返回","选集","详情","关闭","简介","作者","共","部","集","已完结","退出全屏"}:
            return s
        if any(s.startswith(v) for v in HEADERS):
            return "section"
        if re.fullmatch(r"\d+",s):
            return "number"
        if EPISODE.fullmatch(s):
            return "episode-button"
        return "text"
    log("Last controls",[(shape(s),x,y) for s,x,y in last[-45:]])
    raise Failure("UI timeout: "+phase)


def point(labels,match):
    rects=[((left+right)//2,(top+bottom)//2) for text,left,top,right,bottom in getattr(labels,"buttons",[]) if text==match]
    if rects:
        return max(rects,key=lambda p:p[1])
    spots=[(x,y) for s,x,y in labels if s==match]
    return max(spots,key=lambda p:p[1]) if spots else None


def overview(pid,control=False):
    button=wait(pid,"bottom navigation",lambda ls,ns: TABS<=ns and point(ls,"分类"),control=control)
    tap(button)
    wait(pid,"category view",lambda ls,ns: TABS<=ns and ("排行榜" in ns or "个频道" in "".join(s for s,_,_ in ls)),control=control)
    time.sleep(2)


def sections(labels,w,h):
    # A WebView can combine a button's descendant labels or expose them
    # separately. Prefer an actual "all" control over an ARIA region centre.
    out={}
    for key in HEADERS:
        headers=[((x1+x2)//2,(y1+y2)//2) for s,x1,y1,x2,y2 in getattr(labels,"buttons",[])
                 if key in s and "全部" in s and x2-x1>w*.56 and y2-y1<h*.14 and .065*h<(y1+y2)//2<.93*h]
        if headers:
            out[key]=headers[0]
            continue
        candidates=[(s,x,y) for s,x,y in labels if (key==s or (s.startswith(key) and "全部" in s)) and .06*h<y<.93*h]
        buttons=[(x,y) for s,x,y in labels if s=="全部" and x>w*.60]
        joined=[(x,y) for s,x,y in candidates if "全部" in s]
        near=[(abs(by-y),bx,by) for s,x,y in candidates for bx,by in buttons if abs(by-y)<h*.05]
        if joined:
            out[key]=joined[0]
        elif near:
            out[key]=min(near)[1:]
        elif candidates:
            # A region's centre may cover a card. Only infer a header from
            # a left-aligned title when the icon and chevron are not labelled.
            hits=[(x,y) for s,x,y in candidates if x<w*.48]
            if hits:
                out[key]=hits[0]
    return out


def scan(pid,expected,target=None,control=False,reverse=False):
    w,h=size()
    seen=set()
    counted=None
    saw_410=False
    retired=not control and not expected.intersection(AFFECTED)
    saw_notice=saw_refresh=False
    for tick in range(10):
        labels=wait(pid,"category viewport",lambda ls,ns: TABS<=ns and (control or not any(
            s in {"加载中…","加载中...","同步频道中…","刷新中…","正在加载频道…","正在同步频道…"} for s in ns)) and ls,control=control)
        names={s for s,_,_ in labels}
        joined="".join(s for s,_,y in labels if y<h*.20)
        match=re.search(r"(\d+)个频道",joined)
        if match:
            counted=int(match[1])
        rows=sections(labels,w,h)
        seen.update(rows)
        saw_410 |= any("HTTP410" in s for s in names)
        saw_notice |= any(NOTICE in s and y<h*.94 for s,_,y in labels)
        saw_refresh |= any("刷新频道" in s and y<h*.21 and x>w*.50 for s,x,y in labels)
        end=any("已展示全部频道" in s and y<h*.94 for s,_,y in labels)
        log("Viewport",tick,"header IDs",sorted(HEADERS.index(k) for k in rows),"count",counted,
            "footer",end,"notice",saw_notice,"refresh",saw_refresh,"410",saw_410)
        if not control:
            check(not any(s.startswith("重试") or "频道目录暂时无法更新" in s or s in {"加载失败","暂无内容"} for s in names),"unavailable channel in overview")
            check(seen<=expected,"unexpected inactive channel header")
            check(not any((s==k or s.startswith(k) and "全部" in s) for k in set(HEADERS)-expected for s in names),"inactive shortcut found")
            if retired:
                check(not any(any(k in s for k in AFFECTED) and ("全部" in s or s in AFFECTED or NOTICE in s)
                              for s,_,_,_,_ in getattr(labels,"buttons",[])),"clickable retired channel found")
        if target and target in rows and .105*h<rows[target][1]<.885*h:
            tap(rows[target])
            return
        if end and not reverse:
            if control:
                break
            check(target is None,"channel header not clickable")
            check(seen==expected,"channel set does not match live catalogue")
            check(counted==len(expected),"declared category count mismatch")
            if retired:
                check(saw_refresh,"refresh control missing")
                check(saw_notice,"retirement notice missing")
            log("Category set and footer verified")
            return
        a,b=(.36,.68) if reverse else (.79,.47)
        shell("input","swipe",str(w//2),str(int(h*a)),str(w//2),str(int(h*b)),"780")
        time.sleep(.6)
    if control:
        log("Control 1.2.3 observed HTTP 410",saw_410,"affected headers",len(seen.intersection(AFFECTED)))
        return
    raise Failure("category footer or target not reached")


def channel_card(labels,names,key,w,h):
    if not SORT<=names or not any((s==key or s.startswith(key+"共")) and y<h*.2 for s,_,y in labels):
        return None
    top=max(y for s,_,y in labels if s in SORT)
    header="".join(s for s,_,y in labels if y<top)
    count=re.search(r"共([1-9]\d*)部",header)
    if not count:
        return None
    # The channel's two-column WaterfallCard fills nearly half the width.
    # Exclude the narrower horizontal preview cards in the underlying page.
    cards=[(y1,x1,x2,y2) for s,x1,y1,x2,y2 in getattr(labels,"buttons",[])
           if .365*w<x2-x1<.53*w and y2-y1>.34*w and y1>top and (y2+y1)//2<h*.86 and s]
    if cards:
        y1,x1,x2,y2=min(cards)
        log("Channel item count",int(count[1]),"card rectangles",len(cards))
        return (x1+x2)//2,(y1+y2)//2
    badges=[(y,x) for s,x,y in labels if re.search(r"已完结|更新至(?:\d+|undefined|null)集",s) and top<y<h*.85]
    if not badges:
        return None
    y,x=min(badges)
    log("Channel item count",int(count[1]),"visible badges",len(badges))
    return x,min(int(h*.85),y+int(h*.05))


def player(labels,names,key):
    # The channel heading and return button should be in the same top bar.
    # Ignore the channel layer behind the player, still in the accessibility tree.
    header=[(s,x,y) for s,x,y in labels if s==key or s.startswith(key)]
    back=[(x,y) for s,x,y in labels if s in {"返回","返回上一页","返回上一级"}]
    if not any(x>bx and abs(y-by)<55 for s,x,y in header for bx,by in back):
        return None
    return home(labels,names)


def verify_channel(apk_key,expected,pid=None):
    log("Checking channel ID",HEADERS.index(apk_key))
    if pid is None:
        pid=start()
        overview(pid)
        scan(pid,expected,apk_key)
    else:
        # After the full catalogue scan we are still on the last row.
        scan(pid,expected,apk_key,reverse=True)
    w,h=size()
    tap(wait(pid,"channel page with cards",lambda ls,ns:channel_card(ls,ns,apk_key,w,h)))
    episode,titles=wait(pid,"selected channel player",lambda ls,ns:player(ls,ns,apk_key))
    tap(episode)
    def detail_check(ls,ns):
        if not details(ls,ns,titles):
            return None
        line="".join(s for s,_,_ in ls)
        return re.search(r"共[1-9]\d*集",line) and point(ls,"关闭")
    tap(wait(pid,"matching detail title and episode count",detail_check))
    tap(wait(pid,"full-screen button",lambda ls,ns:"选集" not in ns and player(ls,ns,apk_key) and point(ls,"全屏")))
    direct("before playback clock samples")
    first=None
    def playback(ls,ns):
        nonlocal first
        value=clocks(ls,ns)
        if value:
            log("Playback seconds",value)
            if not first or value[1]!=first[1] or value[0]<first[0]:
                first=value
            return value[0]>=first[0]+2
    wait(pid,"full-screen playback clock advanced",playback,110)



# Parse only the live ConnectivityService section, never historical events,
# NetworkRequests, addresses or account-dependent fields.
def default_transport(dump):
    m = re.search(r"(?im)^\s*Active default network:\s*([^\s]+)", dump)
    if not m:
        return "UNKNOWN"
    if m[1].lower() in ("none", "null", "-1"):
        return "OFFLINE"
    if not m[1].isdigit():
        return "UNKNOWN"
    active = m[1]
    section = re.split(r"(?im)^\s*Current Networks:[ \t]*$", dump, maxsplit=1)
    if len(section) != 2:
        return "UNKNOWN"
    agents = re.split(r"(?m)^(?=[ \t]*NetworkAgentInfo[ \t\[{])", section[1])
    result = "UNKNOWN"
    for record in agents[1:]:
        # Agent capabilities precede any appended per-UID requests.
        row = record.splitlines()[0]
        ident = re.search(r"\bnetwork\{(\d+)\}|\bnetwork\((\d+)\)|-\s*(\d+)\s*\]", row)
        cap = re.search(r"\bTransports:\s*([A-Z0-9_|& ,]+?)\s+Capabilities:\s*([A-Z0-9_&|]+)", row)
        if not cap or not ident:
            continue
        transports = set(re.findall(r"[A-Z0-9_]+", cap[1]))
        flags = set(re.findall(r"[A-Z0-9_]+", cap[2]))
        if "VPN" in transports:
            return "VPN"
        if active not in ident.groups():
            continue
        if "NOT_VPN" not in flags:
            return "VPN_UNPROVEN"
        if not {"VALIDATED", "INTERNET"} <= flags:
            return "PENDING"
        if re.search(r"\bHttpProxy:\s*(?!null\b)(?=\S)", row, re.I):
            return "PROXY"
        result = next((v for v in ("WIFI", "CELLULAR", "ETHERNET") if v in transports), "UNKNOWN")
    return result


def transport():
    return default_transport(shell("dumpsys", "connectivity", timeout=12))


def direct(phase):
    for setting in ("http_proxy","global_http_proxy_host","global_proxy_pac_url"):
        proxy = shell("settings","get","global",setting)
        check(proxy in ("", "null", ":0"), "global proxy configured")
    end=time.monotonic()+65
    while True:
        net = transport()
        if net in ("CELLULAR","WIFI","ETHERNET"):
            log("OK",phase,net,"INTERNET VALIDATED NOT_VPN, no Android global proxy")
            return net
        check(net not in ("VPN","PROXY"),"unexpected tunnel or proxy")
        if time.monotonic()>=end:
            dump=shell("dumpsys","connectivity",timeout=12)
            for row in dump.splitlines():
                if row.strip().startswith(("Active default network:","Current Networks:","NetworkAgentInfo")):
                    log("Connectivity markers", re.findall(r"Active default network|Current Networks|NetworkAgentInfo|network[{(]|Transports:|Capabilities:|NOT_VPN|INTERNET|VALIDATED|WIFI|CELLULAR|ETHERNET|HttpProxy:|VPN",row)[:22])
            raise Failure("default transport not verified: "+net)
        time.sleep(2)


def recovery():
    # Only call on the disposable emulator after the verified upgrade.
    # Never modify the Android VPN, TLS, DNS or app-private configuration.
    initial = direct("before interruption")
    if initial == "ETHERNET":
        log("SKIP radio interruption: default Ethernet")
        return None
    wifi = shell("settings","get","global","wifi_on")
    data = shell("settings","get","global","mobile_data")
    if wifi not in ("0","1","null") or data not in ("0","1","null"):
        log("SKIP radio interruption: nonstandard initial radio state")
        return None
    changed = []
    try:
        for service,state in (("data",data),("wifi",wifi)):
            if state != "0" or initial == ("WIFI" if service=="wifi" else "CELLULAR"):
                changed.append(service)
                shell("svc",service,"disable",optional=True)
        end=time.monotonic()+20
        while transport()!="OFFLINE":
            if time.monotonic()>=end:
                log("SKIP radio interruption: default link remains available")
                return None
            time.sleep(1)
        log("OK offline: Android has no active default network")
        pid=start()
        wait(pid,"offline start reached navigation",lambda ls,ns:TABS<=ns,timeout=60,control=True)
        wait(pid,"offline error with retry and line controls",
             lambda ls,ns: {"重试","切换线路"}<=ns and any("首页加载失败" in v for v in ns),
             timeout=45,control=True)
        check(transport()=="OFFLINE","offline check interrupted")
    finally:
        for service in reversed(changed):
            shell("svc",service,"enable",optional=True)
        direct("after radio restoration")

    deadline=time.monotonic()+45
    tapped=False
    while True:
        labels=snapshot(pid)
        names={v for v,_,_ in labels}
        if TABS<=names and home(labels,names):
            inspect(labels)
            log("OK live home after reconnect, same process, recovery",
                "one manual retry" if tapped else "automatic")
            return pid
        if time.monotonic()>=deadline:
            retry=point(labels,"重试")
            check(not tapped and retry is not None,"home not recovered after reconnect")
            tap(retry)
            tapped=True
            deadline=time.monotonic()+80
        time.sleep(1)


def set_transport(mode):
    check(mode in ("WIFI","CELLULAR"),"missing transport")
    if mode=="CELLULAR":
        shell("svc","data","enable")
        shell("svc","wifi","disable")
    else:
        shell("svc","wifi","enable")
    deadline=time.monotonic()+65
    while transport()!=mode:
        check(time.monotonic()<deadline,"requested emulator transport unavailable")
        time.sleep(1)
    check(direct("selected transport")==mode,"wrong default link")


def network_button(ls,w,h):
    # Android WebView may concatenate the row title and current host.
    for title,left,top,right,bottom in getattr(ls,"buttons",[]):
        if title.startswith("线路") and right-left>w*.55 and bottom-top<h*.15 and top>.25*h and bottom<h*.97:
            return (left+right)//2,(top+bottom)//2
    for title,x,y in ls:
        if title.startswith("线路") and .27*h<y<.94*h:
            return x,y
    return None


def test_published_route(pid):
    # Tap a verified entry in the normal UI on a fresh, anonymous emulator.
    # Check its SHA-256 against the same build list. Do not print any URL.
    allow=set(Path("ci/guest_routes.sha256").read_text().splitlines())
    def open_lines(proc):
        tap(wait(proc,"profile tab",lambda ls,ns:TABS<=ns and point(ls,"我的")))
        tap(wait(proc,"settings button",lambda ls,ns:point(ls,"设置")))
        wait(proc,"settings panel",lambda ls,ns:"返回" in ns and any("外观" in v for v in ns))
        w,h=size()
        for _ in range(3):
            ls=snapshot(proc)
            button=network_button(ls,w,h)
            if button:
                log("OK network settings row")
                tap(button)
                return
            shell("input","swipe",str(w//2),str(int(.81*h)),str(w//2),str(int(.53*h)),"540")
            time.sleep(.8)
        raise Failure("network settings row unavailable")
    open_lines(pid)
    def route(ls,ns):
        if "固定线路" not in ns:
            return None
        for name,x,y in ls:
            if name.startswith(("当前：","当前:")):
                continue
            for host in re.findall(r"([A-Za-z0-9.-]+[.][A-Za-z0-9-]+)", name.replace("https://"," ")):
                url="https://"+host.lower()
                if hashlib.sha256(url.encode()).hexdigest() in allow:
                    return host.lower(), (x,y)
        return None
    host,button=wait(pid,"approved published route present",route,timeout=45)
    tap(button)
    def applied(ls,ns):
        return any(("当前："+host) in v or ("当前:"+host) in v for v in ns)
    wait(pid,"selected guest origin confirmed",applied,timeout=22)
    pid=start()
    wait(pid,"cold start with guest preference: live home",lambda ls,ns:TABS<=ns and home(ls,ns))
    open_lines(pid)
    wait(pid,"active guest route after load confirmed",applied,timeout=25)
    pid=start()
    wait(pid,"real guest cards after relaunch",lambda ls,ns:TABS<=ns and home(ls,ns))
    return pid


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old",type=Path,required=True)
    p.add_argument("apk",type=Path)
    p.add_argument("--retired",action="store_true")
    p.add_argument("--target",choices=tuple(TARGETS),help="Verify one active video channel after a full catalogue scan")
    p.add_argument("--skip-control",action="store_true",help="Install the old app but skip launching it")
    args=p.parse_args()
    try:
        install(args.old)
        direct("baseline")
        mode=os.environ["LINK_MODE"]
        set_transport(mode)
        if not args.skip_control:
            try:
                pid=start()
                overview(pid,True)
                scan(pid,set(HEADERS),control=True)
            finally:
                shell("am","force-stop",APP,optional=True)
        install(args.apk,True)
        expected=set(HEADERS)-(set(AFFECTED) if args.retired else set())
        targets=(TARGETS[args.target],) if args.target else (NORMAL if args.retired else AFFECTED)
        try:
            direct("before direct cold start")
            pid=start()
            wait(pid,"real home card",lambda ls,ns: TABS<=ns and home(ls,ns))
            if mode=="WIFI":
                pid=recovery() or pid
                set_transport(mode)
            else:
                pid=test_published_route(pid)
            check(direct("before media checks")==mode,"default link changed")
            overview(pid)
            scan(pid,expected)
            for i,target in enumerate(targets):
                verify_channel(target,expected,pid if i==0 else None)
                check(direct("after playback clock advance")==mode,"link changed during playback")
        finally:
            shell("am","force-stop",APP,optional=True)
    except Failure as e:
        log("Android test failed",e)
        return 1
    except Exception as e:
        log("Android test failed",type(e).__name__)
        return 1
    log("PASS: signed ARM64 upgrade, direct Android transport, matching details, advancing playback clock, channels tested",len(targets))
    return 0


if __name__=="__main__":
    sys.exit(main())
