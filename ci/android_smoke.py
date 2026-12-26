"""Private Android UI smoke test, for a fresh disposable x86_64 emulator.

Run: python3 ci/android_smoke.py <signed-x86_64.apk> [--require-playback]
No screenshots or raw device data are sent to stdout or retained as artifacts.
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
    required = "arm64-v8a" if apk.name.endswith("_arm64.apk") else "x86_64"
    check(required in shell("getprop","ro.product.cpu.abilist").split(","), "unsupported ABI")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    check("Success" in adb("install","-r",str(apk.resolve()),timeout=120), "install failed")
    remote = shell("pm","path",APP).removeprefix("package:")
    check(re.fullmatch(r"/data/app/[-_a-zA-Z0-9.~+=/]+/base\.apk",remote), "wrong installed package")
    check(shell("sha256sum",remote).startswith(digest+" "), "installed APK hash mismatch")
    shell("input","keyevent","KEYCODE_WAKEUP")
    shell("wm","dismiss-keyguard")
    print("Installed",required,"upgrade" if upgrade else "fresh", "SHA-256",digest,"matches installed APK",flush=True)
    check(("versionName=" + ("1.2.2" if upgrade else "1.2.1")) in shell("dumpsys","package",APP), "wrong app version")

def control(apk):
    install(apk)
    result=shell("am","start","-W","-n",APP+"/.MainActivity",timeout=45)
    check("Status: ok" in result,"control launch failed")
    for _ in range(9):
        labels=read_ui()
        names={s for s,_,_ in labels}
        if any("首页加载失败" in s for s in names) and any("HTTP503" in s for s in names):
            print("Control 1.2.1 reproduced home error HTTP 503",flush=True)
            break
        time.sleep(1)
    else:
        print("Control did not observe both error labels",flush=True)
        report(labels,"control")
    shell("am","force-stop",APP)

def report(labels,phase):
    names={s for s,_,_ in labels}
    print("UI", phase, "labels",len(labels),"controls",sorted(names & (STATIC|{"退出全屏","首页加载失败"})),
          "episode",sum(bool(EPISODE.fullmatch(s)) for s in names),
          "count",sum(bool(re.search(r"共[1-9]\d*集",s)) for s in names),
          "times",sum(bool(re.fullmatch(r"\d{1,4}:[0-5]\d",s)) for s in names),flush=True)



def parse_xml(data):
    start, end = data.find("<hierarchy"), data.rfind("</hierarchy>")
    if start<0 or end<0:
        return []
    try:
        root = ET.fromstring(data[start:end+len("</hierarchy>")])
    except ET.ParseError:
        return []
    labels = []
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
        for name in names:
            if name:
                labels.append((name,(x1+x2)//2,(y1+y2)//2))
    return labels


def read_ui():
    # Android's uiautomator writes to a file. Keep it off shared storage and
    # unlink it on the emulator after every read, even on transient timeouts.
    remote = f"/data/local/tmp/hg-ui-{os.getpid()}.xml"
    try:
        shell("uiautomator","dump",remote,timeout=25,optional=True)
        return parse_xml(adb("exec-out","cat",remote,optional=True))
    finally:
        shell("rm","-f",remote,optional=True)


def inspect(labels):
    names = {name for name,_,_ in labels}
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
    if not TABS<=names or len(names&SOCIAL)<3:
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


def episodes_visible(labels,names):
    if not {"倒序","关闭","选集"}<=names or "暂无剧集" in names:
        return False
    # React renders "共", the count, and "集" as adjacent text nodes.
    # Check the actual numbered buttons below the sort control as well.
    line = min(y for s,_,y in labels if s=="倒序")
    positive = [s for s,_,y in labels if y>line and re.fullmatch(r"[1-9]\d*",s)]
    joined = "".join(s for s,_,y in labels if abs(y-line)<85)
    count = re.search(r"共([1-9]\d*)集",joined)
    if count and positive:
        print("Positive episode count and numbered buttons confirmed",flush=True)
        return True
    return "1" in positive and "共0集" not in joined


def shapes(labels,titles):
    # Keep all upstream content private. Show only structural information.
    def token(s):
        if s in STANDARD: return s
        if s in titles: return "card-field"
        if re.fullmatch(r"[0-9]+",s): return "numeric"
        if re.fullmatch(r"\d+:\d\d",s): return "clock"
        if re.fullmatch(r"共[0-9]+集",s): return "count"
        return "text"
    STANDARD=STATIC|{"共","集","倒序","正序","暂无剧集","退出全屏","分"}
    print("Control layout",[(token(s),x,y) for s,x,y in labels[:45]],flush=True)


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


def launch(iteration,timeout,playback):
    shell("am","force-stop",APP)
    result=shell("am","start","-W","-n",APP+"/.MainActivity",timeout=45)
    check("Status: ok" in result and "Error:" not in result, "launch failed")
    pid=shell("pidof",APP,optional=True)
    check(pid,"process absent after launch")
    start=time.monotonic()
    phase="loading"
    ticks=0
    titles=set()
    first=None
    prior_phase=None
    while time.monotonic()-start<timeout:
        time.sleep(1)
        labels=read_ui()
        check(shell("pidof",APP,optional=True)==pid,"process exited or restarted")
        ticks+=1
        if ticks in (1,3,7,12,20) or ticks%15==0:
            report(labels,phase)
        names=inspect(labels)
        if labels and (phase!=prior_phase or ticks%6==0):
            report(labels,phase)
            shapes(labels,titles)
            prior_phase=phase
        if phase=="loading":
            card=home(labels,names)
            if card:
                point,titles=card
                tap(point)
                phase="detail"
                print(f"Run {iteration}: feed, title and episode control visible",flush=True)
        elif phase=="detail" and details(labels,names,titles):
            print(f"Run {iteration}: matching detail title, author and synopsis fields",flush=True)
            tap(next((x,y) for s,x,y in labels if s=="选集"))
            phase="episodes"
        elif phase=="episodes" and episodes_visible(labels,names):
            print(f"Run {iteration}: episode selector with numbered episode",flush=True)
            if not playback:
                return
            tap(next((x,y) for s,x,y in labels if s=="关闭"))
            phase="exit detail"
        elif phase=="exit detail" and "选集" not in names and home(labels,names) and "全屏" in names:
            tap(next((x,y) for s,x,y in labels if s=="全屏"))
            phase="playback"
        elif phase=="playback":
            value=clocks(labels,names)
            if value:
                print("Playback seconds",value,flush=True)
                if first is None or first[1]!=value[1] or value[0]<first[0]:
                    first=value
                elif value[0]>=first[0]+2:
                    print(f"Run {iteration}: full-screen playback advanced {value[0]-first[0]} seconds of {value[1]}",flush=True)
                    return
    report(labels,phase)
    raise Failure("UI check timeout during "+phase)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("apk",type=Path)
    p.add_argument("--old",type=Path,required=True)
    p.add_argument("--timeout",type=int,default=90,help="seconds per launch")
    p.add_argument("--runs",type=int,default=2)
    p.add_argument("--require-playback",action="store_true")
    opts=p.parse_args()
    try:
        check(1<=opts.runs<=5 and 15<=opts.timeout<=300,"invalid run parameters")
        control(opts.old)
        install(opts.apk,upgrade=True)
        try:
            for iteration in range(1,opts.runs+1):
                launch(iteration,opts.timeout,opts.require_playback)
        finally:
            shell("am","force-stop",APP,optional=True)
    except Failure as error:
        print("Android test failed:",error,file=sys.stderr)
        return 1
    except Exception as error:
        print("Android test failed:",type(error).__name__,file=sys.stderr)
        return 1
    print(f"PASS: {opts.runs} cold start(s), home and details; playback clock check "
          + ("passed" if opts.require_playback else "not requested"))
    return 0


if __name__=="__main__":
    sys.exit(main())
