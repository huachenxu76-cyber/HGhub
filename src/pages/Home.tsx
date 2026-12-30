import { useCallback, useEffect, useRef, useState } from "react";
import LinePicker from "../components/LinePicker";
import Feed from "../components/Feed";
import { api } from "../api";
import type { VideoCard } from "../types";
import { useStore } from "../store";
import { ISearch } from "../icons";
import { Empty } from "../components/ui";

export default function Home({ active, bottomInset }: { active: boolean; bottomInset: number }) {
  const { toast } = useStore();
  const [items, setItems] = useState<VideoCard[]>([]);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");
  const [lineOpen, setLineOpen] = useState(false);
  const loadingRef = useRef(false);
  const pendingRecovery = useRef<"online" | "manual" | null>(null);
  const onlineAt = useRef(-Infinity);

  const load = useCallback(async function loadPage(p: number): Promise<void> {
    if (loadingRef.current || done) return;
    loadingRef.current = true;
    setLoading(true);
    setError("");
    let failed = false;
    try {
      const res = await api.feed(p, 10);
      // A manual switch invalidates a response from the previous site.
      if (p === 1 && pendingRecovery.current === "manual") return;
      const list = res?.items || [];
      if (res?.auto_switched && list.length) toast("已自动切换到可用线路", "ok");
      setItems((prev) => {
        const seen = new Set(prev.map((x) => x.id));
        return [...prev, ...list.filter((x) => !seen.has(x.id))];
      });
      setPage(p);
      if (!list.length || (res?.pagination && p >= res.pagination.pages)) setDone(true);
    } catch (e) {
      failed = true;
      if (p === 1 && pendingRecovery.current) return;
      const message = (e as Error).message || "加载失败";
      setError(message);
      if (p !== 1) toast(message, "info");
    } finally {
      loadingRef.current = false;
      const queued = pendingRecovery.current;
      pendingRecovery.current = null;
      if (p === 1 && (queued === "manual" || (queued === "online" && failed))) {
        void loadPage(1);
      } else {
        setLoading(false);
      }
    }
  }, [done, toast]);

  useEffect(() => { if (!items.length) load(1); /* eslint-disable-next-line */ }, []);

  useEffect(() => {
    if (items.length || done) return;
    const recover = (event: Event) => {
      const manual = event.type === "hg:line-changed";
      if (manual) {
        setLineOpen(false);
      } else {
        const now = performance.now();
        if (now - onlineAt.current < 400) return;
        onlineAt.current = now;
      }
      if (loadingRef.current) {
        // One pending recovery at most. Never discard a successful online response.
        if (manual || !pendingRecovery.current) pendingRecovery.current = manual ? "manual" : "online";
      } else if (error) {
        void load(1);
      }
    };
    window.addEventListener("online", recover);
    window.addEventListener("hg:line-changed", recover);
    return () => {
      window.removeEventListener("online", recover);
      window.removeEventListener("hg:line-changed", recover);
    };
  }, [done, error, items.length, load]);

  const ids = items.map((v) => v.id);

  return (
    <div className="absolute inset-0 bg-black">
      {items.length ? (
        <Feed videoIds={ids} mode="home" active={active} bottomInset={bottomInset}
          onNearEnd={() => { if (!loading && !done) load(page + 1); }} />
      ) : !loading && error ? (
        <div className="absolute inset-0 flex items-center justify-center flex-col bg-bg">
          <Empty icon={<ISearch size={26} />} title="首页加载失败" sub={error} action="重试" onAction={() => void load(1)} />
          <button type="button" className="px-5 py-3 text-[14px] text-primary pressable"
            onClick={() => setLineOpen(true)}>切换线路</button>
        </div>
      ) : !loading && done ? (
        <div className="absolute inset-0 flex items-center justify-center bg-bg"><Empty icon={<ISearch size={26} />} title="暂无视频" /></div>
      ) : (
        <div className="absolute inset-0 flex items-center justify-center"><div className="w-9 h-9 spinner" /></div>
      )}
      {lineOpen && <LinePicker open onClose={() => setLineOpen(false)} />}
    </div>
  );
}
