import { useEffect, useState } from "react";
import { api, hostOf, isNotTarget, on, SpiderDone, SpiderProgress } from "../lib/api";

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** What a crawl covers: one site, or every target when host is "". */
function crawlLabel(host: string): string {
  return host ? hostOf(host) : "your targets";
}

/**
 * startCrawl starts the spider on host ("" = every target). A host that isn't
 * a target can be added first, once the user confirms. It returns an error
 * message, or "" when the crawl started or the user declined.
 */
export async function startCrawl(host: string): Promise<string> {
  try {
    await api.startSpider(host);
    return "";
  } catch (e) {
    if (!host || !isNotTarget(e)) return String((e as any)?.message ?? e);
  }
  const name = hostOf(host);
  if (
    !confirm(
      `${name} isn't one of your targets, and Kanca only crawls targets.\n\nAdd ${name} as a target and crawl it? Only do this for sites you're allowed to test.`
    )
  ) {
    return "";
  }
  try {
    await api.addTarget(name);
    await api.startSpider(host);
    return "";
  } catch (e) {
    return String((e as any)?.message ?? e);
  }
}

/** useSpider follows the running crawl, if any. */
export function useSpider() {
  const [progress, setProgress] = useState<SpiderProgress | null>(null);
  const [done, setDone] = useState<SpiderDone | null>(null);
  useEffect(() => {
    // A crawl started earlier keeps running while other tabs are open.
    api.spiderStatus().then((p) => p && setProgress(p)).catch(() => {});
    const offs = [
      on("spider:progress", (p: SpiderProgress) => {
        setDone(null);
        setProgress(p);
      }),
      on("spider:done", (d: SpiderDone) => {
        setProgress(null);
        setDone(d);
      }),
    ];
    return () => offs.forEach((off) => off());
  }, []);
  return { progress, done, clearDone: () => setDone(null) };
}

/** CrawlStatusBar shows a running crawl's progress, then its result. */
export function CrawlStatusBar() {
  const { progress, done, clearDone } = useSpider();
  if (progress) {
    return (
      <div className="scan-status">
        <span>
          Crawling <b>{crawlLabel(progress.host)}</b>: {progress.fetched} of at most{" "}
          {progress.max} requests
          {progress.queued > 0 && <> · {progress.queued} queued</>}
        </span>
        <span className="scan-bar">
          <span style={{ width: `${(100 * progress.fetched) / Math.max(progress.max, 1)}%` }} />
        </span>
        <span className="dim mono grow scan-current" title={progress.current}>
          {progress.current}
        </span>
        <button onClick={() => api.stopSpider()}>Stop</button>
      </div>
    );
  }
  if (!done) return null;
  return (
    <div className="scan-status">
      <span className="grow">
        {done.stopped ? "Stopped" : "Finished"} crawling <b>{crawlLabel(done.host)}</b>:{" "}
        {plural(done.fetched, "request")}, {plural(done.pages, "page")} found. They're in
        Proxy History (tagged <i>Spider</i>) and the site map, ready to scan.
        {done.capped && (
          <span className="dim"> Stopped at the {done.max}-request cap; crawl again to go further.</span>
        )}
        {done.errors > 0 && (
          <span className="err-text"> {plural(done.errors, "request")} failed.</span>
        )}
      </span>
      <button onClick={clearDone}>Dismiss</button>
    </div>
  );
}
