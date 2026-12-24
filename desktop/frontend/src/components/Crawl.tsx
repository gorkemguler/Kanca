import { api, hostOf } from "../lib/api";
import { crawl } from "../lib/runs";
import { onTarget } from "../lib/targets";
import { errText, plural } from "../lib/text";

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
    await onTarget(host, "crawl", () => api.startSpider(host));
    return "";
  } catch (e) {
    return errText(e);
  }
}

/** CrawlStatusBar shows a running crawl's progress, then its result. */
export function CrawlStatusBar() {
  const { progress, done } = crawl.use();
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
  const skipped = done.skipped ?? [];
  const visited = done.pages - done.left;
  return (
    <div className="scan-status">
      <div className="grow">
        {done.stopped ? "Stopped" : "Finished"} crawling <b>{crawlLabel(done.host)}</b>:{" "}
        {plural(done.fetched, "request")},{" "}
        {done.pages > 0 ? plural(done.pages, "new page") : "no new pages"} found.
        {visited > 0 && (
          <>
            {" "}
            {done.left > 0 ? `${visited.toLocaleString("en")} of them` : visited === 1 ? "It" : "They"}{" "}
            {visited === 1 ? "is" : "are"} in Proxy History (tagged <i>Spider</i>) and the site
            map, ready to scan.
          </>
        )}
        {done.left > 0 && (
          <>
            {" "}
            <b>{plural(done.left, "page")}</b> {done.left === 1 ? "is" : "are"} still to be visited
            {done.capped && <>, as a crawl sends at most {done.max} requests</>}: crawl again to
            go on.
          </>
        )}
        {done.errors > 0 && (
          <span className="err-text"> {plural(done.errors, "request")} failed.</span>
        )}
        {skipped.length > 0 && (
          <details>
            <summary className="dim">
              {plural(skipped.length, "link")} not followed: they look like they log out or change
              something
            </summary>
            <pre className="code-box">{skipped.join("\n")}</pre>
          </details>
        )}
      </div>
      <button onClick={crawl.dismiss}>Dismiss</button>
    </div>
  );
}
