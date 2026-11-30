import { useEffect, useState } from "react";
import { api, on, SiteMapNode } from "../lib/api";
import { ScanPlanPanel, ScanStatusBar, useSiteScan } from "./SiteScan";
import { CrawlStatusBar, startCrawl, useSpider } from "./Crawl";
import { useCoalescedRefresh } from "../lib/coalesce";

function statusClass(code?: number): string {
  if (!code) return "dim";
  if (code >= 500) return "status-5";
  if (code >= 400) return "status-4";
  if (code >= 300) return "status-3";
  if (code >= 200) return "status-2";
  return "";
}

function TreeNode({
  node,
  depth,
  onScan,
  onCrawl,
}: {
  node: SiteMapNode;
  depth: number;
  onScan?: (host: string) => void;
  onCrawl?: (host: string) => void;
}) {
  const kids = node.children ?? [];
  const [open, setOpen] = useState(depth < 1);
  const hasKids = kids.length > 0;

  return (
    <div>
      <div
        className="row"
        style={{
          padding: "3px 8px",
          paddingLeft: 8 + depth * 16,
          cursor: hasKids ? "pointer" : "default",
          borderBottom: "1px solid var(--bg-elev)",
        }}
        onClick={() => hasKids && setOpen(!open)}
      >
        <span className="dim" style={{ width: 12, display: "inline-block" }}>
          {hasKids ? (open ? "▾" : "▸") : ""}
        </span>
        {node.method && (
          <span className="method" style={{ minWidth: 44 }}>
            {node.method}
          </span>
        )}
        <span className="mono grow" title={node.url || node.path}>
          {depth === 0 ? node.name : "/" + node.name}
        </span>
        {node.statusCode ? (
          <span className={"pill " + statusClass(node.statusCode)}>
            {node.statusCode}
          </span>
        ) : null}
        <span className="pill dim">{node.count}</span>
        {onScan && (
          <button
            className="scan-site"
            title="Actively scan every captured request with parameters on this site"
            onClick={(e) => {
              e.stopPropagation();
              onScan(node.name);
            }}
          >
            Scan site
          </button>
        )}
        {onCrawl && (
          <button
            className="scan-site"
            title="Follow this site's links (GET only, never leaving it) to find pages you haven't visited"
            onClick={(e) => {
              e.stopPropagation();
              onCrawl(node.name);
            }}
          >
            Crawl
          </button>
        )}
      </div>
      {open &&
        kids.map((c, i) => <TreeNode key={i} node={c} depth={depth + 1} />)}
    </div>
  );
}

interface Props {
  onOpenFindings: () => void;
}

export default function SiteMapView({ onOpenFindings }: Props) {
  const [roots, setRoots] = useState<SiteMapNode[]>([]);
  const [scanHost, setScanHost] = useState<string | null>(null);
  const { progress } = useSiteScan();
  const { progress: crawling } = useSpider();
  const [crawlErr, setCrawlErr] = useState("");

  const refresh = useCoalescedRefresh(async () => setRoots(await api.getSiteMap()));

  useEffect(() => {
    refresh();
    const offFlow = on("proxy:flow", () => refresh());
    const offProj = on("project:loaded", () => refresh());
    return () => {
      offFlow();
      offProj();
    };
  }, []);

  return (
    <div className="split-v">
      <div className="toolbar">
        <b>Site map</b>
        <span className="dim">endpoints observed through the proxy, by host</span>
        <span className="grow" />
        <button onClick={refresh}>Refresh</button>
      </div>
      {crawlErr && <p className="err-text" style={{ padding: "0 12px" }}>{crawlErr}</p>}
      <CrawlStatusBar />
      <ScanStatusBar onOpenFindings={onOpenFindings} />
      {scanHost && <ScanPlanPanel host={scanHost} onClose={() => setScanHost(null)} />}
      <div className="pane">
        {roots.length === 0 ? (
          <div className="empty">
            No traffic yet. Browse a target through the proxy to build its map.
          </div>
        ) : (
          roots.map((r, i) => (
            <TreeNode
              key={i}
              node={r}
              depth={0}
              onScan={progress ? undefined : setScanHost}
              onCrawl={crawling ? undefined : async (h) => setCrawlErr(await startCrawl(h))}
            />
          ))
        )}
      </div>
    </div>
  );
}
