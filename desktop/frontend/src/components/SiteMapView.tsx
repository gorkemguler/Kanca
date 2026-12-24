import { useEffect, useState } from "react";
import { api, hostOf, matchesTarget, on, ScopeConfig, SiteMapNode } from "../lib/api";
import { useRefresh } from "../lib/refresh";
import { useRemembered } from "../lib/remember";
import { crawl, siteScan } from "../lib/runs";
import { errText, statusClass } from "../lib/text";
import { ScanPlanPanel, ScanStatusBar } from "./SiteScan";
import { CrawlStatusBar, startCrawl } from "./Crawl";

interface NodeProps {
  node: SiteMapNode;
  depth: number;
  onOpenFlow: (flowId: number) => void;
  onScan?: (host: string) => void;
  onCrawl?: (host: string) => void;
}

function TreeNode({ node, depth, onOpenFlow, onScan, onCrawl }: NodeProps) {
  const kids = node.children ?? [];
  const [open, setOpen] = useState(depth < 1);
  const hasKids = kids.length > 0;
  const flowId = node.flowId ?? 0;

  return (
    <div>
      <div
        className="row"
        style={{
          padding: "3px 8px",
          paddingLeft: 8 + depth * 16,
          cursor: hasKids || flowId ? "pointer" : "default",
          borderBottom: "1px solid var(--bg-elev)",
        }}
        onClick={() => (hasKids ? setOpen(!open) : flowId && onOpenFlow(flowId))}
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
          {depth === 0 ? `${node.scheme}://${node.name}` : "/" + node.name}
        </span>
        {flowId > 0 && (
          <button
            className="scan-site"
            title="Show the latest request to this address in Proxy History"
            onClick={(e) => {
              e.stopPropagation();
              onOpenFlow(flowId);
            }}
          >
            View
          </button>
        )}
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
        kids.map((c) => (
          <TreeNode key={c.name} node={c} depth={depth + 1} onOpenFlow={onOpenFlow} />
        ))}
    </div>
  );
}

interface Props {
  active: boolean;
  onOpenFindings: () => void;
  onOpenFlow: (flowId: number) => void;
}

export default function SiteMapView({ active, onOpenFindings, onOpenFlow }: Props) {
  const [roots, setRoots] = useState<SiteMapNode[]>([]);
  const [scanHost, setScanHost] = useState<string | null>(null);
  const { progress } = siteScan.use();
  const { progress: crawling } = crawl.use();
  const [err, setErr] = useState("");
  const [onlyTargets, setOnlyTargets] = useRemembered("kanca.siteMapOnlyTargets", false);
  const [targets, setTargets] = useState<string[]>([]);

  // A busy page would have it built over and over.
  const refresh = useRefresh(async () => setRoots((await api.getSiteMap()) ?? []), active, 1000);

  useEffect(() => {
    refresh();
    const apply = (s: ScopeConfig) => setTargets(s.hosts ?? []);
    api.getScope().then(apply, (e) => setErr(errText(e)));
    const offs = [
      on("history:changed", refresh),
      on("history:reset", refresh),
      on("scope:changed", apply),
    ];
    return () => offs.forEach((off) => off());
  }, [refresh]);

  const shown = onlyTargets ? roots.filter((r) => matchesTarget(hostOf(r.name), targets)) : roots;

  return (
    <div className="split-v">
      <div className="toolbar">
        <b>Site map</b>
        <span className="dim">endpoints observed through the proxy, by host</span>
        <span className="grow" />
        <label className="row" title="Hide the hosts that aren't targets (set in the Scanner tab)">
          <input
            type="checkbox"
            checked={onlyTargets}
            onChange={(e) => setOnlyTargets(e.target.checked)}
          />
          <span className="dim">only targets</span>
        </label>
      </div>
      {err && <p className="err-text pad">{err}</p>}
      <CrawlStatusBar />
      <ScanStatusBar onOpenFindings={onOpenFindings} />
      {scanHost && <ScanPlanPanel host={scanHost} onClose={() => setScanHost(null)} />}
      <div className="pane">
        {shown.length === 0 ? (
          <div className="empty">
            {roots.length === 0
              ? "No traffic yet. Browse a target through the proxy to build its map."
              : targets.length === 0
                ? "You have no targets yet. Add them in the Scanner tab."
                : "Nothing captured on your targets yet."}
          </div>
        ) : (
          shown.map((r) => (
            <TreeNode
              key={`${r.scheme}://${r.name}`}
              node={r}
              depth={0}
              onOpenFlow={onOpenFlow}
              onScan={progress ? undefined : setScanHost}
              onCrawl={crawling ? undefined : async (h) => setErr(await startCrawl(h))}
            />
          ))
        )}
      </div>
    </div>
  );
}
