import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { api, hostOf, matchesTarget, on, Finding, FindingStatus, ScopeConfig, Severity } from "../lib/api";
import { confirmAction } from "../lib/dialog";
import { commonStatus, groupFindings, Issue, pathOf, statusOf } from "../lib/findings";
import { useRefresh } from "../lib/refresh";
import { useRemembered } from "../lib/remember";
import { crawl, siteScan } from "../lib/runs";
import { errText, plural } from "../lib/text";
import HostList from "./HostList";
import { ScanPlanPanel, ScanStatusBar } from "./SiteScan";
import { CrawlStatusBar, startCrawl } from "./Crawl";

const sevColor: Record<Severity, string> = {
  high: "var(--err)",
  medium: "var(--warn)",
  low: "var(--accent-2)",
  info: "var(--text-dim)",
};

const STATUSES: FindingStatus[] = ["new", "confirmed", "resolved", "false-positive"];
const label = (s: string) => s.replace("-", " ");

/** How many issues, and pages of one, are shown at first. Every one has a menu
 *  of its own, so thousands would make the window slow. */
const FIRST = 300;

interface Props {
  active: boolean;
  onOpenFlow: (flowId: number) => void;
}

export default function ScannerView({ active, onOpenFlow }: Props) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [planOpen, setPlanOpen] = useState(false);
  const [onlyTargets, setOnlyTargets] = useRemembered("kanca.findingsOnlyTargets", true);
  const [statusFilter, setStatusFilter] = useState<string>("open");
  const [showAll, setShowAll] = useState(false);
  const { progress } = siteScan.use();
  const { progress: crawling } = crawl.use();
  const [err, setErr] = useState("");
  const targets = scope.hosts ?? [];

  // New findings since the last refresh, or null if all have to be loaded.
  const fresh = useRef<Finding[] | null>(null);
  const refresh = useRefresh(async () => {
    const more = fresh.current;
    fresh.current = [];
    if (!more) {
      try {
        setFindings((await api.getFindings()) ?? []);
      } catch (e) {
        fresh.current = null;
        throw e;
      }
    } else if (more.length > 0) {
      setFindings((old) => {
        const known = new Set(old.map((f) => f.id));
        return [...old, ...more.filter((f) => !known.has(f.id))];
      });
    }
  }, active, 300);

  useEffect(() => {
    const reload = () => {
      fresh.current = null;
      refresh();
    };
    reload();
    api.getScope().then(setScope, (e) => setErr(errText(e)));
    const offs = [
      on("scanner:findings", (more) => {
        fresh.current?.push(...more);
        refresh();
      }),
      on("project:loaded", reload),
      // Targets added from the site map or history show up here too.
      on("scope:changed", setScope),
    ];
    return () => offs.forEach((off) => off());
  }, [refresh]);

  /** attempt does something and shows what goes wrong. */
  const attempt = async (fn: () => Promise<unknown>): Promise<boolean> => {
    setErr("");
    try {
      await fn();
      return true;
    } catch (e) {
      setErr(errText(e));
      return false;
    }
  };

  const saveScope = (cfg: ScopeConfig) => attempt(() => api.setScope(cfg));

  const issues = useMemo(() => {
    const wanted = (f: Finding) => {
      if (onlyTargets && targets.length > 0 && !matchesTarget(hostOf(f.host), targets)) return false;
      const status = statusOf(f);
      if (statusFilter === "open") return status === "new" || status === "confirmed";
      return statusFilter === "all" || status === statusFilter;
    };
    return groupFindings(findings.filter(wanted));
  }, [findings, scope, onlyTargets, statusFilter]);
  const counts = issues.reduce<Record<string, number>>((acc, { first }) => {
    acc[first.severity] = (acc[first.severity] ?? 0) + 1;
    return acc;
  }, {});

  const setStatus = async (found: Finding[], status: FindingStatus) => {
    const ids = new Set(found.map((f) => f.id));
    if (!(await attempt(() => api.setFindingStatus([...ids], status)))) return;
    setFindings((old) => old.map((f) => (ids.has(f.id) ? { ...f, status } : f)));
  };

  const clear = async () => {
    const yes = await confirmAction(
      "Clear the findings?",
      `This removes ${plural(findings.length, "finding")}, whether they are shown or not.`,
      "Clear",
      true
    );
    if (yes && (await attempt(api.clearFindings))) setFindings([]);
  };

  return (
    <div className="split-v">
      <div className="scanner-targets">
        <b>Targets</b>
        <HostList
          hosts={targets}
          placeholder="Add a target: example.com, *.example.com or a URL"
          action="Add target"
          onAdd={(h) => attempt(() => api.addTarget(h))}
          onRemove={(h) => saveScope({ ...scope, hosts: targets.filter((x) => x !== h) })}
          buttons={
            <>
              <button
                type="button"
                className="primary"
                disabled={targets.length === 0 || !!progress}
                title="Actively scan every captured request with parameters on your targets"
                onClick={() => setPlanOpen(true)}
              >
                Scan targets
              </button>
              <button
                type="button"
                disabled={targets.length === 0 || !!crawling}
                title="Follow the links on your targets (GET only, never leaving them) to find pages you haven't visited; they're recorded and become scannable"
                onClick={async () => setErr(await startCrawl(""))}
              >
                Crawl targets
              </button>
            </>
          }
        >
          <span className="dim">
            Add the sites you're allowed to test. Kanca only scans targets, and a domain covers its
            subdomains.
          </span>
        </HostList>
        {err && <p className="err-text">{err}</p>}
        <label className="row dim">
          <input
            type="checkbox"
            checked={scope.enabled}
            onChange={(e) => saveScope({ ...scope, enabled: e.target.checked })}
          />
          <span>Only record traffic to targets (other sites are still proxied, just not logged)</span>
        </label>
      </div>

      <CrawlStatusBar />
      <ScanStatusBar />
      {planOpen && <ScanPlanPanel host="" onClose={() => setPlanOpen(false)} />}

      <div className="toolbar">
        <b>Findings</b>
        {(["high", "medium", "low", "info"] as Severity[]).map((s) =>
          counts[s] ? (
            <span key={s} className="pill" style={{ color: sevColor[s] }}>
              {counts[s]} {s}
            </span>
          ) : null
        )}
        <span className="dim">
          passive checks run on everything you browse; scans add active results
        </span>
        <span className="grow" />
        <select
          title="Filter by triage status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="open">open (new + confirmed)</option>
          <option value="all">all statuses</option>
          <option value="new">new</option>
          <option value="confirmed">confirmed</option>
          <option value="resolved">resolved</option>
          <option value="false-positive">false positive</option>
        </select>
        {targets.length > 0 && (
          <label className="row" title="Hide findings for sites that aren't targets">
            <input
              type="checkbox"
              checked={onlyTargets}
              onChange={(e) => setOnlyTargets(e.target.checked)}
            />
            <span className="dim">only targets</span>
          </label>
        )}
        <button disabled={findings.length === 0} onClick={clear}>
          Clear
        </button>
      </div>
      <div className="pane">
        <table className="results-table">
          <thead>
            <tr>
              <th style={{ width: 90 }}>Severity</th>
              <th style={{ width: 240 }}>Issue</th>
              <th style={{ width: 200 }}>Host</th>
              <th>Detail</th>
              <th style={{ width: 200 }}>Found on</th>
              <th style={{ width: 130 }}>Status</th>
              <th style={{ width: 80 }} />
            </tr>
          </thead>
          <tbody>
            {(showAll ? issues : issues.slice(0, FIRST)).map((i) => (
              <IssueRows key={i.key} issue={i} onStatus={setStatus} onOpenFlow={onOpenFlow} />
            ))}
            {!showAll && issues.length > FIRST && (
              <tr>
                <td colSpan={7} className="empty">
                  <button onClick={() => setShowAll(true)}>
                    Show {plural(issues.length - FIRST, "more issue")}
                  </button>
                </td>
              </tr>
            )}
            {issues.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  {findings.length > 0
                    ? `The filters above hide ${plural(findings.length, "finding")}.`
                    : targets.length === 0
                      ? "No findings yet. Add your target above, browse it through Kanca, then click Scan targets."
                      : "No findings yet. Browse your targets through Kanca, then click Scan targets."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

interface IssueProps {
  issue: Issue;
  onStatus: (found: Finding[], status: FindingStatus) => void;
  onOpenFlow: (flowId: number) => void;
}

/** IssueRows is a line for an issue, and one for each page if it is opened. */
function IssueRows({ issue, onStatus, onOpenFlow }: IssueProps) {
  const [open, setOpen] = useState(false);
  const [all, setAll] = useState(false);
  const { first, found } = issue;
  const many = found.length > 1;
  const pages = !many || !open ? [] : all ? found : found.slice(0, FIRST);
  return (
    <Fragment>
      <tr>
        <td style={{ color: sevColor[first.severity], fontWeight: 700 }}>
          {first.severity.toUpperCase()}
        </td>
        <td>
          {first.source === "ai" && (
            <span className="ai-tag" title="Reported by an AI assistant">
              AI
            </span>
          )}
          {first.title}
        </td>
        <td className="mono">{first.host}</td>
        <td className="dim">{first.detail}</td>
        <td>
          {many ? (
            <button className="fold" aria-expanded={open} onClick={() => setOpen(!open)}>
              {open ? "▾" : "▸"} {plural(found.length, "page")}
            </button>
          ) : (
            <Where finding={first} />
          )}
        </td>
        <td>
          <StatusMenu found={found} onStatus={onStatus} />
        </td>
        <td>
          {first.flowId > 0 && <button onClick={() => onOpenFlow(first.flowId)}>View</button>}
        </td>
      </tr>
      {pages.map((f) => (
        <tr key={f.id} className="page">
          <td colSpan={5}>
            <Where finding={f} />
          </td>
          <td>
            <StatusMenu found={[f]} onStatus={onStatus} />
          </td>
          <td>{f.flowId > 0 && <button onClick={() => onOpenFlow(f.flowId)}>View</button>}</td>
        </tr>
      ))}
      {open && many && !all && found.length > FIRST && (
        <tr className="page">
          <td colSpan={7}>
            <button onClick={() => setAll(true)}>
              Show {plural(found.length - FIRST, "more page")}
            </button>
          </td>
        </tr>
      )}
    </Fragment>
  );
}

function Where({ finding }: { finding: Finding }) {
  return (
    <div className="mono cut" title={finding.url}>
      {finding.url && pathOf(finding.url)}
    </div>
  );
}

function StatusMenu({ found, onStatus }: Pick<Issue, "found"> & Pick<IssueProps, "onStatus">) {
  const status = commonStatus(found);
  return (
    <select
      title={found.length > 1 ? "Triage status of all of them" : "Triage status"}
      value={status}
      onChange={(e) => onStatus(found, e.target.value as FindingStatus)}
    >
      {!status && (
        <option value="" disabled>
          mixed
        </option>
      )}
      {STATUSES.map((s) => (
        <option key={s} value={s}>
          {label(s)}
        </option>
      ))}
    </select>
  );
}
