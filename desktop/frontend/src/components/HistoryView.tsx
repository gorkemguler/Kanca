import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, Entry, FlowView, HistoryFilter, on } from "../lib/api";
import { askText, confirmAction } from "../lib/dialog";
import { mergeHistory } from "../lib/history";
import { useRefresh } from "../lib/refresh";
import { useRemembered } from "../lib/remember";
import { errText, plural, statusClass } from "../lib/text";
import Divider from "./Divider";
import FlowPane, { COLORS, scanEnded, TOOLS } from "./FlowPane";
import VirtualTable, { Column } from "./VirtualTable";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

const dim = () => "dim";

const COLUMNS: Column<Entry>[] = [
  { key: "id", title: "#", width: 50, className: dim, sort: (r) => r.id, cell: (r) => r.id },
  {
    key: "method",
    title: "Method",
    width: 72,
    className: () => "method",
    sort: (r) => r.method,
    cell: (r) => r.method,
  },
  {
    key: "host",
    title: "Host",
    grow: 3,
    tip: (r) => `${r.scheme}://${r.host}`,
    sort: (r) => r.host,
    cell: (r) => r.host,
  },
  {
    key: "path",
    title: "Path",
    grow: 4,
    tip: (r) => [r.path, r.comment || TOOLS[r.highlight ?? ""]?.title].filter(Boolean).join("\n"),
    sort: (r) => r.path,
    cell: (r) => (
      <>
        <Mark entry={r} />
        {r.path}
      </>
    ),
  },
  {
    key: "status",
    title: "Status",
    width: 58,
    className: (r) => (r.error ? "err-text" : statusClass(r.statusCode)),
    tip: (r) => r.error,
    sort: (r) => r.statusCode,
    cell: (r) => (r.error ? "ERR" : r.inProgress ? "…" : r.statusCode || "—"),
  },
  {
    key: "length",
    title: "Length",
    width: 62,
    className: dim,
    sort: (r) => r.length,
    cell: (r) => r.length,
  },
  {
    key: "time",
    title: "Time",
    width: 58,
    className: dim,
    sort: (r) => r.durationMs,
    cell: (r) => (r.inProgress ? "" : `${r.durationMs}ms`),
  },
];

/** Mark shows which tool sent a request, or how the user marked it. */
function Mark({ entry: { highlight = "", comment } }: { entry: Entry }) {
  if (TOOLS[highlight]) return <span className="ai-tag">{TOOLS[highlight].label}</span>;
  return (
    <>
      {COLORS.includes(highlight) && <span className="color-dot" style={{ background: highlight }} />}
      {comment && <span className="dim">✎ </span>}
    </>
  );
}

interface FilterPreset {
  name: string;
  filter: string;
  method: string;
  searchBodies: boolean;
  hideStatus: string;
}

const PRESETS_KEY = "kanca.filterPresets";

function isPreset(p: any): p is FilterPreset {
  return (
    p != null &&
    typeof p.name === "string" &&
    typeof p.filter === "string" &&
    typeof p.method === "string" &&
    typeof p.searchBodies === "boolean" &&
    typeof p.hideStatus === "string"
  );
}

function loadPresets(): FilterPreset[] {
  try {
    const parsed = JSON.parse(localStorage.getItem(PRESETS_KEY) ?? "[]");
    // The first versions stored the list by itself.
    const list = Array.isArray(parsed) ? parsed : parsed.presets;
    return Array.isArray(list) ? list.filter(isPreset) : [];
  } catch {
    return [];
  }
}

function storePresets(presets: FilterPreset[]) {
  try {
    localStorage.setItem(PRESETS_KEY, JSON.stringify({ v: 1, presets }));
  } catch {
    /* storage unavailable: they last until the app closes */
  }
}

interface Props {
  active: boolean;
  onSendToRepeater: (flowId: number) => void;
  onSendToIntruder: (flow: FlowView) => void;
  /** a request another tab wants to show. */
  focusFlow: number | null;
  clearFocus: () => void;
}

export default function HistoryView({
  active,
  onSendToRepeater,
  onSendToIntruder,
  focusFlow,
  clearFocus,
}: Props) {
  const [rows, setRows] = useState<Entry[]>([]);
  const [counts, setCounts] = useState({ total: 0, evicted: 0 });
  const [err, setErr] = useState("");

  const [text, setText] = useState("");
  const [searchBodies, setSearchBodies] = useState(false);
  const [method, setMethod] = useState("");
  const [hideStatus, setHideStatus] = useState("");
  const [onlyTargets, setOnlyTargets] = useRemembered("kanca.historyOnlyTargets", false);
  const [presets, setPresets] = useState(loadPresets);
  const filter = useMemo<HistoryFilter>(
    () => ({
      text,
      searchBodies,
      methods: method ? [method] : [],
      hideStatus: hideStatus.split(/[\s,]+/).map(Number).filter((n) => n > 0),
      onlyTargets,
    }),
    [text, searchBodies, method, hideStatus, onlyTargets]
  );
  const filtering =
    !!text || !!method || filter.hideStatus.length > 0 || onlyTargets;

  // What has happened since the rows were last brought up to date.
  const news = useRef({ all: true, changed: new Set<number>(), dropped: new Set<number>() });

  const refresh = useRefresh(async () => {
    const { all, changed } = news.current;
    news.current.all = false;
    news.current.changed = new Set();
    const ids = all ? [] : [...changed];
    try {
      const page = await (all ? api.listHistory(filter) : api.historyEntries(ids, filter));
      const { dropped } = news.current;
      news.current.dropped = new Set();
      setRows((old) => mergeHistory(all ? [] : old, ids, page.entries, dropped));
      setCounts({ total: page.total, evicted: page.evicted });
      setErr("");
    } catch (e) {
      news.current.all = true;
      setErr("The history can't be shown: " + errText(e));
    }
  }, active);

  const reload = useCallback(() => {
    news.current.all = true;
    refresh();
  }, [refresh]);

  useEffect(reload, [filter, reload]);

  const [selId, setSelId] = useState<number | null>(null);
  const [flow, setFlow] = useState<FlowView | null>(null);
  const [flowErr, setFlowErr] = useState("");
  const wanted = useRef<number | null>(null);

  const select = useCallback(async (id: number | null) => {
    wanted.current = id;
    setSelId(id);
    setFlowErr("");
    if (id === null) return setFlow(null);
    try {
      const f = await api.getFlow(id);
      if (wanted.current === id) setFlow(f);
    } catch (e) {
      if (wanted.current !== id) return;
      setFlow(null);
      setFlowErr(errText(e));
    }
  }, []);

  useEffect(() => {
    const offs = [
      on("history:changed", ({ changed, dropped }) => {
        changed.forEach((id) => news.current.changed.add(id));
        dropped.forEach((id) => news.current.dropped.add(id));
        refresh();
        // Its response may have arrived now.
        if (wanted.current !== null && changed.includes(wanted.current)) void select(wanted.current);
      }),
      on("history:reset", () => {
        reload();
        if (wanted.current !== null) void select(wanted.current);
      }),
      // The numbers of another project's requests mean something else.
      on("project:loaded", () => void select(null)),
      on("scope:changed", reload),
      on("activescan:done", scanEnded),
    ];
    return () => offs.forEach((off) => off());
  }, [refresh, reload, select]);

  useEffect(() => {
    if (focusFlow === null) return;
    void select(focusFlow);
    clearFocus();
  }, [focusFlow, clearFocus, select]);

  const savePreset = async () => {
    const name = await askText("Save this filter", "Name", "Save");
    if (!name) return;
    const next = [
      ...presets.filter((p) => p.name !== name),
      { name, filter: text, method, searchBodies, hideStatus },
    ];
    setPresets(next);
    storePresets(next);
  };

  const applyPreset = (p: FilterPreset) => {
    setText(p.filter);
    setMethod(p.method);
    setSearchBodies(p.searchBodies);
    setHideStatus(p.hideStatus);
  };

  const deletePreset = (name: string) => {
    const next = presets.filter((p) => p.name !== name);
    setPresets(next);
    storePresets(next);
  };

  const clear = async () => {
    const { requests, unsaved } = await api.getSession();
    const lost = unsaved > 0 ? `, ${unsaved.toLocaleString("en")} of them not saved to a project` : "";
    const ok = await confirmAction(
      "Clear the history?",
      `This removes ${plural(requests, "captured request")}${lost}. Findings and Repeater tabs stay.`,
      "Clear",
      true
    );
    if (ok) await api.clearHistory();
  };

  return (
    <div className="split-v">
      <div className="toolbar">
        <input
          className="grow"
          placeholder={
            searchBodies
              ? "Filter by method, host, path, note or anything in the bodies…"
              : "Filter by method, host, path or note…"
          }
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <select title="Method" value={method} onChange={(e) => setMethod(e.target.value)}>
          <option value="">any method</option>
          {METHODS.map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
        <input
          style={{ width: 110 }}
          title="Hide status codes, comma separated (e.g. 404,304)"
          placeholder="hide status…"
          value={hideStatus}
          onChange={(e) => setHideStatus(e.target.value)}
        />
        <label className="row" title="Also search the request and response bodies">
          <input
            type="checkbox"
            checked={searchBodies}
            onChange={(e) => setSearchBodies(e.target.checked)}
          />
          <span className="dim">bodies</span>
        </label>
        <label className="row" title="Show only requests to your targets (set in the Scanner tab)">
          <input
            type="checkbox"
            checked={onlyTargets}
            onChange={(e) => setOnlyTargets(e.target.checked)}
          />
          <span className="dim">only targets</span>
        </label>
        <button title="Keep the current filter under a name" onClick={savePreset}>
          Save filter
        </button>
        <span className="pill">
          {rows.length !== counts.total && `${rows.length.toLocaleString("en")} of `}
          {plural(counts.total, "request")}
        </span>
        {counts.evicted > 0 && (
          <span
            className="pill warn"
            title="Kanca keeps the latest 100,000 requests, and at most 1 GB of traffic. Older ones are dropped; save the project to keep what is there now."
          >
            {counts.evicted.toLocaleString("en")} dropped
          </span>
        )}
        <button disabled={counts.total === 0} onClick={clear}>
          Clear
        </button>
      </div>
      {presets.length > 0 && (
        <div className="toolbar wrap">
          <span className="dim">Saved filters:</span>
          {presets.map((p) => (
            <span key={p.name} className="chip">
              <button title="Use this filter" onClick={() => applyPreset(p)}>
                {p.name}
              </button>
              <button title={`Delete the filter ${p.name}`} onClick={() => deletePreset(p.name)}>
                ×
              </button>
            </span>
          ))}
        </div>
      )}
      {err && <p className="err-text pad">{err}</p>}
      <div className="split-h">
        <div className="split-v" style={{ flex: "0 0 48%" }}>
          <VirtualTable
            columns={COLUMNS}
            rows={rows}
            id={(r) => r.id}
            selected={selId}
            onSelect={select}
          >
            {counts.total === 0
              ? "No traffic yet. Start the proxy and route a browser through it."
              : filtering
                ? "None of the captured requests match the filter."
                : "Loading…"}
          </VirtualTable>
        </div>
        <Divider name="history" />
        {flow ? (
          <FlowPane
            key={flow.id}
            flow={flow}
            onSendToRepeater={onSendToRepeater}
            onSendToIntruder={onSendToIntruder}
          />
        ) : (
          <div className="empty grow">
            {flowErr || "Select a request to see it and its response."}
          </div>
        )}
      </div>
    </div>
  );
}
