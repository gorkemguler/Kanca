import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  on,
  AttackType,
  FlowView,
  IntruderConfig,
  IntruderDone,
  IntruderPreview,
  IntruderResult,
  PayloadSpec,
  Processor,
  Wordlist,
} from "../lib/api";
import { askText, confirmAction, showError } from "../lib/dialog";
import { useRemembered } from "../lib/remember";
import { errText, plural, statusClass } from "../lib/text";
import Divider from "./Divider";
import { Exchange } from "./FlowPane";
import type { Seed } from "./RepeaterView";
import VirtualTable, { Column } from "./VirtualTable";

interface Props {
  // A request sent from another tab to seed the template/target.
  seed: Seed | null;
  clearSeed: () => void;
  onOpenInRepeater: (seed: Seed) => void;
}

// PSet is the editor state for one payload set: either a literal list or a
// generated numeric range, plus optional processors applied to each value.
interface PSet {
  mode: "list" | "numbers";
  list: string;
  from: number;
  to: number;
  step: number;
  pad: number;
  processors: Processor[];
}

const newPSet = (list = ""): PSet => ({
  mode: "list",
  list,
  from: 1,
  to: 100,
  step: 1,
  pad: 0,
  processors: [],
});

const ALL_PROCESSORS: Processor[] = [
  "url",
  "base64",
  "lower",
  "upper",
  "md5",
  "sha1",
  "sha256",
];

function toSpec(p: PSet): PayloadSpec {
  const processors = p.processors.length ? p.processors : undefined;
  if (p.mode === "numbers") {
    return { list: [], numbers: { from: p.from, to: p.to, step: p.step, pad: p.pad }, processors };
  }
  return {
    list: p.list.split("\n").filter((x) => x.length > 0),
    processors,
  };
}

const ATTACKS: { value: AttackType; label: string; hint: string }[] = [
  { value: "sniper", label: "Sniper", hint: "one set, one position at a time" },
  { value: "battering_ram", label: "Battering ram", hint: "same payload in all positions" },
  { value: "pitchfork", label: "Pitchfork", hint: "sets advance in lockstep" },
  { value: "cluster_bomb", label: "Cluster bomb", hint: "every combination" },
];

const dim = () => "dim";

const COLUMNS: Column<IntruderResult>[] = [
  { key: "index", title: "#", width: 60, className: dim, sort: (r) => r.index, cell: (r) => r.index },
  {
    key: "payload",
    title: "Payload",
    className: () => "mono",
    tip: (r) => r.payloads.join(" · "),
    sort: (r) => r.payloads.join(" · "),
    cell: (r) => r.payloads.join(" · "),
  },
  {
    key: "status",
    title: "Status",
    width: 70,
    className: (r) => (r.error ? "err-text" : statusClass(r.statusCode)),
    tip: (r) => r.error,
    sort: (r) => (r.error ? -1 : r.statusCode),
    cell: (r) => (r.error ? "ERR" : r.statusCode),
  },
  {
    key: "length",
    title: "Length",
    width: 78,
    className: dim,
    sort: (r) => r.length,
    cell: (r) => r.length,
  },
  {
    key: "time",
    title: "Time",
    width: 72,
    className: dim,
    sort: (r) => r.durationMs,
    cell: (r) => `${r.durationMs}ms`,
  },
  {
    key: "match",
    title: "Match",
    width: 68,
    className: () => "matched",
    sort: (r) => Number(r.matched),
    cell: (r) => (r.matched ? "✓" : ""),
  },
];

const EXTRACT: Column<IntruderResult> = {
  key: "extract",
  title: "Extract",
  width: 160,
  className: () => "mono dim",
  tip: (r) => r.extracted,
  sort: (r) => r.extracted ?? "",
  cell: (r) => r.extracted || "—",
};

export default function IntruderView({ seed, clearSeed, onOpenInRepeater }: Props) {
  const [scheme, setScheme] = useState("https");
  const [host, setHost] = useState("example.com");
  const [template, setTemplate] = useState(
    "GET /?q=§1§ HTTP/1.1\nHost: example.com\n\n"
  );
  const [marker, setMarker] = useState("§");
  const [type, setType] = useState<AttackType>("sniper");
  const [threads, setThreads] = useState(10);
  const [delayMs, setDelayMs] = useState(0);
  const [grep, setGrep] = useState("");
  const [extract, setExtract] = useState("");
  const [payloadSets, setPayloadSets] = useState<PSet[]>([
    newPSet("admin\nroot\ntest\nguest"),
  ]);
  const [preview, setPreview] = useState<IntruderPreview | null>(null);
  const [running, setRunning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [results, setResults] = useState<IntruderResult[]>([]);
  const [done, setDone] = useState<IntruderDone | null>(null);
  const [error, setError] = useState("");
  const [wordlists, setWordlists] = useState<Wordlist[]>([]);
  const [fixLength, setFixLength] = useRemembered("kanca.intruderFixLength", true);
  // The number of the attack whose results are shown.
  const run = useRef(0);
  const [extracting, setExtracting] = useState(false);
  const columns = useMemo(() => (extracting ? [...COLUMNS, EXTRACT] : COLUMNS), [extracting]);
  const [selected, setSelected] = useState<number | null>(null);
  const [exchange, setExchange] = useState<FlowView | null>(null);
  const templateRef = useRef<HTMLTextAreaElement | null>(null);

  // Live position count: a position is the text between two § markers. Old
  // templates saved with the FUZZ keyword keep the keyword semantics (one
  // occurrence per position, no base value) when no § appears at all.
  const legacy =
    marker === "FUZZ" ||
    (marker === "§" && !template.includes("§") && template.includes("FUZZ"));
  const activeMarker = legacy ? "FUZZ" : marker;
  const markerHits = activeMarker
    ? template.split(activeMarker).length - 1
    : 0;
  const markerCount = legacy ? markerHits : Math.floor(markerHits / 2);
  const markerUnbalanced = !legacy && markerHits % 2 === 1;

  /** Wrap the textarea's current selection in a marker pair. */
  const markSelection = () => {
    const el = templateRef.current;
    if (!el || !marker) return;
    const { selectionStart: s, selectionEnd: e, value } = el;
    if (s == null || e == null || s === e) return;
    const next =
      value.slice(0, s) + marker + value.slice(s, e) + marker + value.slice(e);
    setTemplate(next);
    // Leave the caret after the closing marker.
    const caret = e + 2 * marker.length;
    requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(caret, caret);
    });
  };

  /** Strip every marker from the template. */
  const clearMarkers = () => {
    if (!activeMarker) return;
    setTemplate((t) => t.split(activeMarker).join(""));
  };

  useEffect(() => {
    api.listWordlists().then(setWordlists).catch(() => {});
  }, []);

  useEffect(() => {
    if (seed) {
      setScheme(seed.scheme);
      setHost(seed.host);
      setTemplate(seed.requestRaw);
      clearSeed();
    }
  }, [seed, clearSeed]);

  useEffect(() => {
    const offs = [
      on("intruder:results", (r) => {
        if (r.run !== run.current) return;
        setResults((old) => [...old, ...r.results].sort((a, b) => a.index - b.index));
      }),
      on("intruder:done", (d) => {
        if (d.run !== run.current) return;
        setDone(d);
        setRunning(false);
        setPaused(false);
      }),
    ];
    return () => offs.forEach((off) => off());
  }, []);

  const cfg = (): IntruderConfig => {
    const sets = multiSet ? payloadSets : payloadSets.slice(0, 1);
    return {
      type,
      scheme,
      host,
      template,
      marker,
      grepMatch: grep,
      extractGrep: extract,
      threads,
      delayMs,
      keepLength: !fixLength,
      payloads: [],
      specs: sets.map(toSpec),
    };
  };

  /** attempt does something and shows what goes wrong below the form. */
  const attempt = async (fn: () => Promise<void>): Promise<boolean> => {
    setError("");
    try {
      await fn();
      return true;
    } catch (e) {
      setError(errText(e));
      return false;
    }
  };

  const doPreview = async () => {
    setPreview(null);
    await attempt(async () => setPreview(await api.previewIntruder(cfg())));
  };

  const clear = () => {
    setResults([]);
    setDone(null);
    setSelected(null);
    setExchange(null);
  };

  const start = async () => {
    clear();
    setExtracting(!!extract);
    // A short attack can be over before the call returns.
    run.current = Date.now();
    setRunning(true);
    setPaused(false);
    if (!(await attempt(() => api.startIntruder(run.current, cfg())))) setRunning(false);
  };

  // It is over once "intruder:done" says so.
  const stop = () => attempt(() => api.stopIntruder());

  const pause = async (on: boolean) => {
    if (await attempt(() => api.pauseIntruder(on))) setPaused(on);
  };

  const wanted = useRef<number | null>(null);
  const select = async (index: number) => {
    wanted.current = index;
    setSelected(index);
    try {
      const f = await api.intruderExchange(run.current, index);
      if (wanted.current === index) setExchange(f);
    } catch (e) {
      if (wanted.current !== index) return;
      setExchange(null);
      void showError(`Request ${index} can't be shown`, e);
    }
  };

  const multiSet = type === "pitchfork" || type === "cluster_bomb";
  const patchSet = (i: number, p: Partial<PSet>) =>
    setPayloadSets((prev) => prev.map((s, j) => (j === i ? { ...s, ...p } : s)));
  const toggleProc = (i: number, proc: Processor) =>
    setPayloadSets((prev) =>
      prev.map((s, j) => {
        if (j !== i) return s;
        const has = s.processors.includes(proc);
        return {
          ...s,
          processors: has
            ? s.processors.filter((p) => p !== proc)
            : [...s.processors, proc],
        };
      })
    );

  // Replace a set's lines with a saved or built-in wordlist.
  const loadWordlist = async (i: number, name: string) => {
    if (!name) return;
    await attempt(async () => {
      const lines = await api.getWordlist(name);
      patchSet(i, { mode: "list", list: lines.join("\n") });
    });
  };

  // Save a set's current lines as a named wordlist for later attacks.
  const saveWordlist = async (i: number) => {
    const lines = payloadSets[i].list.split("\n").filter((x) => x.length > 0);
    if (lines.length === 0) {
      setError("Nothing to save: the payload list is empty.");
      return;
    }
    const name = await askText("Save these payloads as a wordlist", "Name", "Save");
    if (name) await attempt(async () => setWordlists(await api.saveWordlist(name, lines)));
  };

  const deleteWordlist = async (name: string) => {
    const yes = await confirmAction("Delete this wordlist?", name, "Delete", true);
    if (yes) await attempt(async () => setWordlists(await api.deleteWordlist(name)));
  };

  return (
    <div className="split-h">
      <div className="pane pad col" style={{ flex: "0 0 42%" }}>
        <div className="callout">
          Wrap the value to fuzz in <b>{marker || "§"}</b> pairs, e.g.{" "}
          <span className="mono">
            id={marker || "§"}1{marker || "§"}
          </span>{" "}
          — or select a value and hit <b>Mark selection</b>. Every pair is one
          payload position and the text inside it is the base value; old
          templates that still use the <span className="mono">FUZZ</span>{" "}
          keyword keep working. Run only against systems you are authorised to
          test.
        </div>
        <div className="row">
          <label className="field">
            Scheme
            <select value={scheme} onChange={(e) => setScheme(e.target.value)}>
              <option value="https">https</option>
              <option value="http">http</option>
            </select>
          </label>
          <label className="field grow">
            Host
            <input value={host} onChange={(e) => setHost(e.target.value)} />
          </label>
          <label className="field" style={{ width: 76 }}>
            Marker
            <input value={marker} onChange={(e) => setMarker(e.target.value)} />
          </label>
        </div>
        <label className="field grow">
          Request template
          <textarea
            ref={templateRef}
            className="payloads"
            style={{ minHeight: 160 }}
            spellCheck={false}
            value={template}
            onChange={(e) => setTemplate(e.target.value)}
          />
        </label>
        <div className="row">
          <button
            onClick={markSelection}
            title="Wrap the selected text in a marker pair"
            disabled={!marker}
          >
            Mark selection
          </button>
          <button
            onClick={clearMarkers}
            title="Remove every marker from the template"
            disabled={!marker || markerHits === 0}
          >
            Clear markers
          </button>
          <span
            className="pill"
            title={
              !marker
                ? "Set a marker first"
                : markerUnbalanced
                  ? "Unbalanced markers: every position needs a closing marker"
                  : legacy
                    ? `${markerCount} legacy FUZZ positions (no base values)`
                    : `${markerCount} payload positions`
            }
          >
            {!marker
              ? "no marker"
              : markerUnbalanced
                ? "unbalanced markers"
                : legacy
                  ? `${markerCount} legacy FUZZ position${markerCount === 1 ? "" : "s"}`
                  : `${markerCount} position${markerCount === 1 ? "" : "s"}`}
          </span>
        </div>
        <div className="row">
          <label className="field grow">
            Attack type
            <select
              value={type}
              onChange={(e) => setType(e.target.value as AttackType)}
            >
              {ATTACKS.map((a) => (
                <option key={a.value} value={a.value}>
                  {a.label} — {a.hint}
                </option>
              ))}
            </select>
          </label>
          <label className="field" style={{ width: 80 }}>
            Threads
            <input
              type="number"
              min={1}
              value={threads}
              onChange={(e) => setThreads(Number(e.target.value) || 1)}
            />
          </label>
          <label className="field" style={{ width: 90 }} title="Milliseconds to wait between dispatches (WAF/rate-limit courtesy)">
            Delay ms
            <input
              type="number"
              min={0}
              value={delayMs}
              onChange={(e) => setDelayMs(Math.max(0, Number(e.target.value) || 0))}
            />
          </label>
        </div>
        <label
          className="row"
          title="Set Content-Length to the length of the body with the payloads in it. Turn it off to send a wrong length on purpose."
        >
          <input
            type="checkbox"
            checked={fixLength}
            onChange={(e) => setFixLength(e.target.checked)}
          />
          <span className="dim">Update Content-Length</span>
        </label>
        <label className="field">
          Grep-match (regexp, flags matching responses)
          <input value={grep} onChange={(e) => setGrep(e.target.value)} />
        </label>
        <label className="field" title="First match (or capture group) is copied into the Extract column">
          Grep-extract (regexp, harvests one value per response)
          <input
            value={extract}
            onChange={(e) => setExtract(e.target.value)}
            placeholder="e.g. csrf=([A-Za-z0-9]+)"
          />
        </label>

        <div className="col">
          <div className="row">
            <b>Payload sets</b>
            {multiSet && (
              <button
                onClick={() => setPayloadSets((p) => [...p, newPSet()])}
                style={{ marginLeft: "auto" }}
              >
                + Set
              </button>
            )}
          </div>
          {(multiSet ? payloadSets : payloadSets.slice(0, 1)).map((s, i) => (
            <div className="col" key={i} style={{ borderTop: "1px solid var(--border)", paddingTop: 8 }}>
              <div className="row">
                <span className="dim">
                  {multiSet ? `Set ${i + 1} (position ${i + 1})` : "Payloads"}
                </span>
                <select
                  value={s.mode}
                  onChange={(e) => patchSet(i, { mode: e.target.value as PSet["mode"] })}
                >
                  <option value="list">List</option>
                  <option value="numbers">Numbers</option>
                </select>
                {multiSet && payloadSets.length > 1 && (
                  <button
                    className="danger"
                    style={{ marginLeft: "auto" }}
                    onClick={() =>
                      setPayloadSets((prev) => prev.filter((_, j) => j !== i))
                    }
                  >
                    ✕
                  </button>
                )}
              </div>
              {s.mode === "list" ? (
                <>
                  <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    <select
                      value=""
                      title="Load a saved or built-in wordlist into this set (replaces its lines)"
                      onChange={(e) => loadWordlist(i, e.target.value)}
                    >
                      <option value="">Load wordlist…</option>
                      {wordlists.map((w) => (
                        <option key={w.name} value={w.name}>
                          {w.name} ({w.count}){w.builtIn ? " · built-in" : ""}
                        </option>
                      ))}
                    </select>
                    <button
                      title="Save this set's payloads as a wordlist you can load in later attacks"
                      onClick={() => saveWordlist(i)}
                    >
                      Save as wordlist
                    </button>
                    {wordlists.some((w) => !w.builtIn) && (
                      <select
                        value=""
                        title="Delete one of your saved wordlists (built-ins can't be deleted)"
                        onChange={(e) => e.target.value && deleteWordlist(e.target.value)}
                      >
                        <option value="">Delete saved…</option>
                        {wordlists
                          .filter((w) => !w.builtIn)
                          .map((w) => (
                            <option key={w.name} value={w.name}>
                              {w.name}
                            </option>
                          ))}
                      </select>
                    )}
                  </div>
                  <textarea
                    className="payloads"
                    spellCheck={false}
                    placeholder="one payload per line"
                    value={s.list}
                    onChange={(e) => patchSet(i, { list: e.target.value })}
                  />
                </>
              ) : (
                <div className="row">
                  <label className="field" style={{ width: 70 }}>
                    From
                    <input type="number" value={s.from} onChange={(e) => patchSet(i, { from: Number(e.target.value) })} />
                  </label>
                  <label className="field" style={{ width: 70 }}>
                    To
                    <input type="number" value={s.to} onChange={(e) => patchSet(i, { to: Number(e.target.value) })} />
                  </label>
                  <label className="field" style={{ width: 60 }}>
                    Step
                    <input type="number" value={s.step} onChange={(e) => patchSet(i, { step: Number(e.target.value) })} />
                  </label>
                  <label className="field" style={{ width: 60 }}>
                    Pad
                    <input type="number" value={s.pad} onChange={(e) => patchSet(i, { pad: Number(e.target.value) })} />
                  </label>
                </div>
              )}
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <span className="dim">Process:</span>
                {ALL_PROCESSORS.map((proc) => (
                  <label key={proc} className="row" style={{ gap: 3 }} title={`apply ${proc} to each payload`}>
                    <input
                      type="checkbox"
                      checked={s.processors.includes(proc)}
                      onChange={() => toggleProc(i, proc)}
                    />
                    <span className="dim">{proc}</span>
                  </label>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="row foot">
          {error && <p className="err-text">{error}</p>}
          <button onClick={doPreview}>Preview</button>
          {!running ? (
            <button className="primary" onClick={start}>
              Start attack
            </button>
          ) : (
            <>
              {!paused ? (
                <button
                  onClick={() => pause(true)}
                  title="Freeze dispatching; in-flight requests finish"
                >
                  Pause
                </button>
              ) : (
                <button className="primary" onClick={() => pause(false)}>
                  Resume
                </button>
              )}
              <button className="danger" onClick={stop}>
                Stop
              </button>
            </>
          )}
          {preview && (
            <span className="pill">
              {plural(preview.positions, "position")} · {plural(preview.requests, "request")}
              {preview.capped && " · capped"}
            </span>
          )}
          {preview?.capped && (
            <span className="dim" title="The combination space exceeded the safety cap; narrow a payload set or range to cover the rest.">
              capped at the safety limit — tail combinations dropped
            </span>
          )}
        </div>
      </div>

      <Divider name="intruder" />
      <div className="split-v" style={{ flex: 1 }}>
        <div className="toolbar">
          <b>Results</b>
          <span className="pill">{results.length.toLocaleString("en")}</span>
          <span className="dim grow">
            {running
              ? paused
                ? "paused"
                : "running…"
              : done && `${done.stopped ? "stopped after" : "done:"} ${plural(done.sent, "request")}`}
          </span>
          <button onClick={clear} disabled={running || results.length === 0}>
            Clear
          </button>
        </div>
        <VirtualTable
          columns={columns}
          rows={results}
          id={(r) => r.index}
          selected={selected}
          onSelect={select}
        >
          {running ? "Waiting for the first response…" : "Configure an attack and press Start."}
        </VirtualTable>
        {exchange && selected !== null && (
          <div className="detail">
            <div className="toolbar">
              <b className="grow">Request {selected}</b>
              <button onClick={() => onOpenInRepeater(exchange)}>→ Repeater</button>
              <button onClick={() => setExchange(null)}>Close</button>
            </div>
            <Exchange flow={exchange} />
          </div>
        )}
      </div>
    </div>
  );
}
