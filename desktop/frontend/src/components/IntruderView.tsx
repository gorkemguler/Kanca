import { useEffect, useRef, useState } from "react";
import {
  api,
  on,
  AttackType,
  FlowView,
  IntruderConfig,
  IntruderPreview,
  IntruderResult,
  PayloadSpec,
  Processor,
  Wordlist,
} from "../lib/api";

interface Props {
  // A flow sent from History to seed the template/target.
  seed: FlowView | null;
  clearSeed: () => void;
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

export default function IntruderView({ seed, clearSeed }: Props) {
  const [scheme, setScheme] = useState("https");
  const [host, setHost] = useState("example.com");
  const [template, setTemplate] = useState(
    "GET /?q=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n"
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
  const [error, setError] = useState("");
  const [wordlists, setWordlists] = useState<Wordlist[]>([]);
  const bufRef = useRef<IntruderResult[]>([]);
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
    const offR = on("intruder:result", (r: IntruderResult) => {
      bufRef.current.push(r);
    });
    const offD = on("intruder:done", () => {
      // Take the batch now: the updater runs later, after the reset below.
      const batch = bufRef.current;
      bufRef.current = [];
      setResults((prev) =>
        [...prev, ...batch].sort((a, b) => a.index - b.index)
      );
      setRunning(false);
    });
    // Flush the buffer periodically so a large attack stays responsive.
    const timer = setInterval(() => {
      if (bufRef.current.length) {
        const batch = bufRef.current;
        bufRef.current = [];
        setResults((prev) =>
          [...prev, ...batch].sort((a, b) => a.index - b.index)
        );
      }
    }, 250);
    return () => {
      offR();
      offD();
      clearInterval(timer);
    };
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
      payloads: [],
      specs: sets.map(toSpec),
    };
  };

  const doPreview = async () => {
    setError("");
    try {
      setPreview(await api.previewIntruder(cfg()));
    } catch (e: any) {
      setPreview(null);
      setError(String(e?.message ?? e));
    }
  };

  const start = async () => {
    setError("");
    setResults([]);
    bufRef.current = [];
    // Set before awaiting: a short attack can emit "intruder:done" before the call returns.
    setRunning(true);
    setPaused(false);
    try {
      await api.startIntruder(cfg());
    } catch (e: any) {
      setRunning(false);
      setError(String(e?.message ?? e));
    }
  };

  const stop = async () => {
    try {
      await api.stopIntruder();
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
    setRunning(false);
    setPaused(false);
  };

  const pause = async () => {
    try {
      await api.pauseIntruder(true);
      setPaused(true);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const resume = async () => {
    try {
      await api.pauseIntruder(false);
      setPaused(false);
    } catch (e: any) {
      setError(String(e?.message ?? e));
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
    try {
      const lines = await api.getWordlist(name);
      patchSet(i, { mode: "list", list: lines.join("\n") });
    } catch (e: any) {
      setError("Load wordlist failed: " + (e?.message ?? e));
    }
  };

  // Save a set's current lines as a named wordlist for later attacks.
  const saveWordlist = async (i: number) => {
    const lines = payloadSets[i].list.split("\n").filter((x) => x.length > 0);
    if (lines.length === 0) {
      setError("Nothing to save: the payload list is empty.");
      return;
    }
    const name = prompt("Save these payloads as a wordlist named:");
    if (!name?.trim()) return;
    try {
      setWordlists(await api.saveWordlist(name.trim(), lines));
    } catch (e: any) {
      setError("Save wordlist failed: " + (e?.message ?? e));
    }
  };

  const deleteWordlist = async (name: string) => {
    if (!confirm(`Delete the wordlist "${name}"?`)) return;
    try {
      setWordlists(await api.deleteWordlist(name));
    } catch (e: any) {
      setError("Delete wordlist failed: " + (e?.message ?? e));
    }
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

        <div className="row">
          <button onClick={doPreview}>Preview</button>
          {!running ? (
            <button className="primary" onClick={start}>
              Start attack
            </button>
          ) : (
            <>
              {!paused ? (
                <button onClick={pause} title="Freeze dispatching; in-flight requests finish">
                  Pause
                </button>
              ) : (
                <button className="primary" onClick={resume}>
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
              {preview.positions} positions · {preview.requests} requests
              {preview.capped && " · capped"}
            </span>
          )}
          {preview?.capped && (
            <span className="dim" title="The combination space exceeded the safety cap; narrow a payload set or range to cover the rest.">
              capped at the safety limit — tail combinations dropped
            </span>
          )}
        </div>
        {error && <div className="callout" style={{ borderLeftColor: "var(--err)" }}>{error}</div>}
      </div>

      <div className="divider" />
      <div className="split-v" style={{ flex: 1 }}>
        <div className="toolbar">
          <b>Results</b>
          <span className="pill">{results.length}</span>
          {running && <span className="dim">{paused ? "paused" : "running…"}</span>}
          <span className="grow" />
          <button onClick={() => setResults([])} disabled={running}>
            Clear
          </button>
        </div>
        <div className="pane">
          <table className="results-table">
            <thead>
              <tr>
                <th style={{ width: 50 }}>#</th>
                <th>Payload</th>
                <th style={{ width: 70 }}>Status</th>
                <th style={{ width: 80 }}>Length</th>
                <th style={{ width: 70 }}>Time</th>
                <th style={{ width: 70 }}>Match</th>
                {extract && <th style={{ width: 160 }}>Extract</th>}
              </tr>
            </thead>
            <tbody>
              {results.map((r) => (
                <tr key={r.index}>
                  <td className="dim">{r.index}</td>
                  <td className="mono">{r.payloads.join(" · ")}</td>
                  <td>{r.error ? "ERR" : r.statusCode}</td>
                  <td className="dim">{r.length}</td>
                  <td className="dim">{r.durationMs}ms</td>
                  <td className={r.matched ? "matched" : "dim"}>
                    {r.matched ? "✓" : ""}
                  </td>
                  {extract && (
                    <td className="mono dim" title={r.extracted || ""}>
                      {r.extracted || "—"}
                    </td>
                  )}
                </tr>
              ))}
              {results.length === 0 && (
                <tr>
                  <td colSpan={extract ? 7 : 6} className="empty">
                    Configure an attack and press Start.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
