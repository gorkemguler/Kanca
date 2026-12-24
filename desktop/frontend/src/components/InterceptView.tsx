import { useEffect, useRef, useState } from "react";
import { api, HeldItem, HeldView } from "../lib/api";
import { changeIntercept, intercept, loadIntercept } from "../lib/intercept";
import { useStore } from "../lib/store";
import { errText } from "../lib/text";
import Divider from "./Divider";
import RawMessage from "./RawMessage";

interface Props {
  /** whether the proxy is running. */
  running: boolean;
}

export default function InterceptView({ running }: Props) {
  const { enabled, responses, onlyTargets, held } = useStore(intercept);
  const [selId, setSelId] = useState<number | null>(null);
  const current = held.find((h) => h.id === selId) ?? held[0];
  const [msg, setMsg] = useState<HeldView | null>(null);
  const [err, setErr] = useState("");
  // Edits that weren't sent on yet, by message.
  const [edits, setEdits] = useState<Record<number, string>>({});

  const wanted = useRef<number | undefined>(undefined);
  wanted.current = current?.id;
  useEffect(() => {
    const id = current?.id;
    setMsg(null);
    setErr("");
    if (id === undefined) return;
    api.getHeld(id).then(
      (m) => wanted.current === id && setMsg(m),
      (e) => wanted.current === id && setErr(errText(e))
    );
  }, [current?.id]);

  useEffect(() => {
    // Forget the edits of messages that are gone.
    setEdits((old) => {
      const kept = Object.entries(old).filter(([id]) => held.some((h) => h.id === Number(id)));
      return kept.length === Object.keys(old).length ? old : Object.fromEntries(kept);
    });
  }, [held]);

  const act = async (run: () => Promise<void>) => {
    setErr("");
    try {
      await run();
    } catch (e) {
      setErr(errText(e));
    }
    await loadIntercept().catch(() => {});
  };
  const text = msg ? edits[msg.id] ?? msg.raw : "";
  const forward = () => msg && act(() => api.forwardHeld(msg.id, text));
  const change = (c: Parameters<typeof changeIntercept>[0]) => act(() => changeIntercept(c));

  return (
    <div className="split-v">
      <div className="toolbar">
        <button
          className={enabled ? "primary" : ""}
          aria-pressed={enabled}
          onClick={() => change({ enabled: !enabled })}
        >
          {enabled ? "Intercept is ON" : "Intercept is OFF"}
        </button>
        <button disabled={!msg} title="Send it on as it is below (Ctrl+Enter or ⌘Enter)" onClick={forward}>
          Forward
        </button>
        <button
          className="danger"
          disabled={!current}
          onClick={() => act(() => api.dropHeld(current.id))}
        >
          Drop
        </button>
        <button
          disabled={held.length === 0}
          title="Send everything on that waits, without the edits"
          onClick={() => act(api.forwardAll)}
        >
          Forward all ({held.length})
        </button>
        <span className="grow" />
        <label className="row" title="Also hold the responses">
          <input
            type="checkbox"
            checked={responses}
            onChange={(e) => change({ responses: e.target.checked })}
          />
          <span className="dim">Intercept responses</span>
        </label>
        <label
          className="row"
          title="Hold only what goes to your targets (set in the Scanner tab) and let everything else pass"
        >
          <input
            type="checkbox"
            checked={onlyTargets}
            onChange={(e) => change({ onlyTargets: e.target.checked })}
          />
          <span className="dim">Only targets</span>
        </label>
      </div>
      {err && <p className="err-text pad">{err}</p>}
      {current ? (
        <div className="split-h">
          <div className="pane held" role="listbox" aria-label="Waiting">
            {held.map((h) => (
              <button
                key={h.id}
                role="option"
                aria-selected={h.id === current.id}
                className={h.id === current.id ? "sel" : ""}
                title={h.url}
                onClick={() => setSelId(h.id)}
              >
                <b>
                  {h.direction === "request" ? "→" : "←"} {h.method}
                </b>{" "}
                {shortURL(h)}
              </button>
            ))}
          </div>
          <Divider name="intercept" />
          <RawMessage
            title={
              <>
                {current.direction} —{" "}
                <span className="mono" title={current.url}>
                  {current.method} {current.url}
                </span>
              </>
            }
            value={text}
            placeholder={err ? "" : "Loading…"}
            onChange={(v) => msg && setEdits({ ...edits, [msg.id]: v })}
            onSubmit={forward}
          />
        </div>
      ) : (
        <div className="empty">
          {!enabled
            ? "Interception is off: traffic passes straight through to the history."
            : running
              ? "Waiting for traffic… requests will pause here for editing."
              : "Interception is on. Start the proxy, and requests will pause here for editing."}
        </div>
      )}
    </div>
  );
}

function shortURL(h: HeldItem): string {
  return h.url.replace(/^\w+:\/\//, "");
}
