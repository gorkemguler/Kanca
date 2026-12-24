import { useState } from "react";
import { ActiveScanDone, api, copyText, FlowView, hostOf } from "../lib/api";
import { csrfPoC } from "../lib/csrf";
import { confirmAction, notify } from "../lib/dialog";
import { useRemembered } from "../lib/remember";
import { createStore, useStore } from "../lib/store";
import { onTarget } from "../lib/targets";
import { errText } from "../lib/text";
import Divider from "./Divider";
import RawMessage from "./RawMessage";

export const COLORS = ["red", "orange", "yellow", "green", "blue", "purple"];

/** Requests that Kanca's own tools sent carry one of these instead of a colour. */
export const TOOLS: Record<string, { label: string; title: string }> = {
  ai: { label: "AI", title: "Sent by an AI assistant" },
  spider: { label: "Spider", title: "Found by the spider" },
};

/** The requests that are being scanned one by one. */
const scanning = createStore<ReadonlySet<number>>(new Set());

function setScanning(id: number, on: boolean) {
  const next = new Set(scanning.get());
  if (on) next.add(id);
  else next.delete(id);
  scanning.set(next);
}

/** scanEnded handles activescan:done. */
export function scanEnded({ flowId, message }: ActiveScanDone) {
  setScanning(flowId, false);
  if (!message) notify(`Finished scanning request #${flowId}. What it found is in the Scanner tab.`);
  else if (message !== "stopped") notify(`Scanning request #${flowId} failed: ${message}`, true);
}

interface Props {
  flow: FlowView;
  onSendToRepeater: (flowId: number) => void;
  onSendToIntruder: (flow: FlowView) => void;
}

/** FlowPane shows a captured request, its response, and what can be done with
 *  them. It is to be rendered with the request's ID as its key. */
export default function FlowPane(props: Props) {
  const { flow } = props;
  if (flow.method === "CONNECT" && flow.error) return <RefusedPane flow={flow} />;
  return <RequestPane {...props} />;
}

/** A client that didn't accept Kanca's certificate. */
function RefusedPane({ flow }: { flow: FlowView }) {
  const host = hostOf(flow.host);
  const [done, setDone] = useState(false);
  const [err, setErr] = useState("");

  const letThrough = async () => {
    setErr("");
    try {
      await api.setPassthrough([...((await api.getPassthrough()) ?? []), host]);
      setDone(true);
    } catch (e) {
      setErr(errText(e));
    }
  };

  return (
    <div className="pane pad col refused">
      <h3 className="mono">{flow.host}</h3>
      <p>Kanca couldn't look into this HTTPS connection: {flow.error}.</p>
      <p>
        <b>If it's your browser,</b> trust Kanca's certificate in CA / Settings, or use{" "}
        <b>Open browser</b> at the top, which works without it.
      </p>
      <p>
        <b>If it's an app that only accepts its own certificate,</b> its traffic can't be shown.
        Kanca can leave its connections alone, so the app works while you test other things.
      </p>
      <div className="row">
        <button disabled={done} onClick={letThrough}>
          Don't intercept {host}
        </button>
        {done && (
          <span className="ok-text">
            Done. Connections to {host} pass through unread; CA / Settings has the list.
          </span>
        )}
        {err && <span className="err-text">{err}</span>}
      </div>
    </div>
  );
}

function RequestPane({ flow, onSendToRepeater, onSendToIntruder }: Props) {
  const busy = useStore(scanning).has(flow.id);
  const [plus, setPlus] = useRemembered("kanca.activeScanPlus", false);
  const [err, setErr] = useState("");
  const [comment, setComment] = useState(flow.comment ?? "");
  const tool = flow.highlight && TOOLS[flow.highlight] ? flow.highlight : "";
  const [color, setColor] = useState(tool ? "" : flow.highlight ?? "");
  const [poc, setPoc] = useState<ReturnType<typeof csrfPoC> | null>(null);

  const scan = async (aggressive: boolean) => {
    setErr("");
    if (
      aggressive &&
      !(await confirmAction(
        "Run an aggressive scan?",
        "It also sends boolean and time-based SQL injection, command injection and SSRF probes, which make the server do real work, such as deliberate delays and outgoing connections.",
        "Scan",
        true
      ))
    ) {
      return;
    }
    setScanning(flow.id, true);
    try {
      if (await onTarget(flow.host, "scan", () => api.activeScan(flow.id, aggressive, plus))) return;
    } catch (e) {
      setErr("The scan didn't start: " + errText(e));
    }
    setScanning(flow.id, false);
  };

  const saveNote = async () => {
    setErr("");
    try {
      // A tool's mark stays unless a colour takes its place.
      await api.annotateFlow(flow.id, comment, color || tool);
    } catch (e) {
      setErr("The note wasn't saved: " + errText(e));
    }
  };

  const copyPoC = async () => {
    if (await copyText(poc!.html)) notify("Copied the page.");
    else setErr("Copying failed; select the HTML instead.");
  };

  return (
    <div className="split-v">
      <div className="toolbar wrap">
        <span className="mono line cut" title={flow.url}>
          {flow.method} {flow.url}
        </span>
        <button onClick={() => onSendToRepeater(flow.id)}>→ Repeater</button>
        <button onClick={() => onSendToIntruder(flow)}>→ Intruder</button>
        <button
          title="Make a web page that sends this request by itself, to show cross-site request forgery"
          onClick={() => setPoc(poc ? null : csrfPoC(flow))}
        >
          CSRF PoC
        </button>
        {busy ? (
          <button title="Stop scanning this request" onClick={() => api.stopActiveScan(flow.id)}>
            Stop scan
          </button>
        ) : (
          <>
            <button
              title="Probe this request for reflected XSS, SQL errors, path traversal, open redirect, template and CRLF injection. Targets only; what it finds appears in the Scanner tab."
              onClick={() => scan(false)}
            >
              Active scan
            </button>
            <button
              className="danger"
              title="Also try boolean and time-based SQL injection, command injection and SSRF, which make the server do real work"
              onClick={() => scan(true)}
            >
              Active scan+
            </button>
            <label
              className="row"
              title="Also run the checks ported from ActiveScan++: Host header poisoning, Edge Side Includes, suspicious input transformations, XML and SAML handling, exposed files (.git/config, server-status…) and known CVEs (Rails, Next.js, PHP, GitLab). Sends more requests."
            >
              <input type="checkbox" checked={plus} onChange={(e) => setPlus(e.target.checked)} />
              <span>ActiveScan++</span>
            </label>
          </>
        )}
      </div>
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          void saveNote();
        }}
      >
        <input
          className="grow"
          placeholder="Note on this request…"
          value={comment}
          onChange={(e) => setComment(e.target.value)}
        />
        <select title="Highlight colour" value={color} onChange={(e) => setColor(e.target.value)}>
          <option value="">no highlight</option>
          {COLORS.map((c) => (
            <option key={c}>{c}</option>
          ))}
        </select>
        <button title="Save the note and colour. Project files keep them.">Tag</button>
      </form>
      {err && <p className="err-text pad">{err}</p>}
      {poc && (
        <div className="poc">
          <div className="toolbar">
            <b>CSRF PoC</b>
            <span className="dim grow">submits itself; only for sites you're allowed to test</span>
            <button onClick={copyPoC}>Copy HTML</button>
            <button onClick={() => setPoc(null)}>Close</button>
          </div>
          {poc.notes.map((n) => (
            <p key={n} className="dim">
              {n}
            </p>
          ))}
          <textarea className="mono" spellCheck={false} readOnly value={poc.html} />
        </div>
      )}
      <Exchange flow={flow} />
    </div>
  );
}

/** Exchange shows a request and its response side by side. */
export function Exchange({ flow }: { flow: FlowView }) {
  const note = (cut?: boolean) =>
    cut && (
      <span className="err-text" title="The body was too large to keep all of it">
        incomplete
      </span>
    );
  const status = flow.error
    ? "failed"
    : flow.inProgress
      ? "still loading…"
      : String(flow.statusCode || "none");
  return (
    <div className="split-h">
      <RawMessage title="Request" value={flow.requestRaw}>
        {note(flow.reqTruncated)}
      </RawMessage>
      <Divider name="exchange" />
      <RawMessage
        title={`Response — ${status}` + (flow.respEncoding ? ` · decoded ${flow.respEncoding}` : "")}
        value={flow.error || flow.responseRaw}
      >
        {note(flow.respTruncated)}
      </RawMessage>
    </div>
  );
}
