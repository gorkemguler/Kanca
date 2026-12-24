import { useState } from "react";
import { api, DiffResult } from "../lib/api";
import { showError } from "../lib/dialog";
import { useRemembered } from "../lib/remember";
import * as rep from "../lib/repeater";
import { useStore } from "../lib/store";
import DiffLines from "./DiffLines";
import Divider from "./Divider";
import RawMessage from "./RawMessage";

/** What the Intruder needs to know of a request. */
export interface Seed {
  scheme: string;
  host: string;
  requestRaw: string;
}

interface Props {
  onSendToIntruder: (seed: Seed) => void;
}

export default function RepeaterView({ onSendToIntruder }: Props) {
  const { tabs, active } = useStore(rep.repeater);
  const cur = tabs.find((t) => t.id === active);

  const newTab = async () => {
    try {
      rep.openTab(
        await api.repeaterNewTab("https", "example.com", "GET / HTTP/1.1\nHost: example.com\n\n")
      );
    } catch (e) {
      void showError("The tab wasn't opened", e);
    }
  };

  return (
    <div className="split-v">
      <div className="rep-tabs">
        {tabs.map((t) => (
          <div key={t.id} className={"rep-tab" + (t.id === active ? " active" : "")}>
            <button title={`${t.scheme}://${t.host}`} onClick={() => rep.activate(t.id)}>
              {t.name}
              {t.sending && " …"}
            </button>
            <button title={`Close ${t.name}`} onClick={() => rep.closeTab(t.id)}>
              ✕
            </button>
          </div>
        ))}
        <div className="rep-tab">
          <button onClick={newTab}>+ New</button>
        </div>
      </div>
      {cur ? (
        <TabPane key={cur.id} tab={cur} onSendToIntruder={onSendToIntruder} />
      ) : (
        <div className="empty">
          Open a request from Proxy History with “→ Repeater”, or make a new tab.
        </div>
      )}
    </div>
  );
}

function TabPane({ tab, onSendToIntruder }: { tab: rep.Tab } & Props) {
  const [fixLength, setFixLength] = useRemembered("kanca.repeaterFixLength", true);
  // A comparison is of the exchange that was shown when it was made.
  const [diff, setDiff] = useState<{ result: DiffResult; flow: rep.Tab["flow"] } | null>(null);
  const { flow, index, sent } = tab;
  const send = () => rep.send(tab.id, fixLength);

  const compare = async () => {
    try {
      const before = await api.repeaterExchange(tab.id, index - 1);
      const result = await api.diffText(
        before.error || before.responseRaw,
        flow!.error || flow!.responseRaw
      );
      setDiff({ result, flow });
    } catch (e) {
      void showError("The responses can't be compared", e);
    }
  };

  return (
    <div className="split-v">
      <div className="toolbar">
        {tab.sending ? (
          <button className="danger" onClick={() => api.repeaterCancel(tab.id)}>
            Cancel
          </button>
        ) : (
          <button className="primary" title="Ctrl+Enter or ⌘Enter" onClick={send}>
            Send
          </button>
        )}
        <select
          title="Scheme"
          value={tab.scheme}
          onChange={(e) => rep.editTab(tab.id, { scheme: e.target.value })}
        >
          <option>https</option>
          <option>http</option>
        </select>
        <input
          className="grow"
          title="Where to send it: a host, or host:port"
          value={tab.host}
          onChange={(e) => rep.editTab(tab.id, { host: e.target.value })}
        />
        <label
          className="row"
          title="Set Content-Length to the length of the body before sending. Turn it off to send a wrong length on purpose."
        >
          <input
            type="checkbox"
            checked={fixLength}
            onChange={(e) => setFixLength(e.target.checked)}
          />
          <span className="dim">Update Content-Length</span>
        </label>
        <button
          onClick={() =>
            onSendToIntruder({ scheme: tab.scheme, host: tab.host, requestRaw: tab.raw })
          }
        >
          → Intruder
        </button>
        {flow && (
          <span className={"pill" + (flow.error ? " err-text" : "")}>
            {flow.error
              ? "failed"
              : `${flow.statusCode} · ${flow.respLength} B · ${flow.durationMs} ms`}
          </span>
        )}
        {sent > 1 && (
          <>
            <span className="row stepper">
              <button
                title="Earlier response"
                disabled={index <= 0}
                onClick={() => rep.showExchange(tab.id, index - 1)}
              >
                ◀
              </button>
              <span className="dim">
                {index + 1} of {sent}
              </span>
              <button
                title="Later response"
                disabled={index >= sent - 1}
                onClick={() => rep.showExchange(tab.id, index + 1)}
              >
                ▶
              </button>
            </span>
            <button
              title="Compare this response with the one before it"
              disabled={index < 1 || !flow}
              onClick={compare}
            >
              Diff vs previous
            </button>
          </>
        )}
        {flow && flow.requestRaw !== tab.raw && (
          <button
            title="Put the request that led to this response back into the editor"
            onClick={() => rep.editTab(tab.id, { raw: flow.requestRaw })}
          >
            Use its request
          </button>
        )}
      </div>
      {tab.error && <p className="err-text pad">{tab.error}</p>}
      {diff && diff.flow === flow ? (
        <DiffLines
          diff={diff.result}
          caption={`response ${index} → response ${index + 1}`}
          onClose={() => setDiff(null)}
        />
      ) : (
        <div className="split-h">
          <RawMessage
            title="Request"
            value={tab.raw}
            onChange={(raw) => rep.editTab(tab.id, { raw })}
            onSubmit={send}
          />
          <Divider name="repeater" />
          <RawMessage
            title={"Response" + (flow?.respEncoding ? ` · decoded ${flow.respEncoding}` : "")}
            value={flow ? flow.error || flow.responseRaw : ""}
            placeholder={tab.sending ? "Waiting for the response…" : "Send the request to see the response."}
          >
            {flow?.respTruncated && <span className="err-text">incomplete</span>}
          </RawMessage>
        </div>
      )}
    </div>
  );
}
