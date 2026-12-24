import { useCallback, useEffect, useState } from "react";
import { api, on, MCPStatus, ProxyStatus, TrustStatus } from "./lib/api";
import { choose, Dialogs, notify, showError } from "./lib/dialog";
import { intercept, loadIntercept } from "./lib/intercept";
import { useRefresh } from "./lib/refresh";
import { loadTabs, openTab, saveEdits } from "./lib/repeater";
import { useStore } from "./lib/store";
import { errText, plural } from "./lib/text";
import ErrorBoundary from "./components/ErrorBoundary";
import HistoryView from "./components/HistoryView";
import ComparerView from "./components/ComparerView";
import JwtView from "./components/JwtView";
import InterceptView from "./components/InterceptView";
import RepeaterView, { Seed } from "./components/RepeaterView";
import IntruderView from "./components/IntruderView";
import RulesView from "./components/RulesView";
import ScannerView from "./components/ScannerView";
import WebSocketView from "./components/WebSocketView";
import SiteMapView from "./components/SiteMapView";
import SettingsView from "./components/SettingsView";
import AIView from "./components/AIView";

type TabKey =
  | "history"
  | "sitemap"
  | "intercept"
  | "repeater"
  | "comparer"
  | "jwt"
  | "intruder"
  | "rules"
  | "findings"
  | "websocket"
  | "ai"
  | "settings";

const TABS: { key: TabKey; label: string }[] = [
  { key: "history", label: "Proxy History" },
  { key: "sitemap", label: "Site Map" },
  { key: "intercept", label: "Intercept" },
  { key: "repeater", label: "Repeater" },
  { key: "comparer", label: "Comparer" },
  { key: "jwt", label: "JWT" },
  { key: "intruder", label: "Intruder" },
  { key: "rules", label: "Match/Replace" },
  { key: "findings", label: "Scanner" },
  { key: "websocket", label: "WebSocket" },
  { key: "ai", label: "AI Assistant" },
  { key: "settings", label: "CA / Settings" },
];

/** InterceptBadge says that messages wait for a decision, whatever tab is open. */
function InterceptBadge() {
  const { enabled, held } = useStore(intercept);
  if (held.length > 0) return <span className="badge">{held.length}</span>;
  return enabled ? <span className="badge quiet">on</span> : null;
}

export default function App() {
  const [tab, setTab] = useState<TabKey>("history");
  // Views stay once they were opened, or they would forget what was entered.
  const [opened, setOpened] = useState<TabKey[]>(["history"]);
  const open = useCallback((key: TabKey) => {
    setTab(key);
    setOpened((keys) => (keys.includes(key) ? keys : [...keys, key]));
  }, []);

  const [status, setStatus] = useState<ProxyStatus>({ running: false, addr: "127.0.0.1:8080" });
  const [addr, setAddr] = useState("127.0.0.1:8080");
  const [busy, setBusy] = useState(false);
  const [ai, setAi] = useState<MCPStatus | null>(null);
  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [trustErr, setTrustErr] = useState("");
  const [trustLater, setTrustLater] = useState(false);

  // Hand-offs from one tab to another.
  const [intruderSeed, setIntruderSeed] = useState<Seed | null>(null);
  const [focusFlow, setFocusFlow] = useState<number | null>(null);

  const refreshIntercept = useRefresh(loadIntercept, true, 50);

  useEffect(() => {
    const showStatus = (s: ProxyStatus) => {
      setStatus(s);
      setAddr(s.addr);
    };
    const failed = (e: unknown) => void showError("Kanca didn't start correctly", e);
    api.getStatus().then(showStatus).catch(failed);
    api.getMCPStatus().then(setAi).catch(failed);
    api.getTrustStatus().then(setTrust).catch(failed);
    loadTabs().catch(failed);
    refreshIntercept();
    const offs = [
      // The proxy also starts when the Kanca browser is opened.
      on("proxy:status", showStatus),
      // The certificate can be installed in CA / Settings too.
      on("trust:status", setTrust),
      on("intercept:changed", refreshIntercept),
      on("project:loaded", () => void loadTabs()),
    ];
    return () => offs.forEach((off) => off());
  }, [refreshIntercept]);

  const trustCA = async () => {
    setTrustErr("");
    setTrustBusy(true);
    try {
      setTrust(await api.installCA());
    } catch (e) {
      setTrustErr(errText(e));
    } finally {
      setTrustBusy(false);
    }
  };

  const run = async (what: string, fn: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      void showError(`${what} failed`, e);
    } finally {
      setBusy(false);
    }
  };

  const toggleProxy = () =>
    status.running
      ? run("Stopping the proxy", api.stopProxy)
      : run("Starting the proxy", () => api.startProxy(addr));

  /** save returns whether the session was saved: the user can cancel. */
  const save = async (): Promise<boolean> => {
    await saveEdits();
    const path = await api.saveProject();
    if (path) notify(`Saved to ${path}`);
    return path !== "";
  };

  const openProject = async () => {
    const { unsaved } = await api.getSession();
    if (unsaved > 0) {
      const answer = await choose(
        "Save this session first?",
        `Opening a project replaces everything in this session, and ${plural(unsaved, "captured request")} would be lost.`,
        [
          { id: "save", label: "Save first…" },
          { id: "open", label: "Open without saving", danger: true },
        ]
      );
      if (!answer || (answer === "save" && !(await save()))) return;
    }
    const path = await api.loadProject();
    if (path) notify(`Opened ${path}`);
  };

  const importHAR = async () => {
    const n = await api.importHAR();
    if (n > 0) notify(`Added ${plural(n, "request")} to the history.`);
  };

  const exportHAR = async () => {
    const path = await api.exportHAR();
    if (path) notify(`Exported to ${path}`);
  };

  const flowToRepeater = useCallback(
    async (flowId: number) => {
      try {
        openTab(await api.repeaterFromFlow(flowId));
        open("repeater");
      } catch (e) {
        void showError("The request wasn't opened in the Repeater", e);
      }
    },
    [open]
  );
  const toRepeater = useCallback(
    async ({ scheme, host, requestRaw }: Seed) => {
      try {
        openTab(await api.repeaterNewTab(scheme, host, requestRaw));
        open("repeater");
      } catch (e) {
        void showError("The request wasn't opened in the Repeater", e);
      }
    },
    [open]
  );
  const toIntruder = useCallback(
    (seed: Seed) => {
      setIntruderSeed(seed);
      open("intruder");
    },
    [open]
  );
  const openFlow = useCallback(
    (flowId: number) => {
      setFocusFlow(flowId);
      open("history");
    },
    [open]
  );
  const clearSeed = useCallback(() => setIntruderSeed(null), []);
  const clearFocus = useCallback(() => setFocusFlow(null), []);

  const view = (key: TabKey, active: boolean) => {
    switch (key) {
      case "history":
        return (
          <HistoryView
            active={active}
            onSendToRepeater={flowToRepeater}
            onSendToIntruder={toIntruder}
            focusFlow={focusFlow}
            clearFocus={clearFocus}
          />
        );
      case "sitemap":
        return (
          <SiteMapView
            active={active}
            onOpenFindings={() => open("findings")}
            onOpenFlow={openFlow}
          />
        );
      case "intercept":
        return <InterceptView running={status.running} />;
      case "repeater":
        return <RepeaterView onSendToIntruder={toIntruder} />;
      case "comparer":
        return <ComparerView />;
      case "jwt":
        return <JwtView />;
      case "intruder":
        return (
          <IntruderView seed={intruderSeed} clearSeed={clearSeed} onOpenInRepeater={toRepeater} />
        );
      case "rules":
        return <RulesView />;
      case "findings":
        return <ScannerView active={active} onOpenFlow={openFlow} />;
      case "websocket":
        return <WebSocketView active={active} />;
      case "ai":
        return <AIView onStatus={setAi} onOpenTargets={() => open("findings")} />;
      case "settings":
        return <SettingsView />;
    }
  };

  return (
    <div className="app">
      <div className="topbar">
        <div className="brand">
          <svg
            className="brand-mark"
            viewBox="0 0 256 256"
            width="22"
            height="22"
            aria-hidden="true"
          >
            <g
              fill="none"
              stroke="currentColor"
              strokeWidth={22}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <circle cx="150" cy="58" r="18" />
              <path d="M150 76 L150 150 C150 182 150 198 126 198 C100 198 86 178 86 154 C86 138 95 128 108 124" />
              <path d="M108 124 L96 140" />
            </g>
            <rect
              x="120"
              y="150"
              width="22"
              height="22"
              rx="5"
              transform="rotate(45 131 161)"
              fill="var(--accent-2)"
            />
          </svg>
          KANCA <span>intercepting proxy</span>
        </div>
        <span className={"status-dot" + (status.running ? " on" : "")} />
        <span className="dim status-text">
          {status.running ? (
            <>
              listening<span className="wide-only"> on {status.addr}</span>
            </>
          ) : (
            "stopped"
          )}
        </span>
        <input
          className="addr-input"
          title="The address the proxy listens on"
          value={addr}
          disabled={status.running}
          onChange={(e) => setAddr(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && !busy && toggleProxy()}
        />
        <button
          className={status.running ? "danger" : "primary"}
          disabled={busy}
          onClick={toggleProxy}
        >
          {status.running ? "Stop proxy" : "Start proxy"}
        </button>
        <button
          disabled={busy}
          title="Open Chrome, Edge or Brave in a separate profile that is already routed through Kanca. HTTPS works without installing the certificate."
          onClick={() => run("Opening the browser", api.openBrowser)}
        >
          Open browser
        </button>
        <span className="grow" />
        {ai?.running && (
          <button
            className="ai-on"
            title={`AI assistants can use Kanca (${ai.level === "read" ? "read only" : "read and test"}${ai.mask ? ", secrets masked" : ""})`}
            onClick={() => open("ai")}
          >
            <span className="status-dot on" />
            AI on
          </button>
        )}
        <button
          disabled={busy}
          title="Open a saved session"
          onClick={() => run("Opening the project", openProject)}
        >
          Open
        </button>
        <button
          disabled={busy}
          title="Save the traffic, findings, rules, targets and Repeater tabs to a project file"
          onClick={() => run("Saving the project", save)}
        >
          Save
        </button>
        <button
          disabled={busy}
          title="Add the requests of a HAR file to the history"
          onClick={() => run("Importing the HAR file", importHAR)}
        >
          Import HAR
        </button>
        <button disabled={busy} onClick={() => run("Exporting the HAR file", exportHAR)}>
          Export HAR
        </button>
      </div>

      {trust?.supported && !trust.trusted && !trustLater && (
        <div className="trust-banner">
          <span className="grow">
            <b>HTTPS isn't trusted yet.</b> Your own browser shows certificate warnings
            until this Mac trusts Kanca's certificate. (Open browser works without it.)
            {trustErr && <span className="err-text"> {trustErr}</span>}
          </span>
          <button className="primary" disabled={trustBusy} onClick={trustCA}>
            {trustBusy ? "Waiting for macOS…" : "Trust certificate"}
          </button>
          <button disabled={trustBusy} onClick={() => setTrustLater(true)}>
            Not now
          </button>
        </div>
      )}

      <div className="tabs" role="tablist">
        {TABS.map(({ key, label }) => (
          <button
            key={key}
            role="tab"
            aria-selected={tab === key}
            className={"tab" + (tab === key ? " active" : "")}
            onClick={() => open(key)}
          >
            {label}
            {key === "intercept" && <InterceptBadge />}
          </button>
        ))}
      </div>

      <div className="content">
        {opened.map((key) => (
          <div key={key} className="view" hidden={key !== tab}>
            <ErrorBoundary>{view(key, key === tab)}</ErrorBoundary>
          </div>
        ))}
      </div>
      <Dialogs />
    </div>
  );
}
