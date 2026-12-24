import { useEffect, useRef, useState } from "react";
import { api, on, WSFrameView, WSPayload, WSSession } from "../lib/api";
import { confirmAction } from "../lib/dialog";
import { useRefresh } from "../lib/refresh";
import { errText, plural } from "../lib/text";
import Divider from "./Divider";
import RawMessage from "./RawMessage";
import VirtualTable, { Column } from "./VirtualTable";

const SESSIONS: Column<WSSession>[] = [
  { key: "host", title: "Host", tip: (s) => s.url, sort: (s) => s.host, cell: (s) => s.host },
  {
    key: "state",
    title: "State",
    width: 66,
    className: (s) => (s.open ? "status-2" : "dim"),
    sort: (s) => Number(s.open),
    cell: (s) => (s.open ? "open" : "closed"),
  },
  {
    key: "frames",
    title: "Frames",
    width: 72,
    className: () => "dim",
    sort: (s) => s.frames,
    cell: (s) => s.frames,
  },
];

const FRAMES: Column<WSFrameView>[] = [
  { key: "seq", title: "#", width: 60, className: () => "dim", sort: (f) => f.seq, cell: (f) => f.seq },
  {
    key: "time",
    title: "Time",
    width: 84,
    className: () => "dim",
    cell: (f) => new Date(f.at).toLocaleTimeString(),
  },
  {
    key: "direction",
    title: "Direction",
    width: 106,
    className: (f) => (f.direction === "client->server" ? "ws-out" : "ws-in"),
    sort: (f) => f.direction,
    cell: (f) => (f.direction === "client->server" ? "→ to server" : "← from server"),
  },
  {
    key: "opcode",
    title: "Type",
    width: 84,
    sort: (f) => f.opcode,
    cell: (f) => f.opcode + (f.final ? "" : " …"),
  },
  {
    key: "length",
    title: "Bytes",
    width: 74,
    className: () => "dim",
    sort: (f) => f.length,
    cell: (f) => f.length,
  },
  { key: "payload", title: "Payload", className: () => "mono", cell: (f) => f.preview },
];

export default function WebSocketView({ active }: { active: boolean }) {
  const [sessions, setSessions] = useState<WSSession[]>([]);
  const [selId, setSelId] = useState<number | null>(null);
  const sel = sessions.find((s) => s.id === selId);

  // Newest first, like the history.
  const refresh = useRefresh(async () => setSessions((await api.getWSSessions()).reverse()), active);

  useEffect(() => {
    refresh();
    const offs = [
      on("ws:changed", refresh),
      on("project:loaded", () => {
        setSelId(null);
        refresh();
      }),
    ];
    return () => offs.forEach((off) => off());
  }, [refresh]);

  const clear = async () => {
    const ok = await confirmAction(
      "Clear the WebSocket log?",
      `This removes ${plural(sessions.length, "connection")} and their frames. Open connections carry on.`,
      "Clear",
      true
    );
    if (!ok) return;
    await api.clearWSSessions();
    setSelId(null);
    refresh();
  };

  return (
    <div className="split-h">
      <div className="split-v" style={{ flex: "0 0 320px" }}>
        <div className="toolbar">
          <b className="grow">WebSocket connections</b>
          <button disabled={sessions.length === 0} onClick={clear}>
            Clear
          </button>
        </div>
        <VirtualTable
          columns={SESSIONS}
          rows={sessions}
          id={(s) => s.id}
          selected={selId}
          onSelect={setSelId}
        >
          No WebSocket traffic captured yet.
        </VirtualTable>
      </div>
      <Divider name="websocket" />
      {sel ? (
        <Frames key={sel.id} session={sel} active={active} />
      ) : (
        <div className="empty grow">Select a connection to see its frames.</div>
      )}
    </div>
  );
}

function Frames({ session, active }: { session: WSSession; active: boolean }) {
  const [frames, setFrames] = useState<WSFrameView[]>([]);
  const [selSeq, setSelSeq] = useState<number | null>(null);
  const [payload, setPayload] = useState<WSPayload | null>(null);
  const [err, setErr] = useState("");
  const sel = frames.find((f) => f.seq === selSeq);

  const last = useRef(0);
  const refresh = useRefresh(async () => {
    const got = await api.getWSFrames(session.id, last.current);
    last.current = got.frames[got.frames.length - 1]?.seq ?? last.current;
    setFrames((old) => [...old.filter((f) => f.seq > got.session.dropped), ...got.frames]);
  }, active);
  useEffect(refresh, [refresh, session.frames, session.dropped]);

  const wanted = useRef<number | null>(null);
  const select = async (seq: number) => {
    wanted.current = seq;
    setSelSeq(seq);
    setErr("");
    try {
      const p = await api.getWSFrame(session.id, seq);
      if (wanted.current === seq) setPayload(p);
    } catch (e) {
      if (wanted.current === seq) setErr(errText(e));
    }
  };

  return (
    <div className="split-v">
      <div className="toolbar">
        <span className="mono grow cut" title={session.url}>
          {session.url}
        </span>
        {session.dropped > 0 && (
          <span className="pill warn" title="Kanca keeps the latest 5,000 frames of a connection">
            {plural(session.dropped, "older frame")} dropped
          </span>
        )}
        <span className={"pill " + (session.open ? "status-2" : "dim")}>
          {session.open ? "open" : "closed"}
        </span>
      </div>
      <VirtualTable
        columns={FRAMES}
        rows={frames}
        id={(f) => f.seq}
        selected={selSeq}
        onSelect={select}
        follow
      >
        No frames yet.
      </VirtualTable>
      {sel && (
        <div className="detail">
          <RawMessage
            title={`Frame ${sel.seq} — ${sel.opcode}, ${plural(sel.length, "byte")}${payload?.hex ? " (hex)" : ""}`}
            value={err || (payload?.text ?? "")}
            placeholder={payload ? "Empty." : "Loading…"}
            bare
          >
            {payload && payload.shown < sel.length && (
              <span className="err-text">only the first {payload.shown.toLocaleString("en")} bytes</span>
            )}
            <button onClick={() => setSelSeq(null)}>Close</button>
          </RawMessage>
        </div>
      )}
    </div>
  );
}
