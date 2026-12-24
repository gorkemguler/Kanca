// The Repeater's tabs. They live outside of the view, so requests can be sent
// to them from elsewhere. The backend has them too: what it knows is what goes
// into a project file.
import { api, FlowView, RepeaterTab } from "./api";
import { createStore } from "./store";
import { errText } from "./text";

export interface Tab extends RepeaterTab {
  /** the exchange that is shown, and its number counted from 0. */
  flow: FlowView | null;
  index: number;
  sending: boolean;
  error: string;
}

export const repeater = createStore<{ tabs: Tab[]; active: number | null }>({
  tabs: [],
  active: null,
});

function find(id: number): Tab | undefined {
  return repeater.get().tabs.find((t) => t.id === id);
}

function patch(id: number, change: Partial<Tab>) {
  const s = repeater.get();
  repeater.set({ ...s, tabs: s.tabs.map((t) => (t.id === id ? { ...t, ...change } : t)) });
}

const opened = (t: RepeaterTab): Tab => ({
  ...t,
  flow: null,
  index: t.sent - 1,
  sending: false,
  error: "",
});

/** loadTabs takes over the tabs of the backend, such as those of a project. */
export async function loadTabs() {
  edited.clear();
  const tabs = (await api.repeaterTabs()).map(opened);
  repeater.set({ tabs, active: null });
  if (tabs.length > 0) activate(tabs[0].id);
}

export function openTab(t: RepeaterTab) {
  repeater.set({ tabs: [...repeater.get().tabs, opened(t)], active: t.id });
}

export function activate(id: number) {
  repeater.set({ ...repeater.get(), active: id });
  const t = find(id);
  if (t && !t.flow && t.sent > 0) void showExchange(id, t.sent - 1);
}

export function closeTab(id: number) {
  const { tabs, active } = repeater.get();
  const i = tabs.findIndex((t) => t.id === id);
  const left = tabs.filter((t) => t.id !== id);
  edited.delete(id);
  repeater.set({ tabs: left, active });
  if (active === id && left.length > 0) activate(left[Math.min(i, left.length - 1)].id);
  void api.repeaterClose(id);
}

const edited = new Set<number>();
let timer: ReturnType<typeof setTimeout> | undefined;

export function editTab(id: number, change: Partial<Pick<Tab, "scheme" | "host" | "raw">>) {
  patch(id, { ...change, error: "" });
  edited.add(id);
  clearTimeout(timer);
  timer = setTimeout(saveEdits, 500);
}

/** saveEdits tells the backend about edits right away. */
export async function saveEdits() {
  clearTimeout(timer);
  const ids = [...edited];
  edited.clear();
  for (const id of ids) {
    const t = find(id);
    if (!t) continue;
    try {
      await api.repeaterUpdate(id, t.scheme, t.host, t.raw);
    } catch (e) {
      patch(id, { error: errText(e) });
    }
  }
}

export async function send(id: number, fixLength: boolean) {
  const t = find(id);
  if (!t || t.sending) return;
  edited.delete(id);
  patch(id, { sending: true, error: "" });
  try {
    const r = await api.repeaterSend(id, t.scheme, t.host, t.raw, fixLength);
    patch(id, { flow: r.flow, sent: r.sent, index: r.sent - 1 });
    // Unless it was edited in the meantime, show the request as it was sent.
    if (find(id)?.raw === t.raw) patch(id, { raw: r.raw });
  } catch (e) {
    patch(id, { error: errText(e) });
  } finally {
    patch(id, { sending: false });
  }
}

export async function showExchange(id: number, index: number) {
  try {
    const flow = await api.repeaterExchange(id, index);
    patch(id, { flow, index, error: "" });
  } catch (e) {
    patch(id, { error: errText(e) });
  }
}
