// Typed wrappers over the Wails-injected backend bindings and event bus.
//
// Wails exposes bound Go methods at window.go.main.App.<Method> and an event
// API at window.runtime. We call those directly (rather than the generated
// bindings) so the frontend type-checks before the first `wails generate`.

export interface ProxyStatus {
  running: boolean;
  addr: string;
}

export interface TrustStatus {
  supported: boolean;
  trusted: boolean;
}

export interface Entry {
  id: number;
  method: string;
  scheme: string;
  host: string;
  path: string;
  statusCode: number;
  length: number;
  mime: string;
  durationMs: number;
  comment?: string;
  highlight?: string;
  error?: string;
  /** the response hasn't arrived completely yet. */
  inProgress?: boolean;
}

export interface HistoryFilter {
  text: string;
  searchBodies: boolean;
  methods: string[];
  hideStatus: number[];
  onlyTargets: boolean;
}

/** Requests that match a filter, newest first. */
export interface HistoryPage {
  entries: Entry[];
  /** all captured requests, whether they match or not. */
  total: number;
  /** those dropped to make room for newer ones. */
  evicted: number;
}

/** IDs of the requests that are new or have changed, and of those dropped. */
export interface HistoryChange {
  changed: number[];
  dropped: number[];
}

export interface SessionInfo {
  requests: number;
  /** requests captured since the session was last saved. */
  unsaved: number;
}

export interface FlowView {
  id: number;
  scheme: string;
  method: string;
  host: string;
  path: string;
  url: string;
  statusCode: number;
  durationMs: number;
  error?: string;
  reqHeaders: Record<string, string>;
  respHeaders: Record<string, string>;
  /** text to edit and send again; a blank line ends the headers. */
  requestRaw: string;
  /** text to read only. */
  responseRaw: string;
  respLength: number;
  mime: string;
  respEncoding?: string;
  inProgress?: boolean;
  /** only the beginning of a very large body was kept. */
  reqTruncated?: boolean;
  respTruncated?: boolean;
  /** the user's note and colour, or the mark of the tool that sent it. */
  comment?: string;
  highlight?: string;
}

export interface InterceptOptions {
  enabled: boolean;
  responses: boolean;
  onlyTargets: boolean;
}

/** A message that waits for a decision. */
export interface HeldItem {
  id: number;
  direction: "request" | "response";
  method: string;
  host: string;
  url: string;
  length: number;
}

export interface HeldView extends HeldItem {
  raw: string;
}

export interface InterceptState extends InterceptOptions {
  /** first come first. */
  held: HeldItem[];
}

export interface RepeaterTab {
  id: number;
  name: string;
  scheme: string;
  host: string;
  raw: string;
  /** how many exchanges repeaterExchange can return. */
  sent: number;
}

export interface RepeaterResult {
  flow: FlowView;
  /** the request as it was sent, with the length corrected. */
  raw: string;
  sent: number;
}

export type AttackType =
  | "sniper"
  | "battering_ram"
  | "pitchfork"
  | "cluster_bomb";

export type Processor =
  | "url"
  | "base64"
  | "lower"
  | "upper"
  | "md5"
  | "sha1"
  | "sha256";

export interface NumberRange {
  from: number;
  to: number;
  step: number;
  pad: number;
}

export interface PayloadSpec {
  list: string[];
  numbers?: NumberRange | null;
  processors?: Processor[];
}

export interface IntruderConfig {
  type: AttackType;
  scheme: string;
  host: string;
  template: string;
  marker: string;
  payloads: string[][];
  specs?: PayloadSpec[];
  grepMatch: string;
  extractGrep: string;
  threads: number;
  delayMs: number;
  /** leave Content-Length alone instead of matching it to the body. */
  keepLength: boolean;
}

export interface IntruderPreview {
  positions: number;
  requests: number;
  /** true when the combination space exceeded the server cap and was cut. */
  capped: boolean;
}

export interface JwtToken {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** Decoded JSON exactly as it appeared in the token; use these for editing
   *  and re-signing so 64-bit numbers (sub, exp, nonces) stay exact in JS. */
  headerJson: string;
  payloadJson: string;
  alg: string;
  unsigned: boolean;
}

/** hosts are the targets (the only hosts Kanca scans); enabled also limits
 * recording to them. */
export interface ScopeConfig {
  enabled: boolean;
  hosts: string[];
}

export interface SiteScanPlan {
  host: string;
  safe: number;
  unsafe: number;
  /** requests left out as others differ from them only in an ID in the path. */
  alike: number;
}

export interface SiteScanProgress {
  /** counts crawls and site scans. */
  run: number;
  host: string;
  done: number;
  total: number;
  current: string;
  found: number;
}

export interface SiteScanDone {
  run: number;
  host: string;
  scanned: number;
  found: number;
  stopped: boolean;
  errors: number;
  errorSample?: string;
}

export interface SiteScanOptions {
  includeUnsafe: boolean;
  includeDelete: boolean;
  aggressive: boolean;
  /** run the ActiveScan++ checks, which also probe requests without parameters. */
  plus: boolean;
  skipQuery: boolean;
  skipBody: boolean;
  skipJson: boolean;
  /** afterwards, plant markers and reload captured pages to find stored XSS. */
  storedXss: boolean;
}

export type RulePhase = "request" | "response";
export type RulePart = "first_line" | "headers" | "body";

export interface Rule {
  id: number;
  name: string;
  enabled: boolean;
  phase: RulePhase;
  part: RulePart;
  match: string;
  replace: string;
  host?: string;
}

export type Severity = "info" | "low" | "medium" | "high";

export type FindingStatus = "new" | "confirmed" | "resolved" | "false-positive";

export interface Finding {
  id: number;
  severity: Severity;
  title: string;
  detail: string;
  host: string;
  url: string;
  flowId: number;
  /** "ai" when an AI assistant reported it over MCP. */
  source?: string;
  /** triage state; absent means "new". */
  status?: FindingStatus;
}

export interface SpiderProgress {
  run: number;
  host: string;
  fetched: number;
  queued: number;
  max: number;
  current: string;
}

export interface SpiderDone {
  run: number;
  host: string;
  fetched: number;
  /** pages found that weren't captured before, and those not visited yet. */
  pages: number;
  left: number;
  errors: number;
  stopped: boolean;
  /** the request cap ran out with pages still to visit. */
  capped: boolean;
  max: number;
  /** links left alone because they look like they log out or change something. */
  skipped: string[] | null;
}

/** message is empty when the scan ran to its end. */
export interface ActiveScanDone {
  flowId: number;
  message: string;
}

export interface MobileSetup {
  /** the proxy listens on every interface, so phones on the network can use it. */
  allowed: boolean;
  running: boolean;
  /** host:port values for the phone's proxy setting, most likely first. */
  addrs: string[] | null;
  /** opens Kanca's setup page from the phone; qr is an SVG QR code of it. */
  url?: string;
  qr?: string;
}

export interface Wordlist {
  name: string;
  count: number;
  /** built-ins ship with Kanca and can't be deleted. */
  builtIn: boolean;
}

export type MCPLevel = "read" | "readwrite";

export interface MCPActivity {
  at: string;
  tool: string;
  action: string;
  result: string;
  error?: boolean;
}

export interface MCPStatus {
  enabled: boolean;
  running: boolean;
  level: MCPLevel;
  mask: boolean;
  allowDelete: boolean;
  url: string;
  error?: string;
  sent: number;
  budget: number;
  claudeCode: string;
  claudeDesktop: string;
  claudeDesktopPath: string;
  opencodeRemote?: string;
  opencodeLocal?: string;
  opencodeExport?: string;
  opencodeExportWin?: string;
}

export interface IntruderResult {
  index: number;
  payloads: string[];
  statusCode: number;
  length: number;
  durationMs: number;
  matched: boolean;
  extracted?: string;
  error?: string;
}

/** run is the number startIntruder was given. */
export interface IntruderResults {
  run: number;
  results: IntruderResult[];
}

export interface IntruderDone {
  run: number;
  sent: number;
  stopped: boolean;
}

export interface WSSession {
  id: number;
  host: string;
  url: string;
  open: boolean;
  openedAt: string;
  closedAt?: string;
  /** all frames so far, including the dropped ones that aren't kept any more. */
  frames: number;
  dropped: number;
}

export interface WSFrameView {
  /** numbers the frames of a connection from 1. */
  seq: number;
  direction: "client->server" | "server->client";
  opcode: string;
  final: boolean;
  masked: boolean;
  length: number;
  /** the beginning of the payload, on one line. */
  preview: string;
  at: string;
}

export interface WSFrames {
  session: WSSession;
  frames: WSFrameView[];
}

export interface WSPayload {
  /** the payload as text, or as a hex dump. */
  text: string;
  hex: boolean;
  /** how many bytes of the payload text covers. */
  shown: number;
}

export interface DiffLine {
  op: "equal" | "insert" | "delete";
  text: string;
  aLine: number;
  bLine: number;
}

export interface DiffResult {
  lines: DiffLine[];
  stats: { added: number; removed: number };
}

export interface SiteMapNode {
  name: string;
  /** of a host, at the root. */
  scheme?: string;
  path: string;
  url?: string;
  method?: string;
  statusCode?: number;
  flowId?: number;
  count: number;
  children?: SiteMapNode[] | null;
}

// The shape Wails injects on window. Only the members we use are declared.
interface WailsBackend {
  GetStatus(): Promise<ProxyStatus>;
  StartProxy(addr: string): Promise<ProxyStatus>;
  StopProxy(): Promise<void>;
  GetRootCAPEM(): Promise<string>;
  ExportRootCA(): Promise<string>;
  GetTrustStatus(): Promise<TrustStatus>;
  InstallCA(): Promise<TrustStatus>;
  RemoveCA(): Promise<TrustStatus>;
  OpenBrowser(): Promise<string>;
  ExportExtension(): Promise<string>;
  GetScope(): Promise<ScopeConfig>;
  SetScope(cfg: ScopeConfig): Promise<void>;
  AddTarget(host: string): Promise<ScopeConfig>;
  GetPassthrough(): Promise<string[]>;
  SetPassthrough(hosts: string[]): Promise<string[]>;
  PlanSiteScan(host: string, opts: SiteScanOptions): Promise<SiteScanPlan>;
  ScanSite(host: string, opts: SiteScanOptions): Promise<void>;
  StopSiteScan(): Promise<void>;
  SiteScanStatus(): Promise<SiteScanProgress | null>;
  GetSession(): Promise<SessionInfo>;
  ListHistory(filter: HistoryFilter): Promise<HistoryPage>;
  HistoryEntries(ids: number[], filter: HistoryFilter): Promise<HistoryPage>;
  ClearHistory(): Promise<void>;
  AnnotateFlow(id: number, comment: string, highlight: string): Promise<void>;
  GetFlow(id: number): Promise<FlowView>;
  GetRules(): Promise<Rule[]>;
  SetRules(rules: Rule[]): Promise<void>;
  GetFindings(): Promise<Finding[]>;
  SetFindingStatus(ids: number[], status: FindingStatus): Promise<void>;
  ClearFindings(): Promise<void>;
  ActiveScan(flowId: number, aggressive: boolean, plus: boolean): Promise<void>;
  StopActiveScan(flowId: number): Promise<void>;
  StartSpider(host: string): Promise<void>;
  StopSpider(): Promise<void>;
  SpiderStatus(): Promise<SpiderProgress | null>;
  GetMobileSetup(): Promise<MobileSetup>;
  SetMobileAccess(allow: boolean): Promise<ProxyStatus>;
  ListWordlists(): Promise<Wordlist[]>;
  GetWordlist(name: string): Promise<string[]>;
  SaveWordlist(name: string, lines: string[]): Promise<Wordlist[]>;
  DeleteWordlist(name: string): Promise<Wordlist[]>;
  ExportHAR(): Promise<string>;
  SaveProject(): Promise<string>;
  LoadProject(): Promise<string>;
  ImportHAR(): Promise<number>;
  GetWSSessions(): Promise<WSSession[]>;
  GetWSFrames(id: number, after: number): Promise<WSFrames>;
  GetWSFrame(id: number, seq: number): Promise<WSPayload>;
  ClearWSSessions(): Promise<void>;
  GetSiteMap(): Promise<SiteMapNode[]>;
  DiffText(before: string, after: string): Promise<DiffResult>;
  GetIntercept(): Promise<InterceptState>;
  SetIntercept(opts: InterceptOptions): Promise<InterceptState>;
  GetHeld(id: number): Promise<HeldView>;
  ForwardHeld(id: number, raw: string): Promise<void>;
  DropHeld(id: number): Promise<void>;
  ForwardAll(): Promise<void>;
  RepeaterTabs(): Promise<RepeaterTab[]>;
  RepeaterFromFlow(id: number): Promise<RepeaterTab>;
  RepeaterNewTab(scheme: string, host: string, raw: string): Promise<RepeaterTab>;
  RepeaterUpdate(id: number, scheme: string, host: string, raw: string): Promise<void>;
  RepeaterSend(
    id: number,
    scheme: string,
    host: string,
    raw: string,
    fixLength: boolean
  ): Promise<RepeaterResult>;
  RepeaterCancel(id: number): Promise<void>;
  RepeaterExchange(id: number, index: number): Promise<FlowView>;
  RepeaterClose(id: number): Promise<void>;
  PreviewIntruder(cfg: IntruderConfig): Promise<IntruderPreview>;
  StartIntruder(run: number, cfg: IntruderConfig): Promise<void>;
  IntruderExchange(run: number, index: number): Promise<FlowView>;
  PauseIntruder(paused: boolean): Promise<void>;
  StopIntruder(): Promise<void>;
  DecodeJWT(token: string): Promise<JwtToken>;
  SignJWT(
    header: string,
    payload: string,
    alg: string,
    secret: string
  ): Promise<string>;
  VerifyJWT(token: string, secret: string): Promise<boolean>;
  GetMCPStatus(): Promise<MCPStatus>;
  SetMCPSettings(
    enabled: boolean,
    level: MCPLevel,
    mask: boolean,
    allowDelete: boolean
  ): Promise<MCPStatus>;
  RegenerateMCPToken(): Promise<MCPStatus>;
  GetMCPActivity(): Promise<MCPActivity[]>;
  AddToClaudeDesktop(): Promise<string>;
}

interface WailsRuntime {
  EventsOn(event: string, cb: (...data: any[]) => void): () => void;
  EventsOff(event: string): void;
}

declare global {
  interface Window {
    go?: { main?: { App?: WailsBackend } };
    runtime?: WailsRuntime;
  }
}

function backend(): WailsBackend {
  const b = window.go?.main?.App;
  if (!b) {
    throw new Error(
      "Wails backend not available. Run this UI through `wails dev` or a `wails build` binary."
    );
  }
  return b;
}

/** Go writes an empty list as null. */
function withEntries(page: HistoryPage): HistoryPage {
  return { ...page, entries: page.entries ?? [] };
}

export const api = {
  getStatus: () => backend().GetStatus(),
  startProxy: (addr: string) => backend().StartProxy(addr),
  stopProxy: () => backend().StopProxy(),
  getRootCA: () => backend().GetRootCAPEM(),
  exportRootCA: () => backend().ExportRootCA(),
  getTrustStatus: () => backend().GetTrustStatus(),
  installCA: () => backend().InstallCA(),
  removeCA: () => backend().RemoveCA(),
  openBrowser: () => backend().OpenBrowser(),
  exportExtension: () => backend().ExportExtension(),
  getScope: () => backend().GetScope(),
  setScope: (cfg: ScopeConfig) => backend().SetScope(cfg),
  addTarget: (host: string) => backend().AddTarget(host),
  getPassthrough: () => backend().GetPassthrough(),
  setPassthrough: (hosts: string[]) => backend().SetPassthrough(hosts),
  planSiteScan: (host: string, opts: SiteScanOptions) =>
    backend().PlanSiteScan(host, opts),
  scanSite: (host: string, opts: SiteScanOptions) =>
    backend().ScanSite(host, opts),
  stopSiteScan: () => backend().StopSiteScan(),
  siteScanStatus: () => backend().SiteScanStatus(),
  getSession: () => backend().GetSession(),
  listHistory: (filter: HistoryFilter) => backend().ListHistory(filter).then(withEntries),
  historyEntries: (ids: number[], filter: HistoryFilter) =>
    backend().HistoryEntries(ids, filter).then(withEntries),
  clearHistory: () => backend().ClearHistory(),
  annotateFlow: (id: number, comment: string, highlight: string) =>
    backend().AnnotateFlow(id, comment, highlight),
  getFlow: (id: number) => backend().GetFlow(id),
  getRules: () => backend().GetRules(),
  setRules: (rules: Rule[]) => backend().SetRules(rules),
  getFindings: () => backend().GetFindings(),
  setFindingStatus: (ids: number[], status: FindingStatus) =>
    backend().SetFindingStatus(ids, status),
  clearFindings: () => backend().ClearFindings(),
  activeScan: (flowId: number, aggressive: boolean, plus: boolean) =>
    backend().ActiveScan(flowId, aggressive, plus),
  stopActiveScan: (flowId: number) => backend().StopActiveScan(flowId),
  startSpider: (host: string) => backend().StartSpider(host),
  stopSpider: () => backend().StopSpider(),
  spiderStatus: () => backend().SpiderStatus(),
  getMobileSetup: () => backend().GetMobileSetup(),
  setMobileAccess: (allow: boolean) => backend().SetMobileAccess(allow),
  listWordlists: () => backend().ListWordlists(),
  getWordlist: (name: string) => backend().GetWordlist(name),
  saveWordlist: (name: string, lines: string[]) =>
    backend().SaveWordlist(name, lines),
  deleteWordlist: (name: string) => backend().DeleteWordlist(name),
  // These ask for a file and return its path, or "" if the user cancelled.
  exportHAR: () => backend().ExportHAR(),
  saveProject: () => backend().SaveProject(),
  loadProject: () => backend().LoadProject(),
  /** returns the number of requests, 0 if the user cancelled. */
  importHAR: () => backend().ImportHAR(),
  getWSSessions: () => backend().GetWSSessions(),
  getWSFrames: (id: number, after: number) => backend().GetWSFrames(id, after),
  getWSFrame: (id: number, seq: number) => backend().GetWSFrame(id, seq),
  clearWSSessions: () => backend().ClearWSSessions(),
  getSiteMap: () => backend().GetSiteMap(),
  diffText: (before: string, after: string) => backend().DiffText(before, after),
  getIntercept: () => backend().GetIntercept(),
  setIntercept: (opts: InterceptOptions) => backend().SetIntercept(opts),
  getHeld: (id: number) => backend().GetHeld(id),
  forwardHeld: (id: number, raw: string) => backend().ForwardHeld(id, raw),
  dropHeld: (id: number) => backend().DropHeld(id),
  forwardAll: () => backend().ForwardAll(),
  repeaterTabs: () => backend().RepeaterTabs(),
  repeaterFromFlow: (id: number) => backend().RepeaterFromFlow(id),
  repeaterNewTab: (scheme: string, host: string, raw: string) =>
    backend().RepeaterNewTab(scheme, host, raw),
  repeaterUpdate: (id: number, scheme: string, host: string, raw: string) =>
    backend().RepeaterUpdate(id, scheme, host, raw),
  repeaterSend: (id: number, scheme: string, host: string, raw: string, fixLength: boolean) =>
    backend().RepeaterSend(id, scheme, host, raw, fixLength),
  repeaterCancel: (id: number) => backend().RepeaterCancel(id),
  repeaterExchange: (id: number, index: number) => backend().RepeaterExchange(id, index),
  repeaterClose: (id: number) => backend().RepeaterClose(id),
  previewIntruder: (cfg: IntruderConfig) => backend().PreviewIntruder(cfg),
  startIntruder: (run: number, cfg: IntruderConfig) => backend().StartIntruder(run, cfg),
  intruderExchange: (run: number, index: number) => backend().IntruderExchange(run, index),
  pauseIntruder: (paused: boolean) => backend().PauseIntruder(paused),
  stopIntruder: () => backend().StopIntruder(),
  decodeJWT: (token: string) => backend().DecodeJWT(token),
  signJWT: (header: string, payload: string, alg: string, secret: string) =>
    backend().SignJWT(header, payload, alg, secret),
  verifyJWT: (token: string, secret: string) => backend().VerifyJWT(token, secret),
  getMCPStatus: () => backend().GetMCPStatus(),
  setMCPSettings: (
    enabled: boolean,
    level: MCPLevel,
    mask: boolean,
    allowDelete: boolean
  ) => backend().SetMCPSettings(enabled, level, mask, allowDelete),
  regenerateMCPToken: () => backend().RegenerateMCPToken(),
  getMCPActivity: () => backend().GetMCPActivity(),
  addToClaudeDesktop: () => backend().AddToClaudeDesktop(),
};

/** The events the backend sends, and what they carry. */
export interface Events {
  "proxy:status": ProxyStatus;
  "trust:status": TrustStatus;
  "scope:changed": ScopeConfig;
  "passthrough:changed": string[];
  "history:changed": HistoryChange;
  /** the history was cleared, replaced or imported to: load all of it again. */
  "history:reset": null;
  "project:loaded": null;
  "intercept:changed": null;
  "scanner:findings": Finding[];
  "activescan:done": ActiveScanDone;
  "sitescan:progress": SiteScanProgress;
  "sitescan:done": SiteScanDone;
  "spider:progress": SpiderProgress;
  "spider:done": SpiderDone;
  "intruder:results": IntruderResults;
  "intruder:done": IntruderDone;
  "ws:changed": number[];
  "mcp:activity": MCPActivity;
}

/** on subscribes to a backend event and returns an unsubscribe fn. */
export function on<E extends keyof Events>(event: E, cb: (data: Events[E]) => void): () => void {
  if (!window.runtime) return () => {};
  return window.runtime.EventsOn(event, cb);
}

/** isNotTarget reports whether an error says a host must be added as a target. */
export function isNotTarget(e: unknown): boolean {
  return String((e as any)?.message ?? e).includes("not one of your targets");
}

/** copyText copies to the clipboard, falling back to a hidden textarea when
 *  the async clipboard API is unavailable (e.g. insecure context). It
 *  returns false instead of throwing when everything fails. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}
export function hostOf(authority: string): string {
  const m = authority.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (m) return m[1];
  const i = authority.lastIndexOf(":");
  return i > 0 && authority.indexOf(":") === i ? authority.slice(0, i) : authority;
}

/** matchesTarget mirrors Kanca's target rules: exact host, parent domain
 * ("example.com" covers "api.example.com"), or "*.example.com" for subdomains.
 * A name without a dot covers only itself. */
export function matchesTarget(host: string, targets: string[]): boolean {
  const h = host.toLowerCase();
  return targets.some((t) =>
    t.startsWith("*.")
      ? h.endsWith(t.slice(1))
      : h === t || (t.includes(".") && h.endsWith("." + t))
  );
}
