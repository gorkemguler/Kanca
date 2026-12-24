/** errText is what to tell the user about something that was thrown. */
export function errText(e: unknown): string {
  return String((e as any)?.message ?? e);
}

export function plural(n: number, word: string): string {
  return `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;
}

/** splitMessage divides an HTTP message, shown as text, at its first blank line. */
export function splitMessage(text: string): { head: string; body: string } {
  const i = text.indexOf("\n\n");
  return i < 0 ? { head: text, body: "" } : { head: text.slice(0, i), body: text.slice(i + 2) };
}

/** headerOf returns the value of a header in the head of a message, or "". */
export function headerOf(head: string, name: string): string {
  const prefix = name.toLowerCase() + ":";
  const line = head.split("\n").find((l) => l.toLowerCase().startsWith(prefix));
  return line ? line.slice(prefix.length).trim() : "";
}

/** statusClass is the style for an HTTP status code. */
export function statusClass(code = 0): string {
  return code >= 200 && code < 600 ? `status-${Math.floor(code / 100)}` : "";
}
