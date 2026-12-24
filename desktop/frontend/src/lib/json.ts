/** looksLikeJSON is a quick check for whether prettyJSON is worth offering. */
export function looksLikeJSON(text: string): boolean {
  return /^\s*[[{]/.test(text);
}

/**
 * prettyJSON indents JSON, or returns null if text isn't. It only changes the
 * space between tokens: JSON.parse would round large numbers and drop repeated
 * keys, both of which matter when looking for bugs.
 */
export function prettyJSON(text: string): string | null {
  const s = text.trim();
  if (!looksLikeJSON(s)) return null;
  try {
    JSON.parse(s);
  } catch {
    return null;
  }
  const out: string[] = [];
  let depth = 0;
  const newline = () => out.push("\n" + "  ".repeat(depth));
  const token = /"(?:[^"\\]|\\.)*"|[^\s"{}[\],:]+|[{}[\],:]/g;
  let open = false; // just after an opening bracket
  for (let m = token.exec(s); m; m = token.exec(s)) {
    const t = m[0];
    if (t === "}" || t === "]") {
      depth--;
      if (!open) newline();
      out.push(t);
      open = false;
      continue;
    }
    if (open) newline();
    open = false;
    out.push(t);
    if (t === "{" || t === "[") {
      depth++;
      open = true;
    } else if (t === ",") {
      newline();
    } else if (t === ":") {
      out.push(" ");
    }
  }
  return out.join("");
}
