import type { Entry } from "./api";

/**
 * mergeHistory brings a list, newest first, up to date. The rows with a changed
 * ID are replaced by their fresh version, or taken out if there is none because
 * they don't match the filter any more. Gone ones are taken out too.
 */
export function mergeHistory(
  rows: Entry[],
  changed: number[],
  fresh: Entry[],
  gone: ReadonlySet<number>
): Entry[] {
  const replaced = new Set(changed);
  const kept = rows.filter((r) => !replaced.has(r.id) && !gone.has(r.id));
  const add = fresh.filter((r) => !gone.has(r.id)).sort((a, b) => b.id - a.id);
  const out: Entry[] = [];
  let i = 0;
  for (const r of add) {
    while (i < kept.length && kept[i].id > r.id) out.push(kept[i++]);
    out.push(r);
  }
  return out.concat(kept.slice(i));
}
