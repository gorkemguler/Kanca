/** visibleRows is the part of a long list that has to exist: what is in view and
 *  some more on either side, so scrolling doesn't show gaps. */
export function visibleRows(
  scrollTop: number,
  height: number,
  rowHeight: number,
  count: number,
  extra = 10
): { start: number; end: number } {
  const first = Math.floor(Math.max(0, scrollTop) / rowHeight);
  const end = Math.min(count, first + Math.ceil(height / rowHeight) + 1 + extra);
  return { start: Math.max(0, Math.min(first - extra, end - 1)), end };
}

/** sortRows returns a sorted copy. Rows that are equal keep their order. */
export function sortRows<T>(rows: T[], by: (row: T) => number | string, down: boolean): T[] {
  const sign = down ? -1 : 1;
  return rows
    .map((row) => ({ row, key: by(row) }))
    .sort((a, b) => (a.key < b.key ? -sign : a.key > b.key ? sign : 0))
    .map((x) => x.row);
}
