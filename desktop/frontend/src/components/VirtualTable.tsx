import { KeyboardEvent, ReactNode, useLayoutEffect, useMemo, useRef, useState } from "react";
import { sortRows, visibleRows } from "../lib/rows";

export interface Column<T> {
  key: string;
  title: string;
  /** in pixels; the columns without one share the rest, by grow. */
  width?: number;
  grow?: number;
  cell: (row: T) => ReactNode;
  className?: (row: T) => string;
  tip?: (row: T) => string | undefined;
  /** what to sort by; a column without it can't be sorted. */
  sort?: (row: T) => number | string;
}

interface Props<T> {
  columns: Column<T>[];
  rows: T[];
  id: (row: T) => number;
  selected: number | null;
  onSelect: (id: number) => void;
  /** rows are added at the end, which stays in view if it is. */
  follow?: boolean;
  /** shown if there are no rows. */
  children: ReactNode;
}

const ROW = 25; // the height of a row, as in styles.css

/** VirtualTable shows a list of any length: only the rows in view exist. */
export default function VirtualTable<T>({
  columns,
  rows,
  id,
  selected,
  onSelect,
  follow,
  children,
}: Props<T>) {
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 0, width: 0 });
  const [sort, setSort] = useState<{ key: string; down: boolean } | null>(null);
  const list = useMemo(() => {
    const by = columns.find((c) => c.key === sort?.key)?.sort;
    return by ? sortRows(rows, by, sort!.down) : rows;
    // The columns only change in how they look.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, sort]);
  const current = useRef(list);
  current.current = list;

  // What stays where it is while rows come and go: the end of the list, or the
  // first row in view, unless that is the top.
  const atEnd = useRef(true);
  const anchor = useRef<{ id: number; offset: number } | null>(null);

  const settle = () => {
    const el = box.current;
    if (!el || el.clientHeight === 0) return; // hidden
    const a = anchor.current;
    if (follow && atEnd.current) {
      el.scrollTop = el.scrollHeight;
    } else if (a) {
      const i = current.current.findIndex((r) => id(r) === a.id);
      if (i >= 0) el.scrollTop = i * ROW + a.offset;
    }
    setView({ top: el.scrollTop, height: el.clientHeight, width: el.clientWidth });
  };
  useLayoutEffect(settle, [list]);
  useLayoutEffect(() => {
    const watch = new ResizeObserver(settle);
    watch.observe(box.current!);
    return () => watch.disconnect();
    // settle only uses what doesn't change, and refs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const onScroll = () => {
    const el = box.current!;
    const top = Math.max(0, el.scrollTop);
    const first = current.current[Math.floor(top / ROW)];
    atEnd.current = top + el.clientHeight > el.scrollHeight - ROW;
    anchor.current = top > 0 && first ? { id: id(first), offset: top % ROW } : null;
    setView({ top, height: el.clientHeight, width: el.clientWidth });
  };

  const sortBy = (key: string) => {
    // Up, down, and back to the order the rows came in.
    setSort((s) => (s?.key !== key ? { key, down: false } : s.down ? null : { key, down: true }));
    anchor.current = null;
    box.current!.scrollTop = 0;
  };

  // Whatever is selected, here or elsewhere, comes into view.
  useLayoutEffect(() => {
    const el = box.current!;
    const i = current.current.findIndex((r) => id(r) === selected);
    if (i < 0 || el.clientHeight === 0) return;
    const head = el.querySelector("thead")!.offsetHeight;
    const lowest = (i + 1) * ROW + head - el.clientHeight;
    const top = Math.min(i * ROW, Math.max(el.scrollTop, lowest));
    if (top !== el.scrollTop) el.scrollTop = top;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  const onKeyDown = (e: KeyboardEvent) => {
    if (list.length === 0 || e.metaKey || e.ctrlKey || e.altKey) return;
    const page = Math.max(1, Math.floor(box.current!.clientHeight / ROW) - 2);
    const at = list.findIndex((r) => id(r) === selected);
    const to = {
      ArrowDown: at + 1,
      ArrowUp: at < 0 ? 0 : at - 1,
      PageDown: at + page,
      PageUp: at - page,
      Home: 0,
      End: list.length - 1,
    }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    onSelect(id(list[Math.max(0, Math.min(list.length - 1, to))]));
  };

  const { start, end } = visibleRows(view.top, view.height, ROW, list.length);
  const gap = (n: number) =>
    n > 0 && (
      <tr aria-hidden="true" className="gap">
        <td colSpan={columns.length} style={{ height: n * ROW }} />
      </tr>
    );
  const sum = (of: (c: Column<T>) => number) => columns.reduce((n, c) => n + of(c), 0);
  const minWidth = sum((c) => c.width ?? 100);
  const rest = Math.max(view.width, minWidth) - sum((c) => c.width ?? 0);
  const shares = sum((c) => (c.width ? 0 : (c.grow ?? 1)));
  return (
    <div className="pane vtable" ref={box} tabIndex={0} onScroll={onScroll} onKeyDown={onKeyDown}>
      <table style={{ minWidth }} aria-rowcount={list.length}>
        <colgroup>
          {columns.map((c) => (
            <col key={c.key} style={{ width: c.width ?? (rest * (c.grow ?? 1)) / shares }} />
          ))}
        </colgroup>
        <thead>
          <tr>
            {columns.map((c) => {
              const down = sort?.key === c.key ? sort.down : undefined;
              const dir = down === undefined ? undefined : down ? "descending" : "ascending";
              return (
                <th key={c.key} aria-sort={dir}>
                  {c.sort ? (
                    <button tabIndex={-1} title={`Sort by ${c.title}`} onClick={() => sortBy(c.key)}>
                      {c.title}
                      {dir && (down ? " ▼" : " ▲")}
                    </button>
                  ) : (
                    c.title
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {gap(start)}
          {list.slice(start, end).map((r) => (
            <tr
              key={id(r)}
              className={id(r) === selected ? "sel" : undefined}
              aria-selected={id(r) === selected}
              onClick={() => onSelect(id(r))}
            >
              {columns.map((c) => (
                <td key={c.key} className={c.className?.(r)} title={c.tip?.(r)}>
                  {c.cell(r)}
                </td>
              ))}
            </tr>
          ))}
          {gap(list.length - end)}
        </tbody>
      </table>
      {list.length === 0 && <div className="empty">{children}</div>}
    </div>
  );
}
