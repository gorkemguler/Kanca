import { KeyboardEvent, PointerEvent, useLayoutEffect, useRef } from "react";
import { useRemembered } from "../lib/remember";

/** keep leaves both panes wide enough to be found again. */
const keep = (percent: number) => Math.min(85, Math.max(15, percent));

/** Divider is the line between two panes side by side. Dragging it gives one of
 *  them more room, which is remembered by name; a double click undoes that. */
export default function Divider({ name }: { name: string }) {
  // How much of the width the left pane gets in percent, 0 for its usual size.
  const [share, setShare] = useRemembered("kanca.split." + name, 0);
  const line = useRef<HTMLDivElement>(null);
  const usual = useRef<string | null>(null);
  const dragged = useRef(0);

  const left = () => line.current!.previousElementSibling as HTMLElement;
  const percent = (width: number) => keep((width / line.current!.parentElement!.clientWidth) * 100);
  const show = (share: number) => {
    usual.current ??= left().style.flex;
    left().style.flex = share ? `0 0 ${share}%` : usual.current;
  };
  useLayoutEffect(() => show(share), [share]);

  const onPointerMove = (e: PointerEvent) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
    dragged.current = percent(e.clientX - left().getBoundingClientRect().left);
    show(dragged.current); // the view isn't drawn anew for every step
  };
  const onRelease = () => {
    if (dragged.current) setShare(dragged.current);
    dragged.current = 0;
  };
  const onKeyDown = (e: KeyboardEvent) => {
    const step = { ArrowLeft: -20, ArrowRight: 20 }[e.key];
    if (!step) return;
    e.preventDefault();
    setShare(percent(left().offsetWidth + step));
  };
  return (
    <div
      className="divider drag"
      ref={line}
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize the panes"
      aria-valuenow={share ? Math.round(share) : undefined}
      title="Drag to resize, double-click to reset"
      tabIndex={0}
      onPointerDown={(e) => e.button === 0 && e.currentTarget.setPointerCapture(e.pointerId)}
      onPointerMove={onPointerMove}
      onLostPointerCapture={onRelease}
      onMouseDown={(e) => e.preventDefault()} // it would select text
      onDoubleClick={() => setShare(0)}
      onKeyDown={onKeyDown}
    />
  );
}
