import { useCallback, useEffect, useRef } from "react";

/**
 * useRefresh returns a function that loads data again. Only one load runs at a
 * time and the next one starts gapMs later at the earliest, however often it is
 * called: a busy page causes many events a second. While the view is hidden
 * nothing is loaded; it catches up once it is shown.
 */
export function useRefresh(load: () => Promise<void>, active: boolean, gapMs = 150): () => void {
  const state = useRef({ load, active, running: false, due: false });
  state.current.load = load;
  state.current.active = active;

  const refresh = useCallback(() => {
    const s = state.current;
    if (s.running || !s.active) {
      s.due = true;
      return;
    }
    s.running = true;
    s.due = false;
    s.load()
      .catch((e) => console.error(e))
      .finally(() =>
        setTimeout(() => {
          s.running = false;
          if (s.due) refresh();
        }, gapMs)
      );
  }, [gapMs]);

  useEffect(() => {
    if (active && state.current.due) refresh();
  }, [active, refresh]);

  return refresh;
}
