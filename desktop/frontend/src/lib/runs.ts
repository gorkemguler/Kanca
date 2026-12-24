import { useEffect } from "react";
import { api, on } from "./api.ts";
import type { SiteScanDone, SiteScanProgress, SpiderDone, SpiderProgress } from "./api.ts";
import { createStore, useStore } from "./store.ts";

/**
 * followRuns keeps track of something that runs in the background, one at a
 * time: how far it is, then how it ended. subscribe is called once, when the
 * first view asks.
 */
export function followRuns<P extends { run: number }, D extends { run: number }>(
  subscribe: (progress: (p: P | null) => void, done: (d: D) => void) => void
) {
  const store = createStore<{ progress: P | null; done: D | null }>({ progress: null, done: null });
  let ended = 0;
  let following = false;
  const follow = () => {
    if (following) return;
    following = true;
    subscribe(
      (p) => {
        // How far it was can still arrive after its end.
        if (p && p.run > ended) store.set({ progress: p, done: null });
      },
      (d) => {
        ended = d.run;
        store.set({ progress: null, done: d });
      }
    );
  };
  return {
    store,
    follow,
    use() {
      useEffect(follow, []);
      return useStore(store);
    },
    /** dismiss forgets how the last one ended. */
    dismiss: () => store.set({ ...store.get(), done: null }),
  };
}

export const crawl = followRuns<SpiderProgress, SpiderDone>((progress, done) => {
  on("spider:progress", progress);
  on("spider:done", done);
  api.spiderStatus().then(progress, () => {});
});

export const siteScan = followRuns<SiteScanProgress, SiteScanDone>((progress, done) => {
  on("sitescan:progress", progress);
  on("sitescan:done", done);
  api.siteScanStatus().then(progress, () => {});
});
