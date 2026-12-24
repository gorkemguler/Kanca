import { createStore, Store, useStore } from "./store";

const stores = new Map<string, Store<boolean>>();

function remembered(key: string, initial: boolean): Store<boolean> {
  let store = stores.get(key);
  if (!store) {
    let value = initial;
    try {
      const saved = localStorage.getItem(key);
      if (saved !== null) value = saved === "true" || saved === "1";
    } catch {
      /* storage unavailable */
    }
    store = createStore(value);
    stores.set(key, store);
  }
  return store;
}

/** useRemembered is useState for a preference that outlasts the app. All that use
 *  the same key share it. */
export function useRemembered(key: string, initial: boolean): [boolean, (value: boolean) => void] {
  const store = remembered(key, initial);
  const set = (value: boolean) => {
    store.set(value);
    try {
      localStorage.setItem(key, String(value));
    } catch {
      /* storage unavailable: it lasts until the app closes */
    }
  };
  return [useStore(store), set];
}
