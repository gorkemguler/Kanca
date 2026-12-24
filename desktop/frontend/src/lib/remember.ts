import { createStore, Store, useStore } from "./store";

type Value = boolean | number;
type Kind<T> = T extends boolean ? boolean : number;

const stores = new Map<string, Store<Value>>();

function parse(saved: string, initial: Value): Value {
  return typeof initial === "number" ? Number(saved) || initial : saved === "true" || saved === "1";
}

function remembered(key: string, initial: Value): Store<Value> {
  let store = stores.get(key);
  if (!store) {
    let value = initial;
    try {
      const saved = localStorage.getItem(key);
      if (saved !== null) value = parse(saved, initial);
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
export function useRemembered<T extends Value>(
  key: string,
  initial: T
): [Kind<T>, (value: Kind<T>) => void] {
  const store = remembered(key, initial) as unknown as Store<Kind<T>>;
  const set = (value: Kind<T>) => {
    store.set(value);
    try {
      localStorage.setItem(key, String(value));
    } catch {
      /* storage unavailable: it lasts until the app closes */
    }
  };
  return [useStore(store), set];
}
