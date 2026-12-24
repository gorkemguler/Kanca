import { api, InterceptOptions, InterceptState } from "./api";
import { createStore } from "./store";

/** What is held for editing, and whether anything will be. */
export const intercept = createStore<InterceptState>({
  enabled: false,
  responses: false,
  onlyTargets: false,
  held: [],
});

export async function loadIntercept() {
  intercept.set(await api.getIntercept());
}

export async function changeIntercept(change: Partial<InterceptOptions>) {
  const { enabled, responses, onlyTargets } = intercept.get();
  intercept.set(await api.setIntercept({ enabled, responses, onlyTargets, ...change }));
}
