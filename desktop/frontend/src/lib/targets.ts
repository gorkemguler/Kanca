import { api, hostOf, isNotTarget } from "./api";
import { confirmAction } from "./dialog";

/**
 * onTarget does something that Kanca only does to targets. If host isn't one,
 * the user can make it one first. It returns whether it was done.
 */
export async function onTarget(
  host: string,
  verb: "scan" | "crawl",
  run: () => Promise<void>
): Promise<boolean> {
  try {
    await run();
    return true;
  } catch (e) {
    if (!host || !isNotTarget(e)) throw e;
  }
  const name = hostOf(host);
  const yes = await confirmAction(
    `Add ${name} to your targets?`,
    `Kanca only ${verb}s targets, and ${name} isn't one yet. Only add sites you're allowed to test.`,
    `Add and ${verb}`
  );
  if (!yes) return false;
  await api.addTarget(name);
  await run();
  return true;
}
