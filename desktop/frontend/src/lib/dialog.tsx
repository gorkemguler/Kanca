// Questions and messages inside the window. The browser's own alert, confirm and
// prompt can't be used: the web view of the macOS app shows nothing and answers
// "no" at once.
import { useEffect, useRef, useState } from "react";
import { createStore, useStore } from "./store";
import { errText } from "./text";

export interface Choice {
  id: string;
  label: string;
  danger?: boolean;
}

interface Request {
  id: number;
  title: string;
  message: string;
  /** asks for a line of text as well. */
  label?: string;
  /** the first one is what Enter does, unless it is dangerous. */
  choices: Choice[];
  cancel: boolean;
  resolve: (answer: { choice: string; text: string }) => void;
}

const requests = createStore<Request[]>([]);
const toasts = createStore<{ id: number; text: string; failed: boolean }[]>([]);
let lastId = 0;

function ask(r: Omit<Request, "id" | "resolve">): Promise<{ choice: string; text: string }> {
  return new Promise((resolve) =>
    requests.set([...requests.get(), { ...r, id: ++lastId, resolve }])
  );
}

/** choose returns the ID of the choice, or "" if the user cancelled. */
export async function choose(title: string, message: string, choices: Choice[]): Promise<string> {
  return (await ask({ title, message, choices, cancel: true })).choice;
}

export async function confirmAction(
  title: string,
  message: string,
  label: string,
  danger = false
): Promise<boolean> {
  return (await choose(title, message, [{ id: "ok", label, danger }])) === "ok";
}

/** askText returns what the user entered, or "" if they cancelled. */
export async function askText(title: string, label: string, action: string): Promise<string> {
  const choices = [{ id: "ok", label: action }];
  const answer = await ask({ title, message: "", label, choices, cancel: true });
  return answer.choice ? answer.text : "";
}

export async function showError(title: string, e: unknown): Promise<void> {
  await ask({ title, message: errText(e), choices: [{ id: "ok", label: "OK" }], cancel: false });
}

/** notify shows a message that goes away by itself. */
export function notify(text: string, failed = false) {
  const t = { id: ++lastId, text, failed };
  toasts.set([...toasts.get(), t]);
  setTimeout(() => toasts.set(toasts.get().filter((x) => x !== t)), failed ? 12000 : 6000);
}

/** Dialogs shows one question after the other, and the messages. */
export function Dialogs() {
  const current = useStore(requests)[0];
  const messages = useStore(toasts);
  return (
    <>
      {current && <Dialog key={current.id} request={current} />}
      <div className="toasts" role="status">
        {messages.map((m) => (
          <div key={m.id} className={"toast" + (m.failed ? " failed" : "")}>
            {m.text}
          </div>
        ))}
      </div>
    </>
  );
}

function Dialog({ request }: { request: Request }) {
  const { title, message, label, choices, cancel } = request;
  const ref = useRef<HTMLDialogElement>(null);
  const [text, setText] = useState("");
  const incomplete = label !== undefined && !text.trim();

  useEffect(() => {
    const d = ref.current;
    if (!d || d.open) return;
    d.showModal();
    d.querySelector<HTMLElement>("[data-focus]")?.focus();
  }, []);

  const answer = (choice: string) => {
    requests.set(requests.get().filter((r) => r !== request));
    request.resolve({ choice, text: text.trim() });
  };

  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        answer("");
      }}
    >
      <form
        className="col"
        onSubmit={(e) => {
          e.preventDefault();
          if (!incomplete) answer(choices[0].id);
        }}
      >
        <b>{title}</b>
        {message && <p>{message}</p>}
        {label !== undefined && (
          <label className="field">
            {label}
            <input data-focus value={text} onChange={(e) => setText(e.target.value)} />
          </label>
        )}
        <div className="row">
          {cancel && (
            <button
              type="button"
              data-focus={choices[0].danger && label === undefined ? true : undefined}
              onClick={() => answer("")}
            >
              Cancel
            </button>
          )}
          {choices
            .map((c, i) => (
              <button
                key={c.id}
                type={i === 0 ? "submit" : "button"}
                className={c.danger ? "danger" : i === 0 ? "primary" : ""}
                data-focus={i === 0 && !c.danger && label === undefined ? true : undefined}
                disabled={incomplete}
                onClick={i === 0 ? undefined : () => answer(c.id)}
              >
                {c.label}
              </button>
            ))
            .reverse()}
        </div>
      </form>
    </dialog>
  );
}
