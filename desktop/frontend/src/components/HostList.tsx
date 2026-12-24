import { ReactNode, useState } from "react";

interface Props {
  hosts: string[];
  /** shown while the list is empty. */
  children: ReactNode;
  placeholder: string;
  /** the label of the button that adds a host. */
  action: string;
  /** says whether it was added; if not, it stays in the box to be corrected. */
  onAdd: (host: string) => Promise<boolean>;
  onRemove: (host: string) => void;
  /** more buttons in the same row. */
  buttons?: ReactNode;
}

/** HostList edits a list of hosts, such as the targets. */
export default function HostList({
  hosts,
  children,
  placeholder,
  action,
  onAdd,
  onRemove,
  buttons,
}: Props) {
  const [text, setText] = useState("");
  const add = async () => {
    const host = text.trim();
    if (!host) return;
    if (await onAdd(host)) setText("");
  };
  return (
    <>
      <div className="row wrap">
        {hosts.length === 0
          ? children
          : hosts.map((h) => (
              <span key={h} className="chip">
                <span className="mono">{h}</span>
                <button title={`Remove ${h}`} onClick={() => onRemove(h)}>
                  ×
                </button>
              </span>
            ))}
      </div>
      <form
        className="row wrap"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <input
          className="grow"
          placeholder={placeholder}
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <button disabled={!text.trim()}>{action}</button>
        {buttons}
      </form>
    </>
  );
}
