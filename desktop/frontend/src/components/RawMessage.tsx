import { ReactNode, useMemo } from "react";
import { looksLikeJSON, prettyJSON } from "../lib/json";
import { useRemembered } from "../lib/remember";
import { splitMessage } from "../lib/text";

interface Props {
  title: ReactNode;
  value: string;
  /** makes it a text box. */
  onChange?: (v: string) => void;
  /** Ctrl+Enter or ⌘+Enter in the text box. */
  onSubmit?: () => void;
  /** shown while there is nothing else. */
  placeholder?: string;
  /** the value is a body by itself, without headers. */
  bare?: boolean;
  /** what belongs next to the title. */
  children?: ReactNode;
}

/** RawMessage shows one side of an HTTP exchange as text, to read or to edit. */
export default function RawMessage({
  title,
  value,
  onChange,
  onSubmit,
  placeholder,
  bare,
  children,
}: Props) {
  const [pretty, setPretty] = useRemembered("kanca.prettyJSON", false);
  const { head, body } = useMemo(
    () => (bare ? { head: "", body: value } : splitMessage(value)),
    [bare, value]
  );
  const json = !onChange && looksLikeJSON(body);
  const text = useMemo(() => {
    const formatted = json && pretty ? prettyJSON(body) : null;
    if (formatted === null) return value;
    return bare ? formatted : head + "\n\n" + formatted;
  }, [json, pretty, bare, value, head, body]);

  return (
    <div className="msg">
      <div className="msg-head row">
        <span className="grow">{title}</span>
        {children}
        {json && (
          <label className="row" title="Show the JSON body with line breaks and indentation">
            <input type="checkbox" checked={pretty} onChange={(e) => setPretty(e.target.checked)} />
            Format JSON
          </label>
        )}
      </div>
      {onChange ? (
        <textarea
          spellCheck={false}
          value={value}
          placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && onSubmit) {
              e.preventDefault();
              onSubmit();
            }
          }}
        />
      ) : (
        <pre tabIndex={0}>{text || <span className="dim">{placeholder}</span>}</pre>
      )}
    </div>
  );
}
