import { Component, ReactNode } from "react";
import { errText } from "../lib/text";

/** ErrorBoundary keeps a mistake in one view from blanking the whole window. */
export default class ErrorBoundary extends Component<{ children: ReactNode }, { error: string }> {
  state = { error: "" };

  static getDerivedStateFromError(e: unknown) {
    return { error: errText(e) || "unknown error" };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="empty col">
        <span>This view stopped working. The traffic Kanca captured isn't affected.</span>
        <span className="err-text mono">{this.state.error}</span>
        <span>
          <button onClick={() => this.setState({ error: "" })}>Open it again</button>
        </span>
      </div>
    );
  }
}
