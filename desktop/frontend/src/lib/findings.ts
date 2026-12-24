import type { Finding, FindingStatus, Severity } from "./api";

const SEVERITIES: Severity[] = ["high", "medium", "low", "info"];

/** Issue is one problem of a host, with every finding that shows it. */
export interface Issue {
  key: string;
  first: Finding;
  found: Finding[];
}

export function statusOf(f: Finding): FindingStatus {
  return f.status || "new";
}

/** groupFindings puts what would be the same line into one issue, the most
 *  severe first. */
export function groupFindings(findings: Finding[]): Issue[] {
  const issues = new Map<string, Issue>();
  for (const f of findings) {
    const key = [f.severity, f.title, f.host, f.source, f.detail].join("\n");
    const issue = issues.get(key);
    if (issue) issue.found.push(f);
    else issues.set(key, { key, first: f, found: [f] });
  }
  const rank = (i: Issue) => SEVERITIES.indexOf(i.first.severity);
  return [...issues.values()].sort(
    (a, b) => rank(a) - rank(b) || a.first.host.localeCompare(b.first.host)
  );
}

/** commonStatus is the status all of them have, or "" if they differ. */
export function commonStatus(findings: Finding[]): FindingStatus | "" {
  const status = statusOf(findings[0]);
  return findings.every((f) => statusOf(f) === status) ? status : "";
}

/** pathOf is the part of an address that tells pages of a site apart. */
export function pathOf(url: string): string {
  const m = url.match(/^[^:/?#]+:\/\/[^/?#]*(.*)$/);
  return m ? m[1] || "/" : url;
}
