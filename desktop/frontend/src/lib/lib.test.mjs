// Run with Node's built-in test runner (`npm test`); Node strips the types.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mergeHistory } from "./history.ts";
import { prettyJSON } from "./json.ts";
import { sortRows, visibleRows } from "./rows.ts";
import { csrfPoC } from "./csrf.ts";
import { headerOf, plural, splitMessage } from "./text.ts";
import { commonStatus, groupFindings, pathOf } from "./findings.ts";
import { hostOf, matchesTarget } from "./api.ts";
import { followRuns } from "./runs.ts";

const row = (id, path = "/" + id) => ({ id, path });

describe("mergeHistory", () => {
  const merge = (rows, changed, fresh, gone = []) =>
    mergeHistory(rows, changed, fresh, new Set(gone)).map((r) => r.path);

  it("puts new rows where their number belongs", () => {
    assert.deepEqual(merge([row(5), row(3)], [6, 4, 1], [row(6), row(4), row(1)]), ["/6", "/5", "/4", "/3", "/1"]);
    assert.deepEqual(merge([], [2, 1], [row(1), row(2)]), ["/2", "/1"]);
  });
  it("replaces changed rows, and drops those that don't match any more", () => {
    assert.deepEqual(merge([row(3), row(2), row(1)], [3, 2], [row(2, "/new")]), ["/new", "/1"]);
  });
  it("drops what is gone, also from what was just fetched", () => {
    assert.deepEqual(merge([row(3), row(2), row(1)], [4], [row(4)], [1, 2, 4]), ["/3"]);
  });
  it("keeps up with a long list", () => {
    let rows = Array.from({ length: 100_000 }, (_, i) => row(100_000 - i));
    const before = performance.now();
    for (let i = 1; i <= 20; i++) rows = mergeHistory(rows, [100_000 + i], [row(100_000 + i)], new Set());
    assert.equal(rows.length, 100_020);
    assert.ok(performance.now() - before < 1000);
  });
});

describe("prettyJSON", () => {
  it("indents without changing any value", () => {
    assert.equal(
      prettyJSON(' {"id":12345678901234567890,"a":[1, 2.50,{}],"b":[],"id":"x\\"{,}","n":null,"nested":{"t":true}}\n'),
      `{
  "id": 12345678901234567890,
  "a": [
    1,
    2.50,
    {}
  ],
  "b": [],
  "id": "x\\"{,}",
  "n": null,
  "nested": {
    "t": true
  }
}`
    );
    assert.equal(prettyJSON("[ ]"), "[]");
    assert.equal(prettyJSON("[[1],[]]"), "[\n  [\n    1\n  ],\n  []\n]");
  });
  it("leaves alone what isn't JSON", () => {
    for (const s of ["", "<p>", "{", "{a:1}", '"text"', "12"]) assert.equal(prettyJSON(s), null, s);
  });
  it("means the same as before", () => {
    const value = { "ş": ["\\", "\"", "\u2028", -0.5e10, { deep: [[[[]]], {}] }], "": false };
    assert.deepEqual(JSON.parse(prettyJSON(JSON.stringify(value))), value);
  });
});

describe("visibleRows", () => {
  it("covers the view and never leaves the list", () => {
    assert.deepEqual(visibleRows(0, 500, 25, 1000), { start: 0, end: 31 });
    assert.deepEqual(visibleRows(2500, 500, 25, 1000), { start: 90, end: 131 });
    assert.deepEqual(visibleRows(24_500, 500, 25, 1000), { start: 970, end: 1000 });
    assert.deepEqual(visibleRows(0, 500, 25, 0), { start: 0, end: 0 });
    assert.deepEqual(visibleRows(0, 0, 25, 3), { start: 0, end: 3 });
    // The list just became shorter than where the view is.
    const { start, end } = visibleRows(24_500, 500, 25, 10);
    assert.ok(start >= 0 && start < end && end === 10);
  });
});

describe("sortRows", () => {
  it("sorts both ways and keeps the order of equal rows", () => {
    const rows = [["a", 2], ["b", 10], ["c", 2], ["d", 1]];
    const names = (down) => sortRows(rows, (r) => r[1], down).map((r) => r[0]).join("");
    assert.equal(names(false), "dacb");
    assert.equal(names(true), "bacd");
    assert.equal(rows[0][0], "a"); // left alone
  });
});

describe("messages as text", () => {
  it("are divided at the first blank line", () => {
    assert.deepEqual(splitMessage("GET / HTTP/1.1\nHost: a\n\nbody\n\nmore"), { head: "GET / HTTP/1.1\nHost: a", body: "body\n\nmore" });
    assert.deepEqual(splitMessage("GET / HTTP/1.1"), { head: "GET / HTTP/1.1", body: "" });
    assert.equal(headerOf("GET / HTTP/1.1\nX-Content-Type: no\ncontent-type:  text/html ", "Content-Type"), "text/html");
    assert.equal(headerOf("GET / HTTP/1.1", "Host"), "");
    assert.equal(plural(1, "request"), "1 request");
    assert.equal(plural(12000, "request"), "12,000 requests");
  });
});

describe("csrfPoC", () => {
  const poc = (method, url, head, body) => csrfPoC({ method, url, requestRaw: `${method} / HTTP/1.1\n${head}\n\n${body}` });
  /** What a browser would send: the names and values, after undoing the escapes. */
  const fields = (html) =>
    [...html.matchAll(/type="hidden" name="([^"]*)" value="([^"]*)"/g)].map(([, k, v]) =>
      [k, v].map((s) => s.replace(/&#13;/g, "\r").replace(/&#10;/g, "\n").replace(/&quot;/g, '"').replace(/&gt;/g, ">").replace(/&lt;/g, "<").replace(/&amp;/g, "&"))
    );

  it("sends a form again", () => {
    const { html, notes } = poc("POST", "https://a.test/x?y=1&z=2", "Content-Type: application/x-www-form-urlencoded", "email=a%40b.c&note=%22%3E%3Cb%3E+x&bad=%ZZ");
    assert.deepEqual(fields(html), [["email", "a@b.c"], ["note", '"><b> x'], ["bad", "%ZZ"]]);
    assert.match(html, /action="https:\/\/a\.test\/x\?y=1&amp;z=2" method="POST">/);
    assert.deepEqual(notes, []);
  });
  it("moves the query of a GET into fields", () => {
    const { html } = poc("GET", "https://a.test/x?q=1&q=2#top", "Host: a.test", "");
    assert.match(html, /action="https:\/\/a\.test\/x" method="GET"/);
    assert.deepEqual(fields(html), [["q", "1"], ["q", "2"]]);
  });
  it("sends JSON as text that is still valid JSON", () => {
    for (const [body, want] of [
      ['{"role":"admin"}', { role: "admin", kanca: "=" }],
      ["{}", { kanca: "=" }],
      ['{"q":"a=b","n":1}', { q: "a=b", n: 1 }],
    ]) {
      const { html, notes } = poc("POST", "https://a.test/api", "Content-Type: application/json", body);
      const [[k, v]] = fields(html);
      assert.deepEqual(JSON.parse(k + "=" + v), want);
      assert.match(html, /enctype="text\/plain"/);
      assert.ok(notes.some((n) => n.includes("application/json")));
    }
  });
  it("sends the fields of a multipart form, and says which files are missing", () => {
    const part = (d, v) => `--B␍\nContent-Disposition: form-data; ${d}␍\n␍\n${v}␍\n`;
    const { html, notes } = poc("POST", "https://a.test/up", "Content-Type: multipart/form-data; boundary=B",
      part('name="title"', "two␍\nlines") + part('name="f"; filename="a.png"', "[[KANCA_DATA_0123456789ab: 9 bytes]]") + part('name="empty"', "") + "--B--␍\n");
    assert.deepEqual(fields(html), [["title", "two\r\nlines"], ["empty", ""]]);
    assert.match(html, /enctype="multipart\/form-data"/);
    assert.match(notes[0], /: f\.$/);
  });
  it("can't be broken out of", () => {
    const { html } = poc("DELETE", 'https://a.test/"><script>alert(1)</script>-->', "Host: a.test", "");
    assert.equal(html.split("<script>").length, 2);
    assert.equal(html.split("-->").length, 2);
    assert.match(csrfPoC({ method: "PUT", url: "https://a.test/", requestRaw: "" }).notes[0], /not PUT/);
  });
});

describe("groupFindings", () => {
  let id = 0;
  const finding = (severity, title, host, more) => ({
    id: ++id, severity, title, detail: "why", host, url: "", flowId: 0, ...more,
  });
  it("makes one issue of what would be the same line", () => {
    const issues = groupFindings([
      finding("low", "Cookie", "a.test", { detail: "sid" }),
      finding("medium", "CSP", "b.test"),
      finding("low", "Cookie", "a.test", { detail: "sid" }),
      finding("low", "Cookie", "a.test", { detail: "lang" }),
      finding("medium", "CSP", "a.test"),
      finding("medium", "CSP", "a.test", { source: "ai" }),
      finding("high", "XSS", "z.test"),
    ]);
    assert.deepEqual(
      issues.map((i) => `${i.first.title} ${i.first.host} ${i.found.map((f) => f.id)}`),
      ["XSS z.test 7", "CSP a.test 5", "CSP a.test 6", "CSP b.test 2", "Cookie a.test 1,3", "Cookie a.test 4"]
    );
  });
  it("knows whether they all have the same status", () => {
    const [a, b, c] = [undefined, "new", "resolved"].map((status) => finding("low", "x", "h", { status }));
    assert.equal(commonStatus([a, b]), "new");
    assert.equal(commonStatus([a, b, c]), "");
    assert.equal(commonStatus([c]), "resolved");
  });
  it("shortens addresses to what tells pages apart", () => {
    assert.equal(pathOf("https://a.test:8443/x/y?z=1"), "/x/y?z=1");
    assert.equal(pathOf("https://a.test"), "/");
    assert.equal(pathOf("https://a.test?q=/x"), "?q=/x");
    assert.equal(pathOf("somewhere"), "somewhere");
  });
});

// The same cases as in internal/scope/scope_test.go.
describe("matchesTarget", () => {
  it("covers a host and its subdomains", () => {
    for (const [host, target, want] of [
      ["example.com", "example.com", true],
      ["API.example.com", "example.com", true],
      ["example.com.evil.com", "example.com", false],
      ["evilexample.com", "example.com", false],
      ["api.example.com", "*.example.com", true],
      ["example.com", "*.example.com", false],
      ["localhost", "localhost", true],
      ["example.com", "com", false],
      ["app.localhost", "*.localhost", true],
    ]) {
      assert.equal(matchesTarget(host, ["other.test", target]), want, `${host} ${target}`);
    }
  });
  it("takes the port off a host", () => {
    assert.equal(hostOf("a.test:8080"), "a.test");
    assert.equal(hostOf("[::1]:8080"), "::1");
    assert.equal(hostOf("::1"), "::1");
  });
});

describe("followRuns", () => {
  it("shows a run until it ended, whatever arrives late", () => {
    let progress, done, asked = 0;
    const runs = followRuns((p, d) => ((progress = p), (done = d), asked++));
    runs.follow();
    runs.follow();
    assert.equal(asked, 1);
    progress(null); // nothing runs
    assert.deepEqual(runs.store.get(), { progress: null, done: null });
    progress({ run: 1, at: 1 });
    done({ run: 1, all: 2 });
    progress({ run: 1, at: 2 });
    assert.deepEqual(runs.store.get(), { progress: null, done: { run: 1, all: 2 } });
    progress({ run: 2, at: 1 });
    assert.deepEqual(runs.store.get(), { progress: { run: 2, at: 1 }, done: null });
    done({ run: 2, all: 1 });
    runs.dismiss();
    assert.deepEqual(runs.store.get(), { progress: null, done: null });
  });
});
