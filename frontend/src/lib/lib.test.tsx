import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildGraph } from "../components/EvidenceGraph";
import { api, ApiError, getToken, query, refresh, setSignedOutHandler, setToken } from "./api";
import { change, compact, dateTime, fileSize, label, plural, share, setTimeZone } from "./format";
import { accountSummary, headline } from "./summary";
import { initialChoices, review, toMapping } from "./mapping";
import type { IncidentDetail, MappingColumn, MappingField, MappingPreview, Overview } from "./types";

describe("format", () => {
  it("describes change without inventing percentages", () => {
    expect(change(5, undefined)).toBeNull();
    expect(change(5, 5)).toBe("No change");
    expect(change(5, 0)).toBe("Up from 0");
    expect(change(15, 10)).toBe("+50%");
    expect(change(5, 10)).toBe("−50%");
    expect(change(500, 10)).toBe("50 times higher");
  });
  it("formats values", () => {
    expect(compact(9999)).toBe("9,999");
    expect(compact(12_900)).toBe("12.9K");
    expect(fileSize(2_621_440)).toBe("2.5 MB");
    expect(label("false_positive")).toBe("False positive");
    expect(share(12_855, 12_858)).toBe("over 99.9%");
    expect(share(3, 12_858)).toBe("under 0.1%");
    expect(share(5, 5)).toBe("100.0%");
    expect(plural(1, "event")).toBe("1 event");
    expect(plural(2, "event")).toBe("2 events");
  });
  it("shows UTC when chosen", () => {
    setTimeZone("utc");
    expect(dateTime("2026-11-10T03:00:05Z")).toContain("03:00:05");
  });
  it("leaves empty values out of queries", () => {
    expect(query({ a: "", b: null, c: 0, d: "x y" })).toBe("?c=0&d=x+y");
    expect(query({})).toBe("");
  });
});

describe("api client", () => {
  const reply = (status: number, body: unknown = {}) => new Response(JSON.stringify(body), { status });
  const fetchMock = vi.fn<typeof fetch>();
  beforeEach(() => { vi.stubGlobal("fetch", fetchMock); setToken("old"); });
  afterEach(() => { fetchMock.mockReset(); vi.unstubAllGlobals(); });

  it("refreshes once for parallel requests and retries them", async () => {
    fetchMock.mockImplementation(async (url, init) => {
      if (url === "/api/auth/refresh") return reply(200, { access_token: "new" });
      const auth = (init?.headers as Record<string, string> | undefined)?.Authorization;
      return auth === "Bearer new" ? reply(200, { ok: true }) : reply(401);
    });
    await Promise.all([api.get("/api/a"), api.get("/api/b")]);
    expect(fetchMock.mock.calls.filter(([url]) => url === "/api/auth/refresh")).toHaveLength(1);
    expect(getToken()).toBe("new");
  });
  it("keeps a sign-in that finishes while an older refresh is still running", async () => {
    let answer: (r: Response) => void = () => {};
    fetchMock.mockImplementation(() => new Promise((resolve) => { answer = resolve; }));
    const older = refresh();
    setToken("signed in");
    answer(reply(401, { detail: "no" }));
    expect(await older).toBe(true);
    expect(getToken()).toBe("signed in");
  });
  it("signs out when the session cannot be refreshed", async () => {
    const signedOut = vi.fn();
    setSignedOutHandler(signedOut);
    fetchMock.mockImplementation(async () => reply(401, { detail: "no" }));
    await expect(api.get("/api/a")).rejects.toThrow(ApiError);
    expect(signedOut).toHaveBeenCalledOnce();
    expect(getToken()).toBeNull();
  });
  it("turns validation errors into readable text", async () => {
    fetchMock.mockImplementation(async () => reply(422, { detail: [{ loc: ["body", "full_name"], msg: "Field required" }] }));
    await expect(api.post("/api/a", {})).rejects.toThrow("full name: Field required");
  });
});

it("evidence graph joins findings through shared addresses", () => {
  const finding = (id: string, extra: object) => ({ id, title: id, entity_type: "src_ip", entity: "192.0.2.1", event_count: 5, evidence: {}, ...extra });
  const { nodes, edges, hidden } = buildGraph({
    number: 3, findings: [finding("a", { evidence: { usernames: [{ value: "bob", count: 4 }] } }), finding("b", {})],
    events: [{ id: 1, src_ip: "192.0.2.1", username: null }],
  } as unknown as IncidentDetail);
  expect(nodes.map((n) => n.id).sort()).toEqual(["a", "b", "events", "incident", "src_ip:192.0.2.1", "username:bob"]);
  expect(edges.filter((e) => e.target === "src_ip:192.0.2.1")).toHaveLength(3);
  expect(hidden).toBe(0);
});

describe("manager summary", () => {
  const omar = { username: "omar", failed: 46, succeeded: 3, addresses: 2, last_failure: "", top_address: "203.0.113.45",
    top_address_failed: 45, entered_after_failures: null };
  it("names the account, the count and the address", () => {
    expect(accountSummary(omar)).toBe("omar failed to sign in 46 times, 45 of them from 203.0.113.45.");
    expect(accountSummary({ ...omar, failed: 1, succeeded: 0, addresses: 1, top_address_failed: 1 }))
      .toBe("omar failed to sign in 1 time, from 203.0.113.45. No sign-in succeeded.");
    expect(accountSummary({ ...omar, entered_after_failures: { src_ip: "203.0.113.45", ts: "", failures: 45 } }))
      .toContain("A sign-in from 203.0.113.45 then succeeded after 45 failures within an hour.");
  });
  it("sums up all accounts", () => {
    const d = { attempts: 200, failed: 50, accounts_failed: 2 } as Overview;
    expect(headline(d)).toBe("2 accounts failed to sign in. 50 of 200 sign-in attempts failed (25.0%).");
    expect(headline({ ...d, failed: 0 })).toBe("All 200 sign-in attempts succeeded.");
    expect(headline({ ...d, attempts: 0 })).toBe("These logs contain no sign-in attempts.");
  });
});

describe("field mapping", () => {
  const column = (name: string, extra: Partial<MappingColumn> = {}): MappingColumn => ({ name, samples: [], sensitive: false, empty: false,
    checks: {}, date_order: null, date_only: false, time_only: false, suggestion: null, ...extra });
  const field = (name: string, extra: Partial<MappingField> = {}): MappingField => ({ name, label: name, help: "", required: false, any_of: false, strict: false, ...extra });
  const preview: MappingPreview = { structured: true, format: "csv", rows_sampled: 1, saved: false, date_order: null, time_column: null,
    fields: [field("ts", { required: true, strict: true }), field("username", { any_of: true }), field("country")],
    columns: [column("Date", { date_order: "ambiguous", date_only: true, suggestion: { field: "ts", source: "name" } }),
      column("Time", { checks: { ts: 0 }, time_only: true }), column("Who"), column("Whom")] };
  it("requires a date and something to analyze", () => {
    const start = initialChoices(preview);
    expect(start).toEqual({ Date: "ts", Time: "", Who: "", Whom: "" });
    expect(review(preview, start)).toMatchObject({ missing: [], needsOne: true, valid: false });
    expect(review(preview, { ...start, Date: "" }).missing).toHaveLength(1);
    expect(review(preview, { ...start, Who: "username" }).valid).toBe(true);
  });
  it("refuses a field used twice and values of the wrong kind", () => {
    const twice = review(preview, { Date: "ts", Time: "", Who: "username", Whom: "username" });
    expect(Object.keys(twice.errors)).toEqual(["Who", "Whom"]);
    expect(review(preview, { Date: "", Time: "ts", Who: "username", Whom: "" }).errors.Time).toContain("None of these values");
  });
  it("sends the date details only when they apply", () => {
    const choices = { Date: "ts", Time: "", Who: "username", Whom: "" };
    expect(toMapping(preview, choices, "month", "Time")).toEqual({
      columns: { Date: "ts", Time: null, Who: "username", Whom: null }, date_order: "month", time_column: "Time" });
    expect(toMapping(preview, { ...choices, Time: "country" }, "day", "Time").time_column).toBeNull();
  });
});
