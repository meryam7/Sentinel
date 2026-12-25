import { number, plural, share } from "./format";
import type { AccountFailures, Finding, Overview } from "./types";

/** One account's failed sign-ins in words. It states what the logs show and never claims an attack. */
export function accountSummary(a: AccountFailures): string {
  const parts = [`${a.username} failed to sign in ${plural(a.failed, "time")}`];
  if (a.top_address) {
    parts.push(a.addresses === 1 && a.top_address_failed === a.failed ? `${a.failed === 1 ? "" : "all "}from ${a.top_address}`
      : `${number(a.top_address_failed)} of them from ${a.top_address}`);
  }
  const text = `${parts.join(", ")}.`;
  if (!a.entered_after_failures) {
    return a.succeeded ? text : `${text} No sign-in succeeded.`;
  }
  const { src_ip, failures } = a.entered_after_failures;
  return `${text} A sign-in from ${src_ip} then succeeded after ${plural(failures, "failure")} within an hour.`;
}

export function headline(d: Overview): string {
  if (!d.attempts) return "These logs contain no sign-in attempts.";
  if (!d.failed) return `All ${plural(d.attempts, "sign-in attempt")} succeeded.`;
  const who = d.accounts_failed ? `${plural(d.accounts_failed, "account")} failed to sign in. ` : "";
  return `${who}${number(d.failed)} of ${plural(d.attempts, "sign-in attempt")} failed (${share(d.failed, d.attempts)}).`;
}

/** The model's figures are for analysts. A manager gets what stood out, and the finding page has the rest. */
export function findingSummary(f: Finding): string {
  const top = f.evidence.reasons?.slice(0, 2).map((r) => r.label.toLowerCase());
  return f.kind === "anomaly" && top?.length
    ? `This address did not behave like the usual activity. What stood out most: ${top.join(" and ")}.` : f.description;
}
