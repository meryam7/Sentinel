import { useCallback } from "react";
import { useSearchParams } from "react-router";

/** Filters live in the URL, so a filtered view can be shared and survives a reload. */
export function useFilters<K extends string>(names: readonly K[]) {
  const [params, setParams] = useSearchParams();
  const values = Object.fromEntries(names.map((n) => [n, params.get(n) ?? ""])) as Record<K, string>;
  const page = Math.max(1, Number.parseInt(params.get("page") ?? "1", 10) || 1);
  const set = useCallback((changes: Partial<Record<K | "page", string | number>>) => {
    setParams((old) => {
      const next = new URLSearchParams(old);
      if (!("page" in changes)) next.delete("page");
      for (const [k, v] of Object.entries(changes)) {
        if (v === "" || v === undefined || (k === "page" && v === 1)) next.delete(k);
        else next.set(k, String(v));
      }
      return next;
    }, { replace: true });
  }, [setParams]);
  const clear = useCallback(() => setParams({}, { replace: true }), [setParams]);
  return { values, page, set, clear, active: names.some((n) => values[n]) };
}
