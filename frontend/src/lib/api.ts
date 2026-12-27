export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

// The access token lives in memory only. The refresh token is an HttpOnly cookie that scripts cannot read.
let token: string | null = null;
// Counts sign-ins and sign-outs, so that a refresh started before one cannot undo it.
let session = 0;
let refreshing: Promise<boolean> | null = null;
let onSignedOut: () => void = () => {};

export const getToken = () => token;
export const setToken = (value: string | null) => { token = value; session++; };
export const setSignedOutHandler = (handler: () => void) => { onSignedOut = handler; };

async function requestRefresh(): Promise<boolean> {
  const started = session;
  for (const wait of [0, 400]) {
    // A second tab may have rotated the cookie a moment ago, so one retry uses the new one.
    if (wait) await new Promise((r) => setTimeout(r, wait));
    const r = await fetch("/api/auth/refresh", { method: "POST", headers: { "X-Requested-With": "sentinel" } });
    if (r.ok) {
      const { access_token } = await r.json();
      if (session === started) token = access_token;
      return token !== null;
    }
    const message = await errorMessage(r); // reading the body also releases the connection
    if (session !== started) return token !== null;
    if (r.status !== 401) throw new ApiError(r.status, message);
  }
  token = null;
  return false;
}

export function refresh(): Promise<boolean> {
  refreshing ??= requestRefresh().finally(() => { refreshing = null; });
  return refreshing;
}

async function errorMessage(r: Response): Promise<string> {
  try {
    const { detail } = await r.json();
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail.length) {
      return detail.map((d) => `${String(d.loc?.at(-1) ?? "").replaceAll("_", " ")}: ${d.msg}`).join(". ");
    }
  } catch { /* not JSON */ }
  return r.status >= 500 ? "The server is unavailable. Try again in a moment." : `The request failed (${r.status}).`;
}

async function send(method: string, url: string, body?: unknown): Promise<Response> {
  const isForm = body instanceof FormData;
  const run = () => fetch(url, {
    method,
    headers: {
      ...(token && { Authorization: `Bearer ${token}` }),
      ...(body !== undefined && !isForm && { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
  });
  let r = await run();
  const isSignIn = url === "/api/auth/login" || url === "/api/auth/register";
  if (r.status === 401 && !isSignIn) {
    if (await refresh()) r = await run();
    else onSignedOut();
  }
  if (!r.ok) throw new ApiError(r.status, await errorMessage(r));
  return r;
}

async function json<T>(method: string, url: string, body?: unknown): Promise<T> {
  const r = await send(method, url, body);
  return r.status === 204 ? (undefined as T) : r.json();
}

export const api = {
  get: <T>(url: string) => json<T>("GET", url),
  post: <T = void>(url: string, body?: unknown) => json<T>("POST", url, body),
  patch: <T = void>(url: string, body: unknown) => json<T>("PATCH", url, body),
  delete: <T = void>(url: string) => json<T>("DELETE", url),
  async download(url: string, filename: string) {
    const blob = await (await send("GET", url)).blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  },
};

export function query(params: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  const text = q.toString();
  return text ? `?${text}` : "";
}
