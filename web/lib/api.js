// API client. One function per endpoint in endpoints.js.
//
//   import { api } from "../lib/api.js";
//   const page = await api.listAlerts({ status: "open" });
//   const alert = await api.getAlert("alr_0001");
//   await api.updateAlert("alr_0001", { status: "acknowledged" });
//   const result = await api.runQuery({ query, start, end }, { cancelKey: "search" });
//
// Arguments: the path parameters in order, then one payload object (the query string
// for GET and DELETE, the JSON body for POST, PUT and PATCH), then options:
//   signal     an AbortSignal of your own
//   cancelKey  a name; starting another request with the same name aborts this one
//   query      extra query-string values on a POST, PUT or PATCH
//   raw        true to get the response text instead of parsed JSON; "response" to get
//              {text, header(name)}: an export says in its headers whether the file
//              holds every match
//   headers    extra request headers (for example Content-Type: application/yaml)
//
// Failures reject with ApiError: {status, code, message, position, details}. A request
// that was superseded or aborted rejects with ApiError where `cancelled` is true, so a
// caller can write `if (err.cancelled) return;`. Two codes are made here and not by the
// server: `network` (no answer came) and `incomplete_response` (an answer began and its
// body broke off, which is how the server ends a download it cannot finish: no part of
// such a body is handed on).
//
// The server writes an error as {"error": {"code", "message", ...more}}: whatever else
// it has to say (`field`, `needs`, `retry_after`, `index`, ...) sits flat beside the
// code. `details` holds those extra values, so `err.details.field` names the bad field.
// A nested {"details": {...}} object is read the same way.

import { ENDPOINTS, fillPath, pathParamCount } from "./endpoints.js";
import { buildQueryString } from "./router.js";

export class ApiError extends Error {
  constructor(fields) {
    super(fields.message || "Request failed");
    this.name = "ApiError";
    this.status = fields.status || 0;
    this.code = fields.code || "error";
    this.position = typeof fields.position === "number" ? fields.position : null;
    this.details = fields.details || null;
    this.cancelled = fields.code === "cancelled";
    this.method = fields.method || "";
    this.path = fields.path || "";
  }
}

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const CSRF_HEADER = "X-CSRF-Token";
const CSRF_COOKIE = "trailgrep_csrf";

export function readCookie(cookieText, name) {
  for (const part of String(cookieText || "").split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) {
      try {
        return decodeURIComponent(part.slice(eq + 1).trim());
      } catch (err) {
        return part.slice(eq + 1).trim();
      }
    }
  }
  return null;
}

const ERROR_CORE = new Set(["code", "message", "position", "details"]);

// Everything an error body says beyond code, message and position, as one object (or
// null). The server sends these flat; a nested `details` object wins where both name
// the same thing.
export function errorDetails(err) {
  if (!err || typeof err !== "object") return null;
  const out = {};
  for (const key of Object.keys(err)) {
    if (!ERROR_CORE.has(key) && err[key] !== null && err[key] !== undefined) out[key] = err[key];
  }
  if (err.details && typeof err.details === "object" && !Array.isArray(err.details)) Object.assign(out, err.details);
  return Object.keys(out).length ? out : null;
}

// Turn any failed response into an ApiError carrying the server's code, message,
// position and the other fields of the error. Servers answer
// {"error": {"code", "message", "position", ...}}.
export function errorFromResponse(status, body, method, path) {
  const err = body && typeof body === "object" && body.error && typeof body.error === "object" ? body.error : null;
  if (err) {
    let details = errorDetails(err);
    // A sign-in that needs a second step says what comes next beside the error, as
    // `mfa`: {step, methods, expires_in, csrf_token, next}. It is kept with the details.
    if (body.mfa && typeof body.mfa === "object" && !Array.isArray(body.mfa)) details = Object.assign({}, details, { mfa: body.mfa });
    return new ApiError({ status, code: err.code, message: err.message, position: err.position, details, method, path });
  }
  const fallback = {
    400: ["bad_request", "The server could not read this request."],
    401: ["unauthenticated", "You are signed out. Sign in again to continue."],
    403: ["forbidden", "Your role does not allow this."],
    404: ["not_found", "This does not exist, or your role cannot see it."],
    409: ["conflict", "This changed since you loaded it. Reload and try again."],
    413: ["too_large", "This is larger than the server accepts."],
    429: ["rate_limited", "Too many requests. Wait a moment and try again."],
  }[status] || ["server_error", "The server failed to answer (HTTP " + status + ")."];
  return new ApiError({ status, code: fallback[0], message: fallback[1], method, path });
}

// createApi({fetch, baseUrl, getCsrfToken, getBearer, onUnauthenticated})
// Everything is injectable so tests run without a network.
export function createApi(config) {
  const cfg = config || {};
  const inflight = new Map();
  let bearer = null;
  let csrf = null;

  function doFetch(url, init) {
    const f = cfg.fetch || globalThis.fetch;
    return f(url, init);
  }

  function csrfToken() {
    if (cfg.getCsrfToken) return cfg.getCsrfToken();
    if (csrf) return csrf;
    const doc = globalThis.document;
    return doc ? readCookie(doc.cookie, CSRF_COOKIE) : null;
  }

  async function request(method, path, opts) {
    const options = opts || {};
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    const token = cfg.getBearer ? cfg.getBearer() : bearer;
    if (token) headers.Authorization = "Bearer " + token;
    if (WRITE_METHODS.has(method)) {
      const t = csrfToken();
      if (t) headers[CSRF_HEADER] = t;
    }
    let body;
    if (options.body !== undefined && method !== "GET") {
      if (typeof options.body === "string") {
        body = options.body;
        if (!headers["Content-Type"]) headers["Content-Type"] = "text/plain";
      } else {
        body = JSON.stringify(options.body);
        headers["Content-Type"] = "application/json";
      }
    }

    // Supersede: a newer request with the same cancelKey aborts the older one.
    const controller = new AbortController();
    if (options.signal) {
      if (options.signal.aborted) controller.abort();
      else options.signal.addEventListener("abort", () => controller.abort(), { once: true });
    }
    if (options.cancelKey) {
      const previous = inflight.get(options.cancelKey);
      if (previous) previous.abort();
      inflight.set(options.cancelKey, controller);
    }

    const qs = buildQueryString(options.query);
    const url = (cfg.baseUrl || "") + path + (qs ? "?" + qs : "");
    const cancelled = () => new ApiError({ code: "cancelled", message: "The request was cancelled.", method, path });
    let response;
    let textBody;
    try {
      // The request stays registered until its body is read, so a newer request with the
      // same cancelKey supersedes it even while the body is still arriving.
      response = await doFetch(url, { method, headers, body, credentials: "same-origin", signal: controller.signal });
      textBody = response.status === 204 ? "" : await response.text();
    } catch (err) {
      if (controller.signal.aborted) throw cancelled();
      if (response) {
        // The server answered and the body ended part way. That is not a server that
        // cannot be reached, and half a body must never pass for the whole of it.
        throw new ApiError({
          status: response.status,
          code: "incomplete_response",
          message: "The response ended before it was whole, so none of it is kept. Try again.",
          method,
          path,
        });
      }
      throw new ApiError({
        code: "network",
        message: "Could not reach the server. Check that it is running and that you are online.",
        method,
        path,
      });
    } finally {
      if (options.cancelKey && inflight.get(options.cancelKey) === controller) inflight.delete(options.cancelKey);
    }
    if (controller.signal.aborted) throw cancelled();
    let parsed = null;
    const contentType = (response.headers && response.headers.get && response.headers.get("Content-Type")) || "";
    if (textBody !== "" && (contentType.includes("json") || /^\s*[[{]/.test(textBody))) {
      try {
        parsed = JSON.parse(textBody);
      } catch (err) {
        parsed = null;
      }
    }
    if (!response.ok) {
      const error = errorFromResponse(response.status, parsed, method, path);
      if (response.status === 401 && cfg.onUnauthenticated && !options.quiet401) cfg.onUnauthenticated(error);
      throw error;
    }
    if (options.raw === "response") {
      const found = response.headers && response.headers.get ? response.headers : null;
      return { text: textBody, header: (name) => (found ? found.get(name) : null) };
    }
    if (options.raw) return textBody;
    return parsed;
  }

  // Abort whatever is in flight under a cancelKey (leaving a page mid-search).
  function cancel(cancelKey) {
    const controller = inflight.get(cancelKey);
    if (controller) controller.abort();
    inflight.delete(cancelKey);
  }

  const client = {
    request,
    cancel,
    setBearer(token) {
      bearer = token || null;
    },
    setCsrfToken(token) {
      csrf = token || null;
    },
    configure(patch) {
      Object.assign(cfg, patch);
    },
  };

  for (const name of Object.keys(ENDPOINTS)) {
    const [method, template] = ENDPOINTS[name];
    const paramCount = pathParamCount(template);
    client[name] = (...args) => {
      const { path } = fillPath(template, args.slice(0, paramCount));
      const payload = args[paramCount];
      const options = Object.assign({}, args[paramCount + 1] || {});
      if (method === "GET" || method === "DELETE") {
        options.query = Object.assign({}, payload || {}, options.query || {});
      } else if (payload !== undefined) {
        options.body = payload;
      }
      return request(method, path, options);
    };
  }
  return client;
}

// The app's client. app.js sets onUnauthenticated to send the user to the sign-in page.
export const api = createApi({});
