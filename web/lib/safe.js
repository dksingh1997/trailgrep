// URL and text safety for values that come from logs. Pure; no DOM.

const SAFE_SCHEMES = new Set(["http:", "https:", "mailto:"]);

// Returns the URL when it is safe to put in an href or src, otherwise null.
// Safe means: a same-page link (#...), a path on this origin (/..., ./..., ../..., or a
// bare relative path with no scheme), or an absolute http, https or mailto URL.
// Browsers strip tabs, newlines and leading control characters before reading the
// scheme, so we do the same before deciding.
export function safeUrl(value) {
  if (typeof value !== "string") return null;
  const cleaned = value.replace(/[\u0000-\u0020\u007f-\u009f\u200b-\u200f\u2028\u2029\ufeff]+/g, "");
  if (cleaned === "") return null;
  if (cleaned.startsWith("#")) return value.trim();
  if (cleaned.startsWith("//")) return null; // protocol-relative: another origin
  const scheme = /^([a-zA-Z][a-zA-Z0-9+.\-]*):/.exec(cleaned);
  if (scheme) {
    return SAFE_SCHEMES.has(scheme[1].toLowerCase() + ":") ? value.trim() : null;
  }
  if (cleaned.includes("\\")) return null; // "\\host" and "/\host" are read as "//host"
  return value.trim();
}

// True when a string looks like an absolute web link we could offer to open.
export function isWebLink(value) {
  return typeof value === "string" && /^https?:\/\/[^\s]+$/i.test(value) && safeUrl(value) !== null;
}

// A printable, bounded form of any value for table cells and tooltips. Control
// characters are shown as visible escapes so they cannot hide content or move the cursor.
export function printable(value, maxLength) {
  let out;
  if (value === null || value === undefined) out = "";
  else if (typeof value === "string") out = value;
  else if (typeof value === "object") out = JSON.stringify(value);
  else out = String(value);
  out = out.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, (ch) => {
    return "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
  });
  if (maxLength && out.length > maxLength) out = out.slice(0, maxLength - 1) + "\u2026";
  return out;
}

// What a read call returns in place of a stored secret (src/trailgrep/store/secrets.py):
// the text "********", or {redacted: "********", has_secret: true, source, ref}. The
// secret itself never comes back. Sending the marker back unchanged keeps what is
// stored, so a form must pass it through untouched unless the user typed a new value.
export const SECRET_MARKER = "********";

export function isSecretMarker(value) {
  if (value === SECRET_MARKER) return true;
  return Boolean(value) && typeof value === "object" && !Array.isArray(value) && value.has_secret === true && "redacted" in value;
}

// "Saved" plus where the value lives when it is a reference, never the value itself.
export function secretLabel(value) {
  if (!isSecretMarker(value)) return "";
  if (typeof value === "object" && typeof value.ref === "string" && value.ref !== "") {
    if (value.source === "env") return "Saved: read from the environment (" + printable(value.ref, 80) + ")";
    if (value.source === "file") return "Saved: read from a file (" + printable(value.ref, 120) + ")";
  }
  return "Saved";
}
