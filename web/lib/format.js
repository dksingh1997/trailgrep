// Number, size, money and age formatting. Pure; no DOM, no locale surprises: the output
// is the same on every machine so screenshots and tests agree.

function group(intText) {
  return intText.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

// 1284 -> "1,284"; 12.5 -> "12.5"; null -> "–"
export function formatNumber(value, decimals) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "\u2013";
  const n = Number(value);
  const fixed = decimals === undefined ? (Number.isInteger(n) ? n.toFixed(0) : String(Math.round(n * 100) / 100)) : n.toFixed(decimals);
  const neg = fixed.startsWith("-");
  const [int, frac] = (neg ? fixed.slice(1) : fixed).split(".");
  return (neg ? "-" : "") + group(int) + (frac ? "." + frac : "");
}

// 1284 -> "1,284"; 12900 -> "12.9K"; 4200000 -> "4.2M"
export function formatCompact(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "\u2013";
  const n = Number(value);
  const abs = Math.abs(n);
  if (abs < 10000) return formatNumber(n);
  const units = [
    [1e12, "T"],
    [1e9, "B"],
    [1e6, "M"],
    [1e3, "K"],
  ];
  for (const [size, suffix] of units) {
    if (abs >= size) {
      const scaled = n / size;
      const text = Math.abs(scaled) >= 100 ? scaled.toFixed(0) : scaled.toFixed(1).replace(/\.0$/, "");
      return text + suffix;
    }
  }
  return formatNumber(n);
}

// Decimal units, as cloud bills use: 1 GB = 1,000,000,000 bytes.
export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return "\u2013";
  const n = Number(bytes);
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let value = Math.abs(n);
  let i = 0;
  while (value >= 1000 && i < units.length - 1) {
    value /= 1000;
    i += 1;
  }
  const text = i === 0 ? String(Math.round(value)) : value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2);
  return (n < 0 ? "-" : "") + text + " " + units[i];
}

// A size the server gave in GB, in the unit that reads best: 0.0004 GB is "400 KB", not
// "0.00 GB". For any volume that is not part of a price; a price keeps GB (formatGb).
export function formatSize(gb) {
  if (gb === null || gb === undefined || Number.isNaN(Number(gb))) return "\u2013";
  return formatBytes(Number(gb) * 1e9);
}

export function formatGb(gb, decimals) {
  if (gb === null || gb === undefined || Number.isNaN(Number(gb))) return "\u2013";
  return formatNumber(Number(gb), decimals === undefined ? 2 : decimals) + " GB";
}

// A volume beside a price. Prices are per GB, so it is GB; but a figure that would
// read "0.00 GB" is given in the unit that fits it (MB, KB), so a small workspace
// never sees a column of zeros.
export function formatVolume(gb, decimals) {
  if (gb === null || gb === undefined || Number.isNaN(Number(gb))) return "\u2013";
  const n = Number(gb);
  if (n !== 0 && Math.abs(n) < 0.005) return formatBytes(n * 1e9);
  return formatGb(n, decimals);
}

// Amounts are shown to the cent; rates may need more places (0.085 per GB).
export function formatMoney(amount, currency, decimals) {
  if (amount === null || amount === undefined || Number.isNaN(Number(amount))) return "\u2013";
  const symbol = currency === "EUR" ? "\u20ac" : currency === "GBP" ? "\u00a3" : "$";
  const n = Number(amount);
  return (n < 0 ? "-" : "") + symbol + formatNumber(Math.abs(n), decimals === undefined ? 2 : decimals);
}

// 950 -> "950 ms"; 14200 -> "14.2 s"; 125000 -> "2m 5s"; 7500000 -> "2h 5m"
export function formatDuration(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return "\u2013";
  const n = Math.max(0, Number(ms));
  if (n < 1000) return Math.round(n) + " ms";
  const exact = n / 1000;
  if (exact < 9.95) return exact.toFixed(1) + " s";
  // Round once, to whole seconds, so no part can read "60s" or "60 s".
  const seconds = Math.round(exact);
  if (seconds < 60) return seconds + " s";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return minutes + "m " + (seconds - minutes * 60) + "s";
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return hours + "h " + (minutes - hours * 60) + "m";
  const days = Math.floor(hours / 24);
  return days + "d " + (hours - days * 24) + "h";
}

// "just now", "5 minutes ago", "3 hours ago", "2 days ago"; future times read "in 3 days".
export function formatAge(iso, nowMs) {
  const then = typeof iso === "number" ? iso : Date.parse(iso);
  if (Number.isNaN(then)) return "";
  const now = nowMs === undefined ? Date.now() : nowMs;
  const diff = now - then;
  const abs = Math.abs(diff);
  const steps = [
    [60000, 1000, "second"],
    [3600000, 60000, "minute"],
    [86400000, 3600000, "hour"],
    [Infinity, 86400000, "day"],
  ];
  if (abs < 45000) return diff >= 0 ? "just now" : "in a moment";
  for (const [limit, size, word] of steps) {
    if (abs < limit) {
      const n = Math.max(1, Math.round(abs / size));
      const phrase = n + " " + word + (n === 1 ? "" : "s");
      return diff >= 0 ? phrase + " ago" : "in " + phrase;
    }
  }
  return "";
}

export function formatPercent(fraction, decimals) {
  if (fraction === null || fraction === undefined || Number.isNaN(Number(fraction))) return "\u2013";
  return (Number(fraction) * 100).toFixed(decimals === undefined ? 0 : decimals) + "%";
}

export function plural(n, one, many) {
  return formatNumber(n) + " " + (Number(n) === 1 ? one : many || one + "s");
}

export function initials(name) {
  const parts = String(name || "").trim().split(/[\s._@-]+/).filter(Boolean);
  if (parts.length === 0) return "?";
  const first = parts[0][0];
  const second = parts.length > 1 ? parts[1][0] : "";
  return (first + second).toUpperCase();
}

export function titleCase(text) {
  return String(text || "")
    .replace(/[_-]+/g, " ")
    .replace(/^\w/, (c) => c.toUpperCase());
}
