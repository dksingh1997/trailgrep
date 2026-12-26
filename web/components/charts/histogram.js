// Events-over-time histogram with brush-to-zoom.
//
// Pointer: drag across bars to choose a time range; release to zoom. Keyboard: focus
// the chart, Left and Right move between bars, Shift+Left and Shift+Right extend the
// selection, Enter zooms to it, Escape clears it. One series, so no legend.

import { h, s, clear } from "../../lib/dom.js";
import { linearScale, niceTicks, bandLayout, bandIndex, snapBrush, barPath, timeLabel, labelEvery } from "../../lib/scale.js";
import { formatCompact, formatNumber } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { autosize, chartTip, localPoint, drawYAxis, emptyChart } from "./common.js";

const MARGIN = { top: 8, right: 8, bottom: 20, left: 44 };

// histogram({buckets: [{t, count}], spanSeconds, height: 120, onBrush({startMs, endMs}),
//            label: "Events over time", utc: false})
//   t is the bucket start in epoch ms (or RFC 3339). Buckets must be in time order.
// Methods: update({buckets, spanSeconds}), setLoading(bool)
export function histogram(opts) {
  const o = Object.assign({ height: 120 }, opts);
  let buckets = normalise(o.buckets);
  let spanMs = (o.spanSeconds || 60) * 1000;
  let width = 640;
  let cursor = -1; // keyboard position
  let anchor = -1; // other end of a keyboard selection
  let drag = null; // {x0, x1} while dragging

  const readout = h("div", { class: "sr-only", "aria-live": "polite" });
  const plot = h("div", {
    class: "chart-plot histogram",
    tabindex: "0",
    role: "group",
    "aria-roledescription": "histogram",
    "aria-label": (o.label || "Events over time") + ". Use the arrow keys to move between bars, Shift and arrows to select a range, Enter to zoom.",
  });
  const el = h("div", { class: "chart-host" }, plot, readout);
  const tip = chartTip(el);

  function normalise(list) {
    return (list || []).map((b) => ({ t: typeof b.t === "number" ? b.t : Date.parse(b.t), count: Number(b.count) || 0 }));
  }

  function geometry() {
    const plotW = Math.max(40, width - MARGIN.left - MARGIN.right);
    const plotH = o.height - MARGIN.top - MARGIN.bottom;
    const max = buckets.reduce((m, b) => Math.max(m, b.count), 0);
    const ticks = niceTicks(max, 3, { integer: true });
    const y = linearScale([0, ticks[ticks.length - 1]], [MARGIN.top + plotH, MARGIN.top]);
    const bands = bandLayout(buckets.length, plotW, { gap: 2, maxBand: 24 });
    return { plotW, plotH, ticks, y, bands };
  }

  function selection() {
    if (drag) {
      const g = geometry();
      const a = bandIndex(Math.min(drag.x0, drag.x1), buckets.length, g.plotW);
      const b = bandIndex(Math.max(drag.x0, drag.x1), buckets.length, g.plotW);
      return [a, b];
    }
    if (cursor >= 0 && anchor >= 0 && anchor !== cursor) return [Math.min(cursor, anchor), Math.max(cursor, anchor)];
    return null;
  }

  function draw() {
    clear(plot);
    if (buckets.length === 0) {
      plot.appendChild(emptyChart(o.emptyText || "No events in this time range.", o.height));
      return;
    }
    const g = geometry();
    const startMs = buckets[0].t;
    const endMs = buckets[buckets.length - 1].t + spanMs;
    const svg = s("svg", { class: "chart-svg", width, height: o.height, viewBox: "0 0 " + width + " " + o.height, role: "img", "aria-label": summary() });
    drawYAxis(svg, g.ticks, g.y, MARGIN.left, MARGIN.left + g.plotW, formatCompact);

    const every = labelEvery(buckets.length, g.plotW, 72);
    const sel = selection();
    buckets.forEach((b, i) => {
      const x = MARGIN.left + g.bands.x(i);
      const top = g.y(b.count);
      const height = MARGIN.top + g.plotH - top;
      const classes = ["bar", "mark-fill", "c-series-1"];
      if (i === cursor) classes.push("is-active");
      if (sel && i >= sel[0] && i <= sel[1]) classes.push("is-selected");
      if (b.count > 0) svg.appendChild(s("path", { class: classes.join(" "), d: barPath(x, top, g.bands.band, Math.max(height, 1.5), Math.min(4, g.bands.band / 2)) }));
      if (i % every === 0) {
        svg.appendChild(s("text", { class: "chart-tick", x: MARGIN.left + g.bands.x(i) + g.bands.band / 2, y: o.height - 6, "text-anchor": i === 0 ? "start" : "middle" }, timeLabel(b.t, endMs - startMs, o.utc)));
      }
    });

    if (sel) {
      const x0 = MARGIN.left + sel[0] * g.bands.step;
      const x1 = MARGIN.left + (sel[1] + 1) * g.bands.step;
      svg.appendChild(s("rect", { class: "chart-brush", x: x0, y: MARGIN.top, width: Math.max(1, x1 - x0), height: g.plotH }));
    }
    if (cursor >= 0 && !drag) {
      const cx = MARGIN.left + cursor * g.bands.step;
      svg.appendChild(s("rect", { class: "chart-cursor", x: cx, y: MARGIN.top, width: g.bands.step, height: g.plotH }));
    }
    plot.appendChild(svg);
  }

  function summary() {
    const total = buckets.reduce((sum, b) => sum + b.count, 0);
    const peak = buckets.reduce((m, b) => (b.count > m.count ? b : m), buckets[0]);
    return formatNumber(total) + " events in " + buckets.length + " buckets. Peak " + formatNumber(peak.count) + " at " + formatDateTime(peak.t, { utc: o.utc }) + ".";
  }

  function bucketText(i) {
    const b = buckets[i];
    return formatDateTime(b.t, { utc: o.utc, seconds: spanMs < 60000 }) + ": " + formatNumber(b.count) + (b.count === 1 ? " event" : " events");
  }

  function showTip(i) {
    const g = geometry();
    const b = buckets[i];
    tip.show(MARGIN.left + g.bands.x(i) + g.bands.band, MARGIN.top, formatDateTime(b.t, { utc: o.utc, seconds: spanMs < 60000 }), [{ value: formatNumber(b.count), label: b.count === 1 ? "event" : "events", colorClass: "c-series-1" }]);
  }

  function zoom(fromIndex, toIndex) {
    if (!o.onBrush || buckets.length === 0) return;
    const startMs = buckets[Math.min(fromIndex, toIndex)].t;
    const endMs = buckets[Math.max(fromIndex, toIndex)].t + spanMs;
    o.onBrush({ startMs, endMs });
  }

  // Pointer: hover shows the bucket; drag selects.
  plot.addEventListener("pointermove", (event) => {
    if (buckets.length === 0) return;
    const g = geometry();
    const x = Math.max(0, Math.min(g.plotW, localPoint(plot, event).x - MARGIN.left));
    if (drag) {
      drag.x1 = x;
      draw();
      return;
    }
    const i = bandIndex(x, buckets.length, g.plotW);
    if (i !== cursor) {
      cursor = i;
      anchor = -1;
      draw();
    }
    showTip(i);
  });
  plot.addEventListener("pointerleave", () => {
    if (drag) return;
    tip.hide();
    if (globalThis.document.activeElement !== plot) {
      cursor = -1;
      draw();
    }
  });
  plot.addEventListener("pointerdown", (event) => {
    if (!o.onBrush || buckets.length === 0 || event.button !== 0) return;
    const g = geometry();
    const x = Math.max(0, Math.min(g.plotW, localPoint(plot, event).x - MARGIN.left));
    drag = { x0: x, x1: x };
    tip.hide();
    if (plot.setPointerCapture) plot.setPointerCapture(event.pointerId);
    event.preventDefault();
    plot.focus({ preventScroll: true });
  });
  const endDrag = (event, commit) => {
    if (!drag) return;
    const g = geometry();
    const moved = Math.abs(drag.x1 - drag.x0);
    const range = snapBrush(drag.x0, drag.x1, g.plotW, buckets[0].t, buckets[buckets.length - 1].t + spanMs, spanMs);
    drag = null;
    if (plot.releasePointerCapture && event.pointerId !== undefined) {
      try {
        plot.releasePointerCapture(event.pointerId);
      } catch (err) {
        // The capture may already be gone.
      }
    }
    draw();
    // A click without a drag does nothing; a drag of a few pixels is a selection.
    if (commit && moved >= 4) o.onBrush(range);
  };
  plot.addEventListener("pointerup", (event) => endDrag(event, true));
  plot.addEventListener("pointercancel", (event) => endDrag(event, false));

  plot.addEventListener("keydown", (event) => {
    if (buckets.length === 0) return;
    const last = buckets.length - 1;
    if (event.key === "ArrowRight" || event.key === "ArrowLeft" || event.key === "Home" || event.key === "End") {
      event.preventDefault();
      const from = cursor < 0 ? (event.key === "ArrowLeft" ? last + 1 : -1) : cursor;
      if (event.shiftKey && anchor < 0) anchor = Math.max(0, cursor);
      if (!event.shiftKey) anchor = -1;
      if (event.key === "Home") cursor = 0;
      else if (event.key === "End") cursor = last;
      else cursor = Math.max(0, Math.min(last, from + (event.key === "ArrowRight" ? 1 : -1)));
      draw();
      showTip(cursor);
      const sel = selection();
      readout.textContent = sel ? "Selected " + bucketText(sel[0]) + " to " + bucketText(sel[1]) + ". Press Enter to zoom." : bucketText(cursor);
    } else if (event.key === "Enter" && cursor >= 0) {
      event.preventDefault();
      const sel = selection();
      zoom(sel ? sel[0] : cursor, sel ? sel[1] : cursor);
    } else if (event.key === "Escape" && (cursor >= 0 || anchor >= 0)) {
      event.stopPropagation();
      cursor = -1;
      anchor = -1;
      tip.hide();
      draw();
    }
  });
  plot.addEventListener("blur", () => {
    tip.hide();
    cursor = -1;
    anchor = -1;
    draw();
  });

  autosize(el, (w) => {
    width = w;
    draw();
  });

  el.update = (next) => {
    if (next.buckets) buckets = normalise(next.buckets);
    if (next.spanSeconds) spanMs = next.spanSeconds * 1000;
    cursor = -1;
    anchor = -1;
    drag = null;
    tip.hide();
    draw();
  };
  el.setLoading = (loading) => {
    el.classList.toggle("is-stale", Boolean(loading));
    el.setAttribute("aria-busy", String(Boolean(loading)));
  };
  el.tableData = () => ({
    columns: ["Time", "Events"],
    rows: buckets.map((b) => [formatDateTime(b.t, { utc: o.utc, seconds: spanMs < 60000 }), formatNumber(b.count)]),
  });
  return el;
}
