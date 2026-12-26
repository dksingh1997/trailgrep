// "Run for another period": run a report once over a period of its own
// (POST /v1/reports/{id}/run with `range`). The stored report keeps its period. The run
// uses the caller's access to data and comes back finished.
//
// The server names what is wrong with the period as range, range.start or range.end;
// the message goes under the field that holds that value.

import { h } from "../../lib/dom.js";
import { checkbox, form, input, modal, select } from "../../components/index.js";
import { errInfo } from "../alerts/kit.js";
import { RUN_PERIODS, deliveryText, periodText, runBody } from "./model.js";

// runDialog(ctx, report, {onDone(run)}) opens at once and returns the dialog.
export function runDialog(ctx, report, opts) {
  const o = opts || {};
  const own = report.range && report.range.start;
  const first = (RUN_PERIODS.find((p) => p.value !== own) || RUN_PERIODS[0]).value;
  const start = input({ label: "From", name: "start", mono: true, placeholder: "-30d", hint: "A time such as 2026-12-01T00:00:00Z, or how long ago: -30d, -12h." });
  const end = input({ label: "To", name: "end", mono: true, value: "now", hint: "A time, or now." });
  start.hidden = true;
  end.hidden = true;
  const period = select({
    label: "Period",
    name: "period",
    value: first,
    options: RUN_PERIODS.concat([{ value: "custom", label: "Other dates" }]),
    hint: "On its schedule this report covers: " + periodText(report.range).toLowerCase() + ".",
    onChange: (value) => {
      start.hidden = value !== "custom";
      end.hidden = value !== "custom";
    },
  });
  const send = report.delivery ? checkbox({ label: "Also send the output", name: "send", checked: false, hint: deliveryText(report.delivery) + ". Left off, the output is only kept for download." }) : null;

  const dialog = modal({
    title: "Run for another period",
    size: "md",
    initialFocus: period.control,
    body: form({
      fields: [h("p", { class: "muted" }, "This runs the report once with your access to data and keeps the output under Runs. The report's own period and schedule do not change."), period, start, end, send],
      submitLabel: "Run the report",
      failLabel: "Could not run the report",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate(values) {
        if (values.period === "custom" && !String(values.start).trim()) return { start: "Say when the period starts, for example -30d or 2026-12-01T00:00:00Z." };
        return null;
      },
      async onSubmit(values) {
        let run;
        try {
          run = await ctx.api.runReport(report.id, runBody(values, Boolean(report.delivery)));
        } catch (err) {
          // range, range.start, range.end: under From or To when they are shown,
          // otherwise under the period that was chosen.
          const named = String(errInfo(err, "field") || "");
          if (/^range(\.|$)/.test(named)) err.details = Object.assign({}, err.details, { field: values.period !== "custom" ? "period" : named === "range.end" ? "end" : "start" });
          throw err;
        }
        dialog.close();
        if (o.onDone) o.onDone(run);
      },
    }),
  });
  return dialog;
}
