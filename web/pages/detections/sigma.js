// Detections, Import tab: paste or choose Sigma rules, see what each becomes
// (POST /v1/rules/import-sigma), then save the converted rules into staging.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { button, codeBlock, errorPanel, notice, textarea, toast } from "../../components/index.js";
import { noAccess, readFileText, section } from "../alerts/kit.js";

const EXAMPLE = "title: Console login without MFA\nlogsource:\n  product: aws\n  service: cloudtrail\ndetection:\n  selection:\n    eventName: ConsoleLogin\n    additionalEventData.MFAUsed: 'No'\n  condition: selection\nlevel: medium\n";

// What the conversion returned: each rule with its notes and YAML, and what was refused.
export function sigmaResults(ctx, result, saved) {
  const rules = result.rules || [];
  const refused = result.refused || [];
  return h(
    "div",
    { class: "detections-sigma-out" },
    h("p", { class: "detections-sigma-summary" }, h("strong", null, plural(result.converted === undefined ? rules.length : result.converted, "rule", "rules") + " converted"), refused.length || result.refused_count ? ", " + (result.refused_count || refused.length) + " refused" : "", saved ? ". Saved to staging." : "."),
    refused.length
      ? section(
          "Refused",
          h("ul", { class: "detections-sigma-refused" }, refused.map((r) => h("li", null, h("strong", null, r.title || r.file || r.sigma_id || "A rule"), ": ", r.reason || r.error || r.message || "It uses something that has no equivalent."))),
          { meta: String(refused.length) },
        )
      : null,
    rules.map((r) => {
      const id = r.rule && r.rule.id;
      return section(
        r.title || id || "Converted rule",
        [
          r.error ? notice("Not saved: " + r.error, { tone: "danger" }) : null,
          r.saved && id ? h("p", null, "Saved as ", h("a", { href: ctx.href("/detections/" + encodeURIComponent(id)) }, id), r.status ? " (" + r.status + ")." : ".") : null,
          (r.notes || []).length ? h("ul", { class: "detections-sigma-notes" }, r.notes.map((n) => h("li", null, n))) : null,
          codeBlock(r.yaml || "", { label: "Converted rule", maxHeight: 260 }),
        ],
        { meta: r.file || r.sigma_id || null },
      );
    }),
  );
}

export function sigmaView(context) {
  let ctx = context;
  const el = h("div", { class: "detections-sigma" });
  if (!ctx.can("rules:write")) {
    el.appendChild(noAccess(ctx, { what: "import rules", needs: "rules:write", action: { label: "Back to the rules", href: ctx.href("/detections") } }));
    return { el, update() {}, destroy() {} };
  }

  const text = textarea({ label: "Sigma rules", name: "sigma", rows: 14, mono: true, hint: "Paste one rule or several separated by --- lines, or choose files below." });
  const fileId = "detections-sigma-file";
  const file = h("input", { type: "file", id: fileId, class: "detections-sigma-file", accept: ".yml,.yaml,text/yaml", multiple: true });
  const out = h("div", { class: "detections-sigma-result", "aria-live": "polite" });
  let converted = "";

  file.addEventListener("change", async () => {
    const files = Array.from(file.files || []);
    if (files.length === 0) return;
    try {
      const parts = await Promise.all(files.map((f) => readFileText(f)));
      text.setValue(parts.map((p) => p.trim()).join("\n---\n") + "\n");
      text.setError(null);
    } catch (err) {
      text.setError(err.message);
    }
  });

  async function send(save, target) {
    const body = text.getValue();
    if (!body.trim()) {
      text.setError("Paste a Sigma rule or choose a file first.");
      text.control.focus();
      return;
    }
    text.setError(null);
    target.setBusy(true);
    try {
      const result = await ctx.api.importSigma(save ? { yaml: body, save: true } : { yaml: body }, { cancelKey: "sigma" });
      converted = body;
      const saveable = (result.rules || []).length > 0 && !save;
      saveBtn.hidden = !saveable;
      saveBtn.setLabel(saveable ? "Save " + plural(result.rules.length, "rule", "rules") + " to staging" : "Save to staging");
      out.replaceChildren(sigmaResults(ctx, result, save));
      if (save) toast(plural((result.rules || []).filter((r) => r.saved !== false && !r.error).length, "rule", "rules") + " saved to staging.", { kind: "success", action: { label: "See staging rules", onClick: () => ctx.navigate("/detections", { status: "staging" }) } });
    } catch (err) {
      if (err.cancelled) return;
      saveBtn.hidden = true;
      if (err.code === "untranslatable") {
        text.setError(err.message);
        out.replaceChildren();
      } else {
        out.replaceChildren(errorPanel({ what: save ? "Could not save the rules" : "Could not convert the rules", error: err, compact: true }));
      }
    } finally {
      target.setBusy(false);
    }
  }

  const convert = button({ label: "Convert", variant: "primary", onClick: (event) => send(false, event.currentTarget) });
  const saveBtn = button({ label: "Save to staging", onClick: (event) => (text.getValue() === converted ? send(true, event.currentTarget) : send(false, convert)) });
  saveBtn.hidden = true;
  saveBtn.setLabel = (label) => {
    const span = saveBtn.querySelector(".btn-label");
    if (span) span.textContent = label;
  };

  el.append(
    h("p", { class: "muted" }, "Sigma rules are converted to this product's rule format. Nothing is saved until you choose to; converted rules start in staging."),
    text,
    h("div", { class: "detections-sigma-actions" }, h("label", { class: "btn btn-secondary btn-sm", for: fileId }, "Choose files"), file, button({ label: "Use an example", size: "sm", variant: "ghost", onClick: () => text.setValue(EXAMPLE) }), convert, saveBtn),
    out,
  );
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("sigma");
    },
  };
}
