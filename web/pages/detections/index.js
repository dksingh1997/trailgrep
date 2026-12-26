// Detections: rules, rule packs, ATT&CK coverage and Sigma import. The tab is in the
// URL (?tab=rules|packs|coverage|backtest|import) so each view can be linked to.

import { h } from "../../lib/dom.js";
import { areaNav, noAccess, pageHead } from "../alerts/kit.js";
import { tabOf } from "./model.js";
import { rulesView } from "./rules.js";
import { packsView } from "./packs.js";
import { coverageView } from "./coverage.js";
import { sigmaView } from "./sigma.js";
import { backtestView } from "./backtest.js";

const VIEWS = { rules: rulesView, packs: packsView, coverage: coverageView, backtest: backtestView, import: sigmaView };
const SUBTITLES = {
  rules: "Every rule with its status and health.",
  packs: "Sets of rules that ship with the product.",
  coverage: "Which ATT&CK tactics and techniques your rules watch.",
  backtest: "What the rules would have raised on events that are already stored.",
  import: "Bring Sigma rules in as staging rules.",
};

export function render(context) {
  let ctx = context;
  const head = pageHead({ title: "Detections" });
  const navSlot = h("div", { class: "detections-nav" });
  const body = h("div", { class: "detections-body" });
  const el = h("div", { class: "page detections-page" }, head, navSlot, body);
  if (!ctx.can("rules:read")) {
    body.appendChild(noAccess(ctx, { what: "see detection rules", needs: "rules:read" }));
    return el;
  }

  let tab = null;
  let view = null;

  function show() {
    const next = tabOf(ctx.query);
    navSlot.replaceChildren(
      areaNav(
        "Detections",
        [
          { id: "rules", label: "Rules", href: ctx.href("/detections") },
          { id: "packs", label: "Rule packs", href: ctx.href("/detections", { tab: "packs" }) },
          { id: "coverage", label: "Coverage", href: ctx.href("/detections", { tab: "coverage" }) },
          ctx.can("rules:write") ? { id: "backtest", label: "Check past data", href: ctx.href("/detections", { tab: "backtest" }) } : null,
          ctx.can("rules:write") ? { id: "import", label: "Import Sigma", href: ctx.href("/detections", { tab: "import" }) } : null,
        ],
        next,
      ),
    );
    head.setSubtitle(SUBTITLES[next]);
    if (next === tab && view) {
      if (view.update) view.update(ctx);
      return;
    }
    if (view && view.destroy) view.destroy();
    tab = next;
    view = VIEWS[next](ctx);
    body.replaceChildren(view.el);
  }

  show();
  return {
    el,
    update(next) {
      ctx = next;
      show();
    },
    destroy() {
      if (view && view.destroy) view.destroy();
    },
  };
}
