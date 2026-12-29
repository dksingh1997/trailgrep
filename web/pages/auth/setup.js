// First run: create the administrator, then (when this server can) offer demo data.
//
// GET /v1/auth/status says in `setup` what creating the first administrator takes:
// {required, needs_bootstrap_key, local_only, allowed_from_this_address}. An install
// started with an admin API key asks for that key (`bootstrap_key`); one without takes
// setup only from the machine the server runs on, and a browser elsewhere is told so
// instead of being shown a form that cannot work.
//
// POST /v1/auth/setup takes {username, password, email, name, workspace, bootstrap_key}
// and answers 201 with the same body as GET /v1/me plus the CSRF token, the session and
// `demo_data: {loaded, available, reason}`: the caller is signed in and goes straight
// into the app. It does not load demo data. A server that can load it answers
// GET /v1/demo (the administrator may read it once signed in) with {present, state,
// summary, progress, error}; state is absent, seeding, ready or failed.
// POST /v1/demo/seed starts the load and answers at once (202), so the page asks
// GET /v1/demo again until the state is ready.

import { h, replace } from "../../lib/dom.js";
import { ENDPOINTS } from "../../lib/endpoints.js";
import { formatNumber, plural } from "../../lib/format.js";
import { button, errorPanel, form, input, notice, skeleton, stepper } from "../../components/index.js";
import { authCard } from "./login.js";
import { enrollStage, secondStep } from "./twostep.js";

const STEP_ADMIN = { id: "admin", label: "Administrator" };
const STEP_DATA = { id: "data", label: "Demo data" };
const STEP_DONE = { id: "done", label: "Done" };
export const MIN_PASSWORD = 12;
// The client functions for demo data, when lib/endpoints.js has them.
export const DEMO_ENDPOINT = "loadDemoData";
export const DEMO_STATE_ENDPOINT = "getDemo";
// How often the page asks how far a load has come.
export const DEMO_POLL_MS = 1500;
// How many answers in a row may be missing before the page stops asking. A server that
// is busy loading can miss one or be slow with it; the load goes on either way.
export const DEMO_POLL_MISSES = 20;
const DEMO_STAGES = {
  starting: "Starting",
  generate: "Writing two weeks of logs",
  connections: "Connecting the sources",
  rules: "Installing the rule packs",
  ingest: "Reading the logs in",
  detect: "Running the rules over the two weeks",
  workspace: "Opening cases and saving queries",
  done: "Finishing",
};

// What GET /v1/auth/status says setup takes, in one shape. A server that only says
// `setup_required` (an older one) is read as one that shows the form. Exported for
// tests.
export function setupNeeds(status) {
  const s = status && typeof status === "object" ? status : {};
  const setup = s.setup && typeof s.setup === "object" ? s.setup : null;
  const required = setup ? setup.required === true : s.setup_required === true;
  const needsKey = Boolean(setup && setup.needs_bootstrap_key === true);
  // Without a key the server takes setup only from its own machine.
  const notHere = Boolean(setup && !needsKey && setup.local_only === true && setup.allowed_from_this_address === false);
  const policy = s.password_policy && typeof s.password_policy === "object" ? s.password_policy : {};
  const minLength = Number(policy.min_length) > 0 ? Number(policy.min_length) : MIN_PASSWORD;
  return { required, needsKey, notHere, minLength, rejectCommon: policy.reject_common !== false, rejectUsername: policy.reject_username !== false };
}

// The password rules of this server in a sentence: "At least 12 characters, not a
// common password and not your email address." Exported for tests.
export function passwordRules(needs) {
  const n = needs || {};
  const parts = ["at least " + (n.minLength || MIN_PASSWORD) + " characters"];
  if (n.rejectCommon !== false) parts.push("not a common password");
  if (n.rejectUsername !== false) parts.push("not your email address");
  const text = parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : parts[0];
  return text.charAt(0).toUpperCase() + text.slice(1) + ".";
}

// Messages for the administrator form, or null when it is fine. The rules are the
// server's (trailgrep.auth.passwords.password_problem), so a refusal there is rare.
// `needs` is what setupNeeds() read: the least length, and whether the admin API key
// is asked for. Exported for tests.
export function validateAdmin(values, needs) {
  const errors = {};
  const n = needs || {};
  const least = n.minLength || MIN_PASSWORD;
  const email = String(values.email || "").trim();
  const password = String(values.password || "");
  if (n.needsKey && String(values.bootstrap_key || "").trim() === "") errors.bootstrap_key = "Enter the admin API key: the value of TRAILGREP_ADMIN_API_KEY the server was started with.";
  if (String(values.name || "").trim() === "") errors.name = "Enter your name.";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) errors.email = "Enter an email address, such as you@example.com.";
  if (password.length < least) errors.password = "Use at least " + least + " characters. A few unrelated words work well.";
  else if (new Set(password).size < 4) errors.password = "Use at least four different characters.";
  else if (email !== "" && [email.toLowerCase(), email.toLowerCase().split("@")[0]].includes(password.toLowerCase())) errors.password = "The password must not be your email address.";
  else if (values.password !== values.confirm) errors.confirm = "The two passwords are different.";
  return Object.keys(errors).length ? errors : null;
}

// Which form field a refused setup is about, or null. The server names the field flat
// on the error (`field`), or says so with the code alone (`weak_password`). Exported
// for tests.
export function setupField(err) {
  if (!err) return null;
  if (err.code === "weak_password") return "password";
  if (err.code === "bootstrap_key_required" || err.code === "bootstrap_key_invalid") return "bootstrap_key";
  if (err.code === "username_taken") return "email";
  const field = err.details && err.details.field;
  return { username: "email", email: "email", password: "password", name: "name", display_name: "name", workspace: "workspace_name", workspace_name: "workspace_name", bootstrap_key: "bootstrap_key" }[field] || null;
}

// The words under the field for a refused setup. The server's sentence is kept where
// it is about the value; where it talks about request fields, the page says what to
// type instead. Exported for tests.
export function setupMessage(err, needs) {
  if (err.code === "bootstrap_key_required") return "Enter the admin API key: the value of TRAILGREP_ADMIN_API_KEY the server was started with.";
  if (err.code === "bootstrap_key_invalid") return "That is not the admin API key of this server. Use the value of TRAILGREP_ADMIN_API_KEY it was started with.";
  if (err.code === "weak_password") return sentence(err.message) + " The rules here: " + passwordRules(needs).replace(/^./, (c) => c.toLowerCase());
  return sentence(err.message);
}

// What the server says about its demo data, in one shape. Takes the answer of
// GET /v1/demo ({present, summary}) or a summary alone: events is a number, sources
// {source type: events}, rules a number, alerts {total, by_severity}, cases a list.
export function demoSummary(found) {
  const view = found && typeof found === "object" ? found : {};
  const d = view.summary && typeof view.summary === "object" ? view.summary : view;
  const count = (value) => {
    if (typeof value === "number") return value;
    if (Array.isArray(value)) return value.length;
    if (value && typeof value === "object") return typeof value.total === "number" ? value.total : Object.keys(value).length;
    return null;
  };
  return {
    loaded: view.present !== false && d.loaded !== false,
    events: count(d.events),
    sources: count(d.sources !== undefined ? d.sources : d.source_types),
    rules: count(d.rules_enabled !== undefined ? d.rules_enabled : d.rules),
    alerts: count(d.alerts),
    cases: count(d.cases),
  };
}

// "Reading the logs in (4 of 10)" for the progress GET /v1/demo reports while loading.
// Exported for tests.
export function demoProgress(progress) {
  const p = progress && typeof progress === "object" ? progress : {};
  const label = DEMO_STAGES[p.stage] || "Loading";
  const counted = typeof p.done === "number" && typeof p.total === "number" && p.total > 0;
  return label + (counted ? " (" + formatNumber(p.done) + " of " + formatNumber(p.total) + ")" : "");
}

function demoSentence(demo) {
  const parts = [];
  if (demo.events !== null) parts.push(formatNumber(demo.events) + " demo events" + (demo.sources ? " from " + plural(demo.sources, "source", "sources") : "") + " are searchable");
  if (demo.rules !== null) parts.push(plural(demo.rules, "rule is", "rules are") + " watching them");
  if (demo.alerts !== null) parts.push(plural(demo.alerts, "alert is", "alerts are") + " waiting in the queue");
  if (demo.cases) parts.push(plural(demo.cases, "case is", "cases are") + " open");
  return parts.length ? parts.join(", ") + "." : "The demo data is loaded.";
}

export function render(ctx) {
  const slot = h("div", null, skeleton({ lines: 4, label: "Checking this server" }));
  let steps = stepper({ steps: [STEP_ADMIN, STEP_DONE], current: "admin" });
  steps.classList.add("auth-steps");
  const stepsSlot = h("div", null, steps);
  const el = authCard("Set up Trailgrep", "This takes about a minute.", stepsSlot, slot);
  el.classList.add("auth-card-wide");
  let account = null; // the answer of POST /v1/auth/setup once it has succeeded
  let needs = setupNeeds(null); // what GET /v1/auth/status says setup takes
  let timer = null; // the next look at a running demo load
  let left = false;

  function useSteps(list) {
    steps = stepper({ steps: list, current: "admin" });
    steps.classList.add("auth-steps");
    stepsSlot.replaceChildren(steps);
  }

  // What this server says about demo data, or null when it cannot load any (an older
  // server has no such route) or will not say.
  async function demoState() {
    if (!ENDPOINTS[DEMO_ENDPOINT] || !ENDPOINTS[DEMO_STATE_ENDPOINT]) return null;
    try {
      const found = await ctx.api[DEMO_STATE_ENDPOINT](undefined, { quiet401: true, cancelKey: "setup-demo" });
      return found && typeof found === "object" && typeof found.state === "string" ? found : null;
    } catch (err) {
      return null;
    }
  }

  function alreadySetUp() {
    stepsSlot.hidden = true;
    slot.replaceChildren(notice("This workspace is set up already: someone can sign in. Sign in, or ask an administrator for an account.", { tone: "info" }), h("div", { class: "auth-foot" }, button({ label: "Go to sign in", variant: "primary", href: ctx.href("/login") })));
  }

  // The server takes setup only from its own machine and this browser is elsewhere:
  // no form, since it could not be sent. `said` is the server's refusal, when the
  // form was tried all the same.
  function notFromHere(said) {
    stepsSlot.hidden = true;
    const again = button({ label: "Check again", variant: "secondary", onClick: () => start() });
    replace(
      slot,
      notice("The first administrator can only be created on the machine the server runs on, and this browser is on another one.", { tone: "warn" }),
      h(
        "ul",
        { class: "auth-done-list" },
        h("li", null, "Open this page in a browser on that machine, or"),
        h("li", null, "restart the server with an admin API key (the setting TRAILGREP_ADMIN_API_KEY) and reload this page: it will then ask for the key."),
      ),
      said ? h("p", { class: "muted small" }, "The server said: " + said) : null,
      h("div", { class: "row" }, again),
    );
    again.focus();
  }

  // Setup made the account and the workspace asks everyone for a second step: the
  // authenticator is set up here, like at any first sign-in.
  function showSecondStep(step) {
    stepsSlot.hidden = true;
    const show = (stage) => {
      slot.replaceChildren(h("h2", { class: "auth-title" }, stage.title), stage.lead ? h("p", { class: "auth-lead" }, stage.lead) : "", ...stage.body.filter(Boolean));
      queueMicrotask(() => stage.focus && stage.focus());
    };
    show(enrollStage(ctx, step, { onSignedIn: () => ctx.session.signedIn("#/"), onRestart: () => ctx.replace("/login"), onStage: show }));
  }

  function showAdmin() {
    steps.setCurrent("admin");
    const fields = [
      // An install started with an admin API key proves who is setting it up with it.
      needs.needsKey ? input({ label: "Admin API key", name: "bootstrap_key", type: "password", autocomplete: "off", required: true, hint: "The key you set as TRAILGREP_ADMIN_API_KEY when you started the server." }) : null,
      input({ label: "Your name", name: "name", autocomplete: "name", required: true }),
      input({ label: "Email", name: "email", type: "email", autocomplete: "username", required: true, hint: "You sign in with this." }),
      input({ label: "Password", name: "password", type: "password", autocomplete: "new-password", required: true, hint: passwordRules(needs) }),
      input({ label: "Password again", name: "confirm", type: "password", autocomplete: "new-password", required: true }),
      input({ label: "Workspace name", name: "workspace_name", hint: "Shown at the top of the app. Usually your company or team." }),
    ].filter(Boolean);
    const body = form({
      submitLabel: "Create workspace",
      failLabel: "Could not finish the setup",
      fields,
      validate: (values) => validateAdmin(values, needs),
      onSubmit: async (values) => {
        // The person signs in with their email address: it is the user name.
        const payload = { username: values.email.trim(), email: values.email.trim(), name: values.name.trim(), password: values.password };
        if (values.workspace_name.trim()) payload.workspace = values.workspace_name.trim();
        if (needs.needsKey) payload.bootstrap_key = String(values.bootstrap_key || "").trim();
        try {
          account = await ctx.api.setup(payload, { quiet401: true });
        } catch (err) {
          if (err && err.code === "setup_done") {
            alreadySetUp();
            return;
          }
          if (err && err.code === "setup_not_local") {
            notFromHere(sentence(err.message));
            return;
          }
          const step = secondStep(err);
          if (step) {
            showSecondStep(step);
            return;
          }
          // The token this page holds is stale: a reload reads a fresh one.
          if (err && err.code === "csrf_failed") throw Object.assign(err, { message: sentence(err.message) + " Reload this page and try again." });
          const field = setupField(err);
          if (field && fields.some((f) => f.name === field)) throw Object.assign(err, { details: { fields: { [field]: setupMessage(err, needs) } } });
          throw err;
        }
        // The session has started: writes from here on carry its CSRF token.
        if (account && account.csrf_token && ctx.api.setCsrfToken) ctx.api.setCsrfToken(account.csrf_token);
        const offered = account && account.demo_data && typeof account.demo_data === "object" ? account.demo_data : null;
        if (offered && offered.loaded) {
          showDone(demoSummary(offered));
          return;
        }
        // The session cookie is set: a server that cannot load demo data has nothing
        // more to ask, so the app opens.
        if (offered && offered.available === false) {
          await ctx.session.signedIn("#/");
          return;
        }
        const demo = await demoState();
        if (left) return;
        if (!demo) {
          showDone(null);
          return;
        }
        useSteps([STEP_ADMIN, STEP_DATA, STEP_DONE]);
        if (demo.present) showDone(demoSummary(demo));
        else if (demo.state === "seeding") showLoading(demo);
        else showData(demo.error);
      },
    });
    slot.replaceChildren(h("p", { class: "auth-setup-intro muted small" }, "This first account is the administrator: it can invite people, connect sources and change every setting."), body);
    fields[0].control.focus();
  }

  // Offered after the account exists, and only by a server that can load demo data.
  function showData(failure) {
    steps.setCurrent("data");
    const problem = h("div", null, failure ? notice("The last load did not finish: " + failure, { tone: "warn" }) : null);
    const load = button({
      label: "Load demo data",
      variant: "primary",
      onClick: async () => {
        load.setBusy(true);
        problem.replaceChildren();
        try {
          const started = await ctx.api[DEMO_ENDPOINT]({});
          if (left) return;
          if (started && started.present) showDone(demoSummary(started));
          else showLoading(started);
        } catch (err) {
          if (err && err.cancelled) return;
          problem.replaceChildren(errorPanel({ what: "Could not load the demo data", error: err, compact: true }));
        } finally {
          load.setBusy(false);
        }
      },
    });
    const skip = button({ label: "Start empty", onClick: () => ctx.session.signedIn("#/") });
    slot.replaceChildren(
      h(
        "div",
        { class: "auth-demo" },
        h("h2", { class: "auth-title" }, "Load demo data?"),
        h("p", null, "Two weeks of synthetic logs from a fictional company, with a few attacks in them, the rules that catch those and the alerts and cases they lead to. Everything works at once, and nothing leaves this server."),
        h("p", null, "Loading takes a minute or two. Start empty to connect your own sources straight away; the demo can be loaded later with the trailgrep demo command."),
      ),
      problem,
      h("div", { class: "row" }, load, skip),
    );
    load.focus();
  }

  // The load runs on the server; this asks how far it is until it is ready or has failed.
  function showLoading(first) {
    steps.setCurrent("data");
    const line = h("p", { class: "auth-demo-progress", role: "status" }, demoProgress(first && first.progress));
    slot.replaceChildren(
      h("div", { class: "auth-demo" }, h("h2", { class: "auth-title" }, "Loading the demo data"), h("p", null, "This takes a minute or two. You can leave this page; the load goes on and the data appears in the app when it is done."), line),
      h("div", { class: "row" }, button({ label: "Open Trailgrep now", onClick: () => ctx.session.signedIn("#/") })),
    );
    let missed = 0;
    const look = async () => {
      timer = null;
      const demo = await demoState();
      if (left) return;
      // No answer says nothing about the load: ask again before giving up on it.
      missed = demo ? 0 : missed + 1;
      if (!demo && missed <= DEMO_POLL_MISSES) {
        timer = setTimeout(look, DEMO_POLL_MS);
        return;
      }
      // While the server says it is still loading, it is: the data can already be
      // there (`present`) a moment before the last stage is over.
      if (demo && demo.state === "seeding") {
        line.replaceChildren(demoProgress(demo.progress));
        timer = setTimeout(look, DEMO_POLL_MS);
      } else if (demo && demo.present) showDone(demoSummary(demo));
      else showData((demo && demo.error) || "the server stopped saying how far it was");
    };
    timer = setTimeout(look, DEMO_POLL_MS);
  }

  function showDone(demo) {
    steps.setCurrent("done");
    const user = (account && account.user) || {};
    const workspace = account && account.workspace && account.workspace.name;
    const facts = ["You are signed in as " + (user.email || user.username || user.name || "the administrator") + ", the administrator" + (workspace ? " of " + workspace : "") + ".", demo && demo.loaded ? demoSentence(demo) : "The workspace is empty. Connect a source to see events."];
    const go = async (hash) => {
      await ctx.session.signedIn(hash);
    };
    const loaded = Boolean(demo && demo.loaded);
    const primary = loaded ? button({ label: "Open Trailgrep", variant: "primary", onClick: () => go("#/") }) : button({ label: "Connect a source", variant: "primary", onClick: () => go("#/connections") });
    const secondary = loaded ? button({ label: "Connect a source", onClick: () => go("#/connections") }) : button({ label: "Look around first", onClick: () => go("#/") });
    slot.replaceChildren(h("h2", { class: "auth-title" }, "The workspace is ready"), h("ul", { class: "auth-done-list" }, facts.map((text) => h("li", null, text))), h("div", { class: "row" }, primary, secondary));
    primary.focus();
  }

  function start() {
    stepsSlot.hidden = false;
    slot.replaceChildren(skeleton({ lines: 4, label: "Checking this server" }));
    ctx.api.getAuthStatus(undefined, { quiet401: true }).then(
      (status) => {
        if (left) return;
        needs = setupNeeds(status);
        if (!needs.required) {
          alreadySetUp();
          return;
        }
        if (needs.notHere) {
          notFromHere("");
          return;
        }
        // A server that says up front that it can load demo data gets the step drawn
        // from the start; otherwise the step appears once GET /v1/demo has answered.
        if (status.demo_data_available === true && ENDPOINTS[DEMO_ENDPOINT]) useSteps([STEP_ADMIN, STEP_DATA, STEP_DONE]);
        showAdmin();
      },
      (err) => {
        if (err && err.cancelled) return;
        slot.replaceChildren(errorPanel({ what: "Could not reach the server", error: err, onRetry: () => globalThis.location.reload() }));
      },
    );
  }
  start();

  return {
    el,
    destroy() {
      left = true;
      if (timer !== null) clearTimeout(timer);
      if (ctx.api.cancel) ctx.api.cancel("setup-demo");
    },
  };
}

// "password must be at least 12 characters long" -> "Password must be at least 12
// characters long." The server writes some refusals as fragments.
function sentence(text) {
  const t = String(text || "").trim();
  if (t === "") return "The server refused this value.";
  return t.charAt(0).toUpperCase() + t.slice(1) + (/[.!?]$/.test(t) ? "" : ".");
}
