// Sign in: email and password, or single sign-on. A workspace with no administrator yet
// is sent to the first-run setup instead. When the server asks for a second step (a
// code from an authenticator app, or setting one up) the same card shows it (twostep.js).

import { h } from "../../lib/dom.js";
import { OIDC_START_PATH } from "../../lib/endpoints.js";
import { button, form, input, logoMark, notice } from "../../components/index.js";
import { enrollStage, secondStep, verifyStage } from "./twostep.js";

export function authCard(title, lead, ...children) {
  return h(
    "div",
    { class: "auth-card" },
    h("div", { class: "auth-brand" }, logoMark(36), h("span", null, "Trailgrep")),
    h("h1", { class: "auth-title" }, title),
    lead ? h("p", { class: "auth-lead" }, lead) : null,
    children,
  );
}

// Only a hash route inside this app may be the place to go after signing in.
export function safeNext(next) {
  return typeof next === "string" && next.startsWith("#/") && !next.startsWith("#/login") && !next.startsWith("#/setup") ? next : "";
}

// The single sign-on buttons for `GET /v1/auth/status`: one when the server has one
// connection, one per connection when it has several (the server then needs to be told
// which: `?connection=<id>`). Only a path on this origin may start single sign-on;
// anything else falls back to the known path. Exported for tests.
export function ssoLinks(sso) {
  if (!sso || !sso.enabled) return [];
  const path = typeof sso.start_path === "string" && /^\/(?![\/\\])/.test(sso.start_path) ? sso.start_path : OIDC_START_PATH;
  const connections = (Array.isArray(sso.connections) ? sso.connections : []).filter((c) => c && (c.id || c.name));
  if (connections.length <= 1) {
    const only = connections[0];
    return [{ label: "Sign in with SSO", href: path + (only ? "?connection=" + encodeURIComponent(only.id || only.name) : "") }];
  }
  return connections.map((c) => ({ label: "Sign in with " + (c.name || c.id), href: path + "?connection=" + encodeURIComponent(c.id || c.name) }));
}

// What a refused sign-in means, as a message for the password field, or null when the
// error is not about the credentials. The server answers 401 `unauthenticated` for a
// wrong name or password alike (it never says which) and 429 `account_locked` with
// `retry_after` seconds after too many failures. 401 `credentials_held` is the answer
// to the right password of an account that is held since the workspace was restored
// from a backup: the server says why and who ends it, and "wrong password" here would
// send the person to reset a password that is fine. Exported for tests.
export function signInProblem(err) {
  if (!err) return null;
  if (err.code === "credentials_held") {
    return err.message || "This account is held since the workspace was restored from a backup. Ask an administrator to release the accounts of the backup.";
  }
  if (err.code === "account_locked") {
    const seconds = Number(err.details && err.details.retry_after) || 0;
    const minutes = Math.ceil(seconds / 60);
    return "Too many failed sign-ins. This account is locked" + (minutes > 0 ? " for " + minutes + (minutes === 1 ? " more minute" : " more minutes") : " for now") + ". Wait, or ask an administrator to unlock it.";
  }
  if (err.status === 401 || err.code === "unauthenticated" || err.code === "invalid_credentials") {
    return "The email or password is wrong. Check both and try again.";
  }
  return null;
}

export function render(ctx) {
  const next = safeNext(ctx.query.next);
  // The server signs in by user name; for most accounts that is the email address.
  const email = input({ label: "Email or user name", name: "email", type: "text", autocomplete: "username", required: true });
  const password = input({ label: "Password", name: "password", type: "password", autocomplete: "current-password", required: true });
  const passwordForm = form({
    submitLabel: "Sign in",
    failLabel: "Could not sign in",
    fields: [email, password],
    validate: (values) => (values.email.trim() === "" ? { email: "Enter the email address or user name you were invited with." } : null),
    onSubmit: async (values) => {
      try {
        await ctx.api.login({ username: values.email.trim(), password: values.password }, { quiet401: true });
      } catch (err) {
        // The password was right and a second step is due.
        const step = secondStep(err);
        if (step) {
          password.setValue("");
          const handlers = { onSignedIn: () => ctx.session.signedIn(next), onRestart: restart, onStage: showStage };
          showStage(step.step === "verify" ? verifyStage(ctx, step, handlers) : enrollStage(ctx, step, handlers));
          return;
        }
        const problem = signInProblem(err);
        if (problem) {
          password.setValue("");
          throw Object.assign(err, { details: { fields: { password: problem } } });
        }
        if (err.code === "setup_required") {
          ctx.replace("/setup");
          return;
        }
        throw err;
      }
      await ctx.session.signedIn(next);
    },
  });
  const ssoSlot = h("div", { class: "auth-sso" });
  const noteSlot = h("div");
  const foot = h("p", { class: "auth-foot" }, "No account? Ask a workspace administrator to invite you.");
  const el = authCard("Sign in", "A data lake for your security events.", noteSlot, passwordForm, ssoSlot, foot);
  const brand = el.firstChild;
  const first = Array.from(el.childNodes).slice(1);

  // One stage of the second step, in this card: {title, lead, body, focus}.
  function showStage(stage) {
    el.classList.add("auth-card-step");
    el.replaceChildren(brand, h("h1", { class: "auth-title" }, stage.title), stage.lead ? h("p", { class: "auth-lead" }, stage.lead) : "", ...stage.body.filter(Boolean));
    queueMicrotask(() => stage.focus && stage.focus());
  }

  // Back to the password form, with what the server said when the step ran out.
  function restart(message) {
    el.classList.remove("auth-card-step");
    el.replaceChildren(brand, ...first);
    noteSlot.replaceChildren(...(message ? [notice(message, { tone: "warn" })] : []));
    queueMicrotask(() => email.control.focus());
  }

  // A single sign-on attempt that failed comes back here with the reason in the URL.
  if (typeof ctx.query.error === "string" && ctx.query.error.trim() !== "") {
    noteSlot.appendChild(notice("Single sign-on did not finish: " + ctx.query.error.trim().slice(0, 300), { tone: "danger" }));
  }

  // What this server offers. If the call fails the password form still works.
  ctx.api.getAuthStatus(undefined, { quiet401: true }).then(
    (status) => {
      if (status.setup_required) {
        ctx.replace("/setup");
        return;
      }
      if (status.workspace && status.workspace.name) foot.textContent = "Workspace: " + status.workspace.name + ". No account? Ask an administrator to invite you.";
      if (status.password === false) passwordForm.hidden = true;
      const links = ssoLinks(status.sso);
      if (links.length) {
        const buttons = links.map((link) => {
          const sso = button({ label: link.label, href: link.href, variant: status.password === false ? "primary" : "secondary", icon: "key" });
          sso.classList.add("auth-wide-button");
          return sso;
        });
        const provider = links.length === 1 && status.sso.provider ? h("p", { class: "muted small" }, "Your organisation signs in with " + status.sso.provider + ".") : "";
        ssoSlot.replaceChildren(status.password === false ? "" : h("div", { class: "auth-divider" }, "or"), ...buttons, provider);
      }
    },
    (err) => {
      if (err && err.cancelled) return;
      noteSlot.replaceChildren(notice("Could not ask the server which sign-in methods it offers. You can still try your password.", { tone: "warn" }));
    },
  );

  queueMicrotask(() => email.control.focus());
  return el;
}
