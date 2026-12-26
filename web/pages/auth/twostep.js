// The second step of signing in: a code from an authenticator app (or a recovery code),
// and, on a workspace that requires the step, setting it up at the first sign-in.
//
// The server answers the password with 403 `mfa_required` or `mfa_enrollment_required`
// and, beside the error, `mfa: {step, methods, expires_in, csrf_token, next}`. From then
// on the browser holds a half-session cookie; the requests of this step carry
// `csrf_token` in the X-CSRF-Token header (src/trailgrep/api/routes/auth.py).
//
//   verify:  POST /v1/auth/mfa/verify {code}            -> the /v1/me payload
//   enroll:  POST /v1/auth/mfa/setup                    -> {secret, otpauth_uri, ...}
//            POST /v1/auth/mfa/setup/confirm {code}     -> /v1/me + recovery_codes
//
// The key and the otpauth address are shown as text: there is no picture to scan, since
// that would take a library this app does not ship.

import { h } from "../../lib/dom.js";
import { button, copyButton, form, input, notice, skeleton } from "../../components/index.js";

// What a refused sign-in says about the second step, or null when it is refused for
// another reason. Exported for tests.
export function secondStep(err) {
  if (!err || (err.code !== "mfa_required" && err.code !== "mfa_enrollment_required")) return null;
  const details = err.details || {};
  const mfa = details.mfa && typeof details.mfa === "object" ? details.mfa : {};
  const seconds = Number(mfa.expires_in || details.expires_in) || 0;
  return {
    step: err.code === "mfa_required" ? "verify" : "enroll",
    csrfToken: typeof mfa.csrf_token === "string" ? mfa.csrf_token : null,
    expiresIn: seconds,
  };
}

// The server writes its sentences in lower case after a field name; as a sentence of
// its own it starts with a capital and ends with a full stop.
export function sentence(text) {
  const words = String(text || "").trim();
  if (!words) return "";
  const out = words.charAt(0).toUpperCase() + words.slice(1);
  return /[.!?]$/.test(out) ? out : out + ".";
}

// A refusal at this step: `{restart: true, message}` when the half-session is over and
// the password has to be given again, `{field: message}` for a code that is not right,
// null for anything else (a server problem is shown as it is). Both are 401
// `unauthenticated`; only the words differ. Exported for tests.
export function stepProblem(err) {
  if (!err) return null;
  const message = sentence(err.message);
  if (err.code === "account_locked" || err.status === 429) return { restart: true, message: message || "Too many attempts. Wait a few minutes and sign in again." };
  if (err.status === 401 || err.code === "unauthenticated") {
    if (/start again|expired/i.test(message)) return { restart: true, message };
    return { field: message || "That code is not right. Wait for the next code and try again." };
  }
  return null;
}

// How long the step stays open, in words.
export function expiryText(seconds) {
  if (!(seconds > 0)) return "";
  const minutes = Math.round(seconds / 60);
  return "This step stays open for " + (minutes >= 1 ? minutes + (minutes === 1 ? " minute" : " minutes") : seconds + " seconds") + ".";
}

// A setup key in groups of four, as authenticator apps print it.
export function groupedKey(secret) {
  return String(secret || "").replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ");
}

function rememberToken(ctx, token) {
  if (token && ctx.api && typeof ctx.api.setCsrfToken === "function") ctx.api.setCsrfToken(token);
}

// The code form shared by both stages. `send(code)` makes the request; `onRestart`
// takes the sentence to show above the password form.
function codeForm(ctx, o) {
  let recovery = false;
  const code = input({ label: "Code", name: "code", autocomplete: "one-time-code", required: true, placeholder: "123456" });
  code.control.setAttribute("inputmode", "numeric");
  const label = code.querySelector("label");
  const formEl = form({
    submitLabel: o.submitLabel,
    failLabel: o.failLabel,
    fields: [code],
    validate: (values) => {
      const text = String(values.code || "").trim();
      if (text === "") return { code: recovery ? "Enter one of your recovery codes." : "Enter the 6-digit code your authenticator app shows." };
      if (!recovery && !/^\d{6}$/.test(text.replace(/\s+/g, ""))) return { code: "The code is 6 digits. If you want to use a recovery code, choose that below." };
      return null;
    },
    onSubmit: async (values) => {
      const text = String(values.code || "").trim();
      let answer;
      try {
        answer = await o.send(recovery ? text : text.replace(/\s+/g, ""));
      } catch (err) {
        const problem = stepProblem(err);
        if (problem && problem.restart) {
          o.onRestart(problem.message);
          return;
        }
        if (problem) {
          code.setValue("");
          throw Object.assign(err, { details: { fields: { code: problem.field } } });
        }
        throw err;
      }
      await o.onDone(answer || {});
    },
  });
  // A recovery code is typed in the same field and sent to the same route.
  const swap = o.recovery
    ? button({
        label: "Use a recovery code instead",
        variant: "ghost",
        size: "sm",
        onClick: () => {
          recovery = !recovery;
          setLabel();
          code.setValue("");
          code.control.focus();
        },
      })
    : null;
  function setLabel() {
    if (label) label.replaceChildren(recovery ? "Recovery code" : "Code", h("span", { class: "field-required", "aria-hidden": "true" }, " *"));
    code.control.setAttribute("placeholder", recovery ? "abcd-efgh-jkmn-pqrs" : "123456");
    code.control.setAttribute("inputmode", recovery ? "text" : "numeric");
    code.control.setAttribute("autocomplete", recovery ? "off" : "one-time-code");
    code.setError(null);
    if (swap) swap.setLabel(recovery ? "Use the authenticator app instead" : "Use a recovery code instead");
  }
  const again = button({ label: "Start again with your password", variant: "ghost", size: "sm", onClick: () => o.onRestart("") });
  return { el: h("div", { class: "auth-step" }, formEl, h("div", { class: "auth-step-links" }, swap, again)), focus: () => code.control.focus() };
}

// The code step: {title, lead, body, focus}.
export function verifyStage(ctx, step, o) {
  rememberToken(ctx, step.csrfToken);
  const part = codeForm(ctx, {
    submitLabel: "Verify",
    failLabel: "Could not verify the code",
    recovery: true,
    send: (code) => ctx.api.mfaVerify({ code }, { quiet401: true }),
    onRestart: o.onRestart,
    onDone: async (answer) => {
      rememberToken(ctx, answer.csrf_token);
      await o.onSignedIn();
    },
  });
  const expiry = expiryText(step.expiresIn);
  return {
    title: "Enter your sign-in code",
    lead: "Your password is right. Open your authenticator app and enter the code it shows for Trailgrep.",
    body: [part.el, expiry ? h("p", { class: "muted small auth-step-expiry" }, expiry) : null],
    focus: part.focus,
  };
}

// The codes that stand in for the authenticator app, shown once.
export function recoveryCodesBlock(codes) {
  const list = (Array.isArray(codes) ? codes : []).map((c) => String(c));
  return h(
    "div",
    { class: "auth-recovery" },
    h("ul", { class: "auth-recovery-codes", "aria-label": "Recovery codes" }, list.map((c) => h("li", null, h("code", { class: "mono" }, c)))),
    copyButton(list.join("\n"), { label: "Copy the recovery codes" }),
  );
}

// How to add the account to an authenticator app: the key to type (grouped for
// reading, copied whole), what kind of code it makes, and the otpauth address for apps
// that take one. Text only. Used at the first sign-in and on the Account page.
export function setupInstructions(setup) {
  const facts = [setup.account ? "Account: " + setup.account : "", setup.issuer ? "Issuer: " + setup.issuer : "", "Time-based, " + (setup.digits || 6) + " digits, a new code every " + (setup.period || 30) + " seconds" + (setup.algorithm ? ", " + setup.algorithm : "")].filter(Boolean);
  return h(
    "ol",
    { class: "auth-enroll-steps" },
    h("li", null, "In your authenticator app, add an account and choose to enter a setup key."),
    h(
      "li",
      null,
      "Enter this key:",
      h("div", { class: "auth-enroll-key" }, h("code", { class: "mono", "data-secret": "" }, groupedKey(setup.secret)), copyButton(String(setup.secret || ""), { label: "Copy the setup key" })),
      h("p", { class: "muted small" }, facts.join(". ") + "."),
      setup.otpauth_uri
        ? h("details", { class: "auth-enroll-uri" }, h("summary", null, "Or use the setup address"), h("p", { class: "muted small" }, "Some apps take the whole address instead of the key:"), h("code", { class: "mono" }, setup.otpauth_uri), copyButton(String(setup.otpauth_uri), { label: "Copy the setup address" }))
        : null,
    ),
    h("li", null, "Enter the code the app now shows:"),
  );
}

// First-time setup: {title, lead, body, focus}. `o.onStage(stage)` shows the next one
// (the recovery codes) in the same card.
export function enrollStage(ctx, step, o) {
  rememberToken(ctx, step.csrfToken);
  const slot = h("div", { class: "auth-enroll" }, skeleton({ lines: 4 }));
  let focus = () => {};

  function show(setup) {
    const part = codeForm(ctx, {
      submitLabel: "Turn on two-step sign-in",
      failLabel: "Could not confirm the code",
      recovery: false,
      send: (code) => ctx.api.mfaSetupConfirm({ code }, { quiet401: true }),
      onRestart: o.onRestart,
      onDone: async (answer) => {
        rememberToken(ctx, answer.csrf_token);
        const codes = Array.isArray(answer.recovery_codes) ? answer.recovery_codes : [];
        if (!codes.length) {
          await o.onSignedIn();
          return;
        }
        const go = button({ label: "I saved them, continue", variant: "primary", onClick: () => o.onSignedIn() });
        go.classList.add("auth-wide-button");
        o.onStage({
          title: "Save your recovery codes",
          lead: "Two-step sign-in is on. Each of these codes signs you in once when you cannot use your authenticator app. They are not shown again, so keep them somewhere safe.",
          body: [recoveryCodesBlock(codes), go],
          focus: () => go.focus(),
        });
      },
    });
    focus = part.focus;
    slot.replaceChildren(setupInstructions(setup), part.el);
    queueMicrotask(() => focus());
  }

  ctx.api.mfaSetup(undefined, { quiet401: true }).then(show, (err) => {
    if (err && err.cancelled) return;
    const problem = stepProblem(err);
    if (problem && problem.restart) {
      o.onRestart(problem.message);
      return;
    }
    slot.replaceChildren(
      notice("Could not start the setup: " + (sentence(err && err.message) || "The server did not answer."), { tone: "danger" }),
      button({ label: "Start again with your password", variant: "secondary", onClick: () => o.onRestart("") }),
    );
  });

  const expiry = expiryText(step.expiresIn);
  return {
    title: "Set up two-step sign-in",
    lead: "This workspace asks everyone for a second step: a code from an authenticator app on your phone." + (expiry ? " " + expiry : ""),
    body: [slot],
    focus: () => focus(),
  };
}
