// Account: what a signed-in person can change about their own sign-in. Opened from the
// account menu; it needs no permission, since every route here acts on the caller.
//
//   GET  /v1/auth/mfa                      {enabled, pending, required, confirmed_at,
//                                           last_used_at, recovery_codes_left, exempt}
//   POST /v1/auth/mfa/enroll {password}    -> {secret, otpauth_uri, ...}
//   POST /v1/auth/mfa/enroll/confirm {code} -> {enabled, recovery_codes}
//   POST /v1/auth/mfa/recovery-codes {code} -> {recovery_codes}
//   POST /v1/auth/mfa/disable {code}       -> {enabled: false}   (refused while required)
//   POST /v1/auth/password {current_password, new_password} -> {ok, sessions_ended}
//   GET  /v1/sessions                      the caller's sessions (everyone's for a role
//                                           with users:read, so `user_id` narrows it)
//   DELETE /v1/sessions/{id}, POST /v1/auth/sessions/revoke-others -> {revoked}
//
// A wrong password or code is answered 401 here, like a lost session; these calls are
// made with `quiet401` so that the page shows the message instead of signing out.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, confirmDialog, form, input, kvList, listCut, notice, skeleton, table, toast } from "../../components/index.js";
import { exactTime, pageHead, section, timeAgo } from "../alerts/kit.js";
import { recoveryCodesBlock, sentence, setupInstructions } from "../auth/twostep.js";

const QUIET = { quiet401: true };
const why = (err) => sentence(err && err.message) || "The server did not answer.";

// The password rules of this server in a sentence, from GET /v1/auth/status
// `password_policy`. Exported for tests.
export function policyText(policy) {
  const p = policy && typeof policy === "object" ? policy : {};
  const parts = ["at least " + (Number(p.min_length) > 0 ? Number(p.min_length) : 12) + " characters"];
  if (p.reject_common !== false) parts.push("not a common password");
  if (p.reject_username !== false) parts.push("not your user name");
  const text = parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : parts[0];
  return text.charAt(0).toUpperCase() + text.slice(1) + ".";
}

// Which field a refusal of this page is about, with the words to put under it. A 401
// here means the password or the code that proves who is asking was not right.
// Exported for tests.
export function proofProblem(err, field) {
  if (!err) return null;
  if (err.code === "weak_password") return { new_password: sentence(err.message) };
  if (err.status === 401 || err.code === "unauthenticated") return { [field]: sentence(err.message) };
  const named = err.details && err.details.field;
  return named ? { [named]: sentence(err.message) } : null;
}

function browserText(agent) {
  const text = String(agent || "").trim();
  return text === "" ? "Unknown" : text.length > 60 ? text.slice(0, 57) + "\u2026" : text;
}

export function render(ctx) {
  const me = ctx.store.get("me") || {};
  const user = me.user || {};
  const el = h("div", { class: "page account-page" }, pageHead({ title: "Account", subtitle: "Your own sign-in: two-step sign-in, password and sessions." }));
  let left = false;

  const fieldErrors = (err, field) => {
    const problem = proofProblem(err, field);
    return problem ? Object.assign(err, { details: { fields: problem } }) : err;
  };

  // ------------------------------------------------------------------ who
  const roles = (me.roles || []).map((role) => role.name || role.id).filter(Boolean);
  el.appendChild(
    section(
      "You",
      kvList([
        { key: "Name", value: user.display_name || user.name || "\u2013" },
        { key: "Signs in as", value: user.username || user.email || "\u2013" },
        { key: "Email", value: user.email || "\u2013" },
        { key: "Roles", value: roles.length ? roles.join(", ") : "None" },
      ]),
    ),
  );

  // ------------------------------------------------------------------ two-step sign-in
  const mfaSlot = h("div", { class: "stack account-mfa" }, skeleton({ lines: 3, label: "Reading two-step sign-in" }));
  el.appendChild(section("Two-step sign-in", mfaSlot));

  // A code proves it is still the same person: the form of every change to the step.
  function codeForm(o) {
    const code = input({ label: o.label || "Code from your authenticator app", name: "code", autocomplete: "one-time-code", required: true, hint: o.hint });
    const body = form({
      submitLabel: o.submitLabel,
      failLabel: o.failLabel,
      danger: o.danger,
      fields: [code],
      secondary: { label: "Cancel", onClick: () => loadMfa() },
      validate: (values) => (String(values.code || "").trim() === "" ? { code: "Enter the 6-digit code your authenticator app shows, or a recovery code." } : null),
      onSubmit: async (values) => {
        let answer;
        try {
          answer = await o.send(String(values.code).trim());
        } catch (err) {
          code.setValue("");
          throw fieldErrors(err, "code");
        }
        o.onDone(answer || {});
      },
    });
    queueMicrotask(() => code.control.focus());
    return body;
  }

  // The codes, shown once, with the way back to the summary.
  function showCodes(codes, lead) {
    const done = button({ label: "I saved them", variant: "primary", onClick: () => loadMfa() });
    mfaSlot.replaceChildren(notice(lead, { tone: "ok" }), h("p", { class: "muted" }, "Each code signs you in once when you cannot use your authenticator app. They are not shown again, so keep them somewhere safe."), recoveryCodesBlock(codes), h("div", { class: "row" }, done));
    done.focus();
  }

  // Turning it on: the password first, then the key and the first code.
  function startEnroll() {
    const password = input({ label: "Your password", name: "password", type: "password", autocomplete: "current-password", required: true, hint: "To confirm it is you." });
    const body = form({
      submitLabel: "Continue",
      failLabel: "Could not start the set-up",
      fields: [password],
      secondary: { label: "Cancel", onClick: () => loadMfa() },
      onSubmit: async (values) => {
        let setup;
        try {
          setup = await ctx.api.mfaEnroll({ password: values.password }, QUIET);
        } catch (err) {
          password.setValue("");
          throw fieldErrors(err, "password");
        }
        mfaSlot.replaceChildren(
          setupInstructions(setup),
          codeForm({
            label: "Code",
            submitLabel: "Turn on two-step sign-in",
            failLabel: "Could not confirm the code",
            send: (code) => ctx.api.mfaEnrollConfirm({ code: code.replace(/\s+/g, "") }, QUIET),
            onDone: (answer) => {
              toast("Two-step sign-in is on.", { kind: "success" });
              showCodes(answer.recovery_codes || [], "Two-step sign-in is on. Save your recovery codes now.");
            },
          }),
        );
      },
    });
    mfaSlot.replaceChildren(h("p", null, "You will need an authenticator app on your phone. After your password, signing in will ask for the 6-digit code the app shows."), body);
    password.control.focus();
  }

  function newCodes() {
    mfaSlot.replaceChildren(
      h("p", null, "New recovery codes replace the ones you have: the old codes stop working at once."),
      codeForm({
        submitLabel: "Make new recovery codes",
        failLabel: "Could not make new codes",
        send: (code) => ctx.api.mfaRecoveryCodes({ code }, QUIET),
        onDone: (answer) => showCodes(answer.recovery_codes || [], "These are your new recovery codes. The old ones no longer work."),
      }),
    );
  }

  function turnOff() {
    mfaSlot.replaceChildren(
      notice("Without the second step, your password alone signs you in.", { tone: "warn" }),
      codeForm({
        submitLabel: "Turn off two-step sign-in",
        failLabel: "Could not turn it off",
        danger: true,
        send: (code) => ctx.api.mfaDisable({ code }, QUIET),
        onDone: () => {
          toast("Two-step sign-in is off.", { kind: "success" });
          loadMfa();
        },
      }),
    );
  }

  function drawMfa(status) {
    const s = status || {};
    if (s.exempt) {
      mfaSlot.replaceChildren(h("p", null, badge("Handled by your identity provider", { tone: "info" })), h("p", { class: "muted" }, "You sign in through single sign-on, so a second step is asked for there, not here."));
      return;
    }
    if (!s.enabled) {
      const on = button({ label: "Turn on two-step sign-in", variant: "primary", icon: "shield", onClick: startEnroll });
      mfaSlot.replaceChildren(
        h("p", null, badge("Off", { tone: s.required ? "warn" : "neutral" }), " Signing in takes your password only."),
        s.required ? notice("This workspace requires two-step sign-in. Turn it on here, or you will be asked to set it up the next time you sign in.", { tone: "warn" }) : h("p", { class: "muted" }, "With it on, signing in also asks for a code from an authenticator app, so a stolen password is not enough."),
        h("div", { class: "row" }, on),
      );
      return;
    }
    const left2 = Number(s.recovery_codes_left) || 0;
    replace(
      mfaSlot,
      h("p", null, badge("On", { tone: "ok" }), " Signing in asks for a code from your authenticator app."),
      kvList([
        { key: "Turned on", value: s.confirmed_at ? exactTime(s.confirmed_at) : "\u2013" },
        { key: "Last used", value: s.last_used_at ? exactTime(s.last_used_at) : "Not yet" },
        { key: "Recovery codes left", value: formatNumber(left2) + (left2 <= 2 ? " (make new ones soon)" : "") },
      ]),
      s.required ? h("p", { class: "muted" }, "This workspace requires two-step sign-in, so it cannot be turned off here.") : null,
      h("div", { class: "row" }, button({ label: "New recovery codes", onClick: newCodes }), s.required ? null : button({ label: "Turn off", variant: "danger", onClick: turnOff })),
    );
  }

  async function loadMfa() {
    mfaSlot.replaceChildren(skeleton({ lines: 3, label: "Reading two-step sign-in" }));
    try {
      const status = await ctx.api.getMfaStatus(undefined, { cancelKey: "account-mfa" });
      if (!left) drawMfa(status);
    } catch (err) {
      if (err.cancelled || left) return;
      mfaSlot.replaceChildren(notice("Could not read two-step sign-in: " + why(err), { tone: "danger", action: { label: "Retry", onClick: loadMfa } }));
    }
  }

  // ------------------------------------------------------------------ password
  const passwordSlot = h("div", { class: "stack account-password" });
  el.appendChild(section("Password", passwordSlot));

  function drawPassword(policy) {
    if (user.auth && user.auth !== "password") {
      passwordSlot.replaceChildren(h("p", { class: "muted" }, "You sign in through single sign-on, so there is no password to change here."));
      return;
    }
    const current = input({ label: "Current password", name: "current_password", type: "password", autocomplete: "current-password", required: true });
    const next = input({ label: "New password", name: "new_password", type: "password", autocomplete: "new-password", required: true, hint: policyText(policy) });
    const again = input({ label: "New password again", name: "confirm", type: "password", autocomplete: "new-password", required: true });
    const least = policy && Number(policy.min_length) > 0 ? Number(policy.min_length) : 12;
    const body = form({
      submitLabel: "Change password",
      failLabel: "Could not change the password",
      fields: [current, next, again],
      validate: (values) => {
        if (String(values.new_password || "").length < least) return { new_password: "Use at least " + least + " characters. A few unrelated words work well." };
        if (values.new_password !== values.confirm) return { confirm: "The two passwords are different." };
        if (values.new_password === values.current_password) return { new_password: "The new password is the same as the current one." };
        return null;
      },
      onSubmit: async (values) => {
        let answer;
        try {
          answer = await ctx.api.changePassword({ current_password: values.current_password, new_password: values.new_password }, QUIET);
        } catch (err) {
          const shown = fieldErrors(err, "current_password");
          // A refused password comes with the rules, so the next try can pass.
          if (err.code === "weak_password") shown.details.fields.new_password += " The rules here: " + policyText(policy).replace(/^./, (c) => c.toLowerCase());
          throw shown;
        }
        for (const field of [current, next, again]) field.setValue("");
        const ended = Number(answer && answer.sessions_ended) || 0;
        toast("Password changed." + (ended ? " " + plural(ended, "other session was", "other sessions were") + " signed out." : ""), { kind: "success" });
        loadSessions();
      },
    });
    passwordSlot.replaceChildren(h("p", { class: "muted" }, "Changing it signs out your other sessions; this one stays."), body);
  }

  // ------------------------------------------------------------------ sessions
  const sessionsSlot = h("div", { class: "stack account-sessions" }, skeleton({ lines: 3, label: "Reading your sessions" }));
  el.appendChild(section("Your sessions", sessionsSlot));

  async function endOne(row, target) {
    target.disabled = true;
    try {
      await ctx.api.deleteSession(row.id);
      toast("Session ended.", { kind: "success" });
      loadSessions();
    } catch (err) {
      target.disabled = false;
      toast("Could not end the session: " + why(err), { kind: "error" });
    }
  }

  async function endOthers(target) {
    const ok = await confirmDialog({ title: "Sign out everywhere else?", body: "Every other browser and device signed in as you is signed out. This session stays.", actionLabel: "Sign out the others" });
    if (!ok) return;
    target.disabled = true;
    try {
      const answer = await ctx.api.revokeOtherSessions();
      const ended = Number(answer && answer.revoked) || 0;
      toast(ended ? plural(ended, "other session was", "other sessions were") + " signed out." : "There was no other session to sign out.", { kind: "success" });
      loadSessions();
    } catch (err) {
      target.disabled = false;
      toast("Could not sign out the other sessions: " + why(err), { kind: "error" });
    }
  }

  // `read`: what was read of the list (lib/listing.js). One that is not all of it says so
  // and is not counted as "your sessions".
  function drawSessions(items, read) {
    const whole = !read || read.complete !== false;
    const rows = items.slice().sort((a, b) => Number(Boolean(b.current)) - Number(Boolean(a.current)));
    const others = rows.filter((row) => !row.current).length;
    const list = table({
      label: "Your sessions",
      rows,
      virtual: false,
      columns: [
        { key: "started_at", label: "Signed in", width: 150, render: (row) => (row.started_at ? exactTime(row.started_at) : "\u2013") },
        { key: "last_seen_at", label: "Last used", width: 110, render: (row) => (row.current ? badge("This session", { tone: "accent" }) : timeAgo(row.last_seen_at)) },
        { key: "ip", label: "Address", width: 130, mono: true, render: (row) => row.ip || "\u2013" },
        { key: "user_agent", label: "Browser", primary: true, render: (row) => h("span", { class: "truncate", title: row.user_agent || "" }, browserText(row.user_agent)) },
        { key: "via", label: "Through", width: 100, optional: 1, render: (row) => (row.via === "password" ? "Password" : row.via === "oidc" ? "Single sign-on" : row.via || "\u2013") },
        { key: "actions", label: "Actions", labelHidden: true, width: 80, align: "right", render: (row) => (row.current ? "" : button({ label: "End", size: "sm", ariaLabel: "End the session from " + (row.ip || "an unknown address") + " signed in " + (row.started_at || ""), onClick: (event) => { event.stopPropagation(); endOne(row, event.currentTarget); } })) },
      ],
    });
    replace(
      sessionsSlot,
      listCut(read, "session", "sessions", { onMore: () => loadSessions(read) }),
      h("p", { class: "muted" }, (whole ? "" : "Of these, ") + plural(rows.length, "session is", "sessions are") + " signed in as you." + (others ? "" : " This is the only one.")),
      list,
      others ? h("div", { class: "row" }, button({ label: "Sign out everywhere else", onClick: (event) => endOthers(event.currentTarget) })) : null,
    );
  }

  async function loadSessions(from) {
    try {
      // A role that may read users is answered everyone's sessions: ask for its own.
      const query = Object.assign({ limit: 200 }, ctx.can("users:read") && user.id ? { user_id: user.id } : {});
      const found = await everyPage((page) => ctx.api.listSessions(page, { cancelKey: "account-sessions" }), { query, from: from && from.cursor ? from : null });
      if (left) return;
      drawSessions(((found && found.items) || []).filter((row) => !user.id || !row.user_id || row.user_id === user.id), found);
    } catch (err) {
      if (err.cancelled || left) return;
      sessionsSlot.replaceChildren(notice("Could not read your sessions: " + why(err), { tone: "danger", action: { label: "Retry", onClick: () => loadSessions() } }));
    }
  }

  loadMfa();
  drawPassword(null);
  ctx.api.getAuthStatus(undefined, { cancelKey: "account-status" }).then(
    (status) => {
      if (!left && status && status.password_policy) drawPassword(status.password_policy);
    },
    () => {},
  );
  loadSessions();

  return {
    el,
    destroy() {
      left = true;
      for (const key of ["account-mfa", "account-sessions", "account-status"]) ctx.api.cancel(key);
    },
  };
}
