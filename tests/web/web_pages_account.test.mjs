// pages/account: the signed-in person's own sign-in. Two-step sign-in (turn on, new
// recovery codes, turn off), the password, and their sessions. The answers are the
// real server's (web/mock, written by web/mockgen/capture_more.py `_account`).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire, type, findByText } from "./fakedom.mjs";
import { WEB, fixture, a11yProblems } from "./helpers.mjs";
import { me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const account = await import(join(WEB, "pages", "account", "index.js"));
const twostep = await import(join(WEB, "pages", "auth", "twostep.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const { ROUTES } = await import(join(WEB, "routes.js"));
const STATUS = fixture("GET_v1_auth_status.json");
const OFF = fixture("GET_v1_auth_mfa.json");
const ON = Object.assign({}, OFF, { enabled: true, method: "totp", confirmed_at: "2026-12-20T09:00:00Z", last_used_at: "2026-12-24T08:00:00Z", recovery_codes_left: 2, session_passed: true });
const SESSIONS = fixture("GET_v1_sessions.json");
const WRONG_CODE = fixture("_second_step.json").wrong_code;
const refuse = (status, code, message) => errorFromResponse(status, { error: { code, message } }, "POST", "/v1/auth/x");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
const errorUnder = (root, name) => { const field = root.querySelector('[name="' + name + '"]'); const p = document.getElementById(field.id + "-error"); return p.hidden ? "" : textOf(p); };

async function open(api, options) {
  const who = me("analyst");
  const mine = SESSIONS.items.map((item, i) => Object.assign({}, item, { user_id: who.user.id, user: who.user.username, current: i === 0, ip: i === 0 ? "198.51.100.7" : "203.0.113.9", user_agent: i === 0 ? "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0" : null }));
  const base = { getMfaStatus: async () => OFF, getAuthStatus: async () => STATUS, listSessions: async () => ({ items: mine, next: null, total: mine.length }) };
  const out = await mount(document, account, Object.assign({ path: "/account", me: who, api: Object.assign(base, api || {}) }, options || {}));
  await tick(8);
  return Object.assign(out, { who, mine });
}

test("the account page is open to every signed-in person and says who they are", async () => {
  const route = ROUTES.find((r) => r.path === "/account");
  assert.ok(route && !route.permissions && !route.public, "no permission is asked for, but a session is");
  const { el, who, calls } = await open({});
  assert.equal(textOf(el.querySelector("h1")), "Account");
  assert.match(textOf(sectionOf(el, "You")), new RegExp("Signs in as\\s*" + who.user.username + ".*Roles\\s*analyst"));
  assert.deepEqual(el.querySelectorAll("section h2").map((h2) => textOf(h2)), ["You", "Two-step sign-in", "Password", "Your sessions"]);
  // The analyst cannot read users, so no user_id is sent: the server answers their own.
  assert.deepEqual(calls("listSessions")[0].args[0], { limit: 200 });
  assert.deepEqual(a11yProblems(document), []);
  // A role that may read users is answered everyone's sessions: it asks for its own.
  const admin = me("admin");
  const all = await open({ listSessions: async () => SESSIONS }, { me: admin });
  assert.deepEqual(all.calls("listSessions")[0].args[0], { limit: 200, user_id: admin.user.id });
  const shown = all.el.querySelectorAll('table[aria-label="Your sessions"] tbody tr[data-index]');
  assert.equal(shown.length, SESSIONS.items.filter((item) => item.user_id === admin.user.id).length, "another person's session is never listed as yours");
});

test("two-step sign-in: turned on with the password, the key as text and a first code; the recovery codes are shown once", async () => {
  const SETUP = fixture("POST_v1_auth_mfa_enroll.json");
  const DONE = fixture("POST_v1_auth_mfa_enroll_confirm.json");
  let status = OFF;
  let mode = "wrong";
  const { el, calls } = await open({
    getMfaStatus: async () => status,
    mfaEnroll: async () => {
      if (mode === "wrong") throw refuse(401, "unauthenticated", "the current password is not right");
      return SETUP;
    },
    mfaEnrollConfirm: async () => {
      if (mode === "badcode") throw errorFromResponse(WRONG_CODE.status, WRONG_CODE.body, "POST", "/v1/auth/mfa/enroll/confirm");
      status = ON;
      return DONE;
    },
  });
  const block = sectionOf(el, "Two-step sign-in");
  assert.match(textOf(block), /Off\s*Signing in takes your password only\./);
  fire(findByText(block, "Turn on two-step sign-in", "button"), "click");
  // The password proves who is asking; a wrong one is said under the field and does
  // not sign the person out (the call is made with quiet401).
  type(block.querySelector('[name="password"]'), "nope");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(calls("mfaEnroll")[0].args, [{ password: "nope" }, { quiet401: true }]);
  assert.equal(errorUnder(block, "password"), "The current password is not right.");
  mode = "badcode";
  type(block.querySelector('[name="password"]'), "the password");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  // The key is text to type or copy; no picture.
  assert.equal(textOf(block.querySelector("[data-secret]")), twostep.groupedKey(SETUP.secret));
  assert.ok(textOf(block).includes(SETUP.otpauth_uri));
  assert.equal(block.querySelectorAll("img, canvas").length, 0);
  assert.deepEqual(a11yProblems(document), []);
  type(block.querySelector('[name="code"]'), "000000");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  assert.match(errorUnder(block, "code"), /^That code is not right or was already used/);
  mode = "right";
  type(block.querySelector('[name="code"]'), "123 456");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(calls("mfaEnrollConfirm").at(-1).args, [{ code: "123456" }, { quiet401: true }]);
  assert.deepEqual(block.querySelectorAll(".auth-recovery-codes li").map((li) => textOf(li)), DONE.recovery_codes);
  assert.match(textOf(block), /They are not shown again/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(block, "I saved them", "button"), "click");
  await tick(8);
  assert.match(textOf(block), /On\s*Signing in asks for a code from your authenticator app\./);
  assert.equal(block.querySelectorAll(".auth-recovery-codes").length, 0, "the codes are gone from the page");
});

test("two-step sign-in that is on: new recovery codes and turning it off both take a code", async () => {
  const CODES = fixture("POST_v1_auth_mfa_recovery-codes.json");
  let status = ON;
  const { el, calls } = await open({
    getMfaStatus: async () => status,
    mfaRecoveryCodes: async () => CODES,
    mfaDisable: async () => { status = OFF; return fixture("POST_v1_auth_mfa_disable.json"); },
  });
  const block = sectionOf(el, "Two-step sign-in");
  assert.match(textOf(block), /Recovery codes left\s*2 \(make new ones soon\)/);
  fire(findByText(block, "New recovery codes", "button"), "click");
  assert.match(textOf(block), /the old codes stop working at once/);
  fire(block.querySelector("form"), "submit");
  await tick(5);
  assert.equal(errorUnder(block, "code"), "Enter the 6-digit code your authenticator app shows, or a recovery code.");
  type(block.querySelector('[name="code"]'), "123456");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(calls("mfaRecoveryCodes")[0].args, [{ code: "123456" }, { quiet401: true }]);
  assert.deepEqual(block.querySelectorAll(".auth-recovery-codes li").map((li) => textOf(li)), CODES.recovery_codes);
  fire(findByText(block, "I saved them", "button"), "click");
  await tick(8);

  fire(findByText(block, "Turn off", "button"), "click");
  assert.match(textOf(block), /Without the second step, your password alone signs you in\./);
  // Cancel goes back to the summary and sends nothing.
  fire(findByText(block, "Cancel", "button"), "click");
  await tick(8);
  assert.equal(calls("mfaDisable").length, 0);
  fire(findByText(block, "Turn off", "button"), "click");
  type(block.querySelector('[name="code"]'), "654321");
  fire(block.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(calls("mfaDisable")[0].args, [{ code: "654321" }, { quiet401: true }]);
  assert.match(textOf(toasts(document)), /Two-step sign-in is off\./);
  assert.match(textOf(block), /Off\s*Signing in takes your password only\./);
  assert.deepEqual(a11yProblems(document), []);

  // Where the workspace requires the step it cannot be turned off, and that is said.
  const required = await open({ getMfaStatus: async () => Object.assign({}, ON, { required: true }) });
  const forced = sectionOf(required.el, "Two-step sign-in");
  assert.equal(Boolean(findByText(forced, "Turn off", "button")), false);
  assert.match(textOf(forced), /This workspace requires two-step sign-in, so it cannot be turned off here\./);
  const due = await open({ getMfaStatus: async () => Object.assign({}, OFF, { required: true }) });
  assert.match(textOf(sectionOf(due.el, "Two-step sign-in")), /This workspace requires two-step sign-in\. Turn it on here/);
  // A person who signs in through single sign-on has nothing to set here.
  const sso = await open({ getMfaStatus: async () => Object.assign({}, OFF, { exempt: true }) });
  assert.match(textOf(sectionOf(sso.el, "Two-step sign-in")), /Handled by your identity provider/);
  assert.equal(sectionOf(sso.el, "Two-step sign-in").querySelectorAll("button").length, 0);
});

test("the password: the server's policy is shown, its refusals land under the right field, and success says what ended", async () => {
  assert.equal(account.policyText(STATUS.password_policy), "At least 12 characters, not a common password and not your user name.");
  assert.equal(account.policyText({ min_length: 16, reject_common: false, reject_username: false }), "At least 16 characters.");
  let mode = "weak";
  const { el, calls } = await open({
    changePassword: async () => {
      if (mode === "weak") throw refuse(400, "weak_password", "password is one of the most common passwords; choose something else");
      if (mode === "wrong") throw refuse(401, "unauthenticated", "the current password is not right");
      return fixture("POST_v1_auth_password.json");
    },
  });
  const block = sectionOf(el, "Password");
  assert.match(textOf(block), /At least 12 characters, not a common password and not your user name\./);
  const fill = (current, next, again) => {
    type(block.querySelector('[name="current_password"]'), current);
    type(block.querySelector('[name="new_password"]'), next);
    type(block.querySelector('[name="confirm"]'), again === undefined ? next : again);
  };
  const submit = async () => { fire(block.querySelector("form"), "submit"); await tick(8); };
  fill("old one", "short");
  await submit();
  assert.equal(errorUnder(block, "new_password"), "Use at least 12 characters. A few unrelated words work well.");
  fill("old one", "correct horse battery", "correct horse batterx");
  await submit();
  assert.equal(errorUnder(block, "confirm"), "The two passwords are different.");
  assert.equal(calls("changePassword").length, 0);

  fill("old one", "password1234");
  await submit();
  assert.deepEqual(calls("changePassword")[0].args, [{ current_password: "old one", new_password: "password1234" }, { quiet401: true }]);
  assert.equal(errorUnder(block, "new_password"), "Password is one of the most common passwords; choose something else. The rules here: at least 12 characters, not a common password and not your user name.");
  mode = "wrong";
  fill("not it", "correct horse battery");
  await submit();
  assert.equal(errorUnder(block, "current_password"), "The current password is not right.");
  mode = "right";
  fill("old one", "correct horse battery");
  await submit();
  assert.match(textOf(toasts(document)), /Password changed\. 1 other session was signed out\./);
  assert.equal(block.querySelector('[name="new_password"]').value, "", "nothing of the password stays on the page");
  assert.deepEqual(a11yProblems(document), []);

  // A person without a password (single sign-on) is not shown the form.
  const who = me("analyst");
  const sso = await open({}, { me: Object.assign({}, who, { user: Object.assign({}, who.user, { auth: "oidc" }) }) });
  assert.equal(sectionOf(sso.el, "Password").querySelector("form"), null);
  assert.match(textOf(sectionOf(sso.el, "Password")), /single sign-on, so there is no password to change here/);
});

test("sessions: this one is marked, another can be ended, and all others at once after a confirmation", async () => {
  const sent = [];
  const { el, mine } = await open({
    deleteSession: async (id) => { sent.push(["end", id]); return { deleted: true, id }; },
    revokeOtherSessions: async () => { sent.push(["others"]); return fixture("POST_v1_auth_sessions_revoke-others.json"); },
  });
  const block = sectionOf(el, "Your sessions");
  const rows = block.querySelectorAll("tbody tr[data-index]");
  assert.equal(rows.length, mine.length);
  assert.match(textOf(rows[0]), /This session\s*198\.51\.100\.7\s*Mozilla\/5\.0/);
  assert.equal(rows[0].querySelectorAll("button").length, 0, "the session in use has no End button");
  assert.match(textOf(rows[1]), /203\.0\.113\.9\s*Unknown/);
  // The table fits the page at both widths the app is checked at.
  const wrap = block.querySelector(".table-wrap");
  for (const width of [999, 895]) assert.ok(wrap.fit(width) <= width, "fits " + width + " (needs " + wrap.fit(width) + ")");
  wrap.fit(0);
  assert.deepEqual(a11yProblems(document), []);

  fire(rows[1].querySelector("button"), "click");
  await tick(8);
  assert.deepEqual(sent[0], ["end", mine[1].id]);
  assert.match(textOf(toasts(document)), /Session ended\./);

  fire(findByText(sectionOf(el, "Your sessions"), "Sign out everywhere else", "button"), "click");
  await tick(5);
  const dialog = overlays(document).querySelector('[role="dialog"], [role="alertdialog"]');
  assert.match(textOf(dialog), /Every other browser and device signed in as you is signed out\. This session stays\./);
  assert.equal(sent.length, 1, "nothing is sent before the confirmation");
  fire(findByText(dialog, "Sign out the others", "button"), "click");
  await tick(8);
  assert.deepEqual(sent[1], ["others"]);
  assert.match(textOf(toasts(document)), /1 other session was signed out\./);

  // One session only: no button to end others, and a failed read can be retried.
  const one = await open({ listSessions: async () => ({ items: [Object.assign({}, mine[0])], next: null, total: 1 }) });
  assert.match(textOf(sectionOf(one.el, "Your sessions")), /1 session is signed in as you\. This is the only one\./);
  assert.equal(Boolean(findByText(sectionOf(one.el, "Your sessions"), "Sign out everywhere else", "button")), false);
  const broken = await open({ listSessions: async () => { throw refuse(503, "unavailable", "The metadata store is not reachable."); } });
  assert.match(textOf(sectionOf(broken.el, "Your sessions")), /Could not read your sessions: The metadata store is not reachable\./);
  assert.ok(findByText(sectionOf(broken.el, "Your sessions"), "Retry", "button"));
});
