// pages/auth: the second step of signing in. A code from an authenticator app or a
// recovery code, and the set-up at the first sign-in where the workspace requires the
// step. Every answer here is what the real server gave (web/mock/_second_step.json and
// the POST_v1_auth_mfa_* fixtures, written by web/mockgen/capture_more.py `_account`).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire, type, findByText, same } from "./fakedom.mjs";
import { WEB, fixture, makeCtx, a11yProblems } from "./helpers.mjs";

const { document } = installDom();
const login = await import(join(WEB, "pages", "auth", "login.js"));
const twostep = await import(join(WEB, "pages", "auth", "twostep.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const STATUS = fixture("GET_v1_auth_status.json");
const SECOND = fixture("_second_step.json");
const refused = (name, path) => errorFromResponse(SECOND[name].status, SECOND[name].body, "POST", path || "/v1/auth/login");
const NEXT = "#/alerts?status=new";

const pages = [];

async function open(api) {
  while (pages.length) pages.pop().destroy();
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
  const tokens = [];
  const ctx = await makeCtx({ api: Object.assign({ getAuthStatus: async () => STATUS, setCsrfToken: (token) => tokens.push(token) }, api), me: null, path: "/login", query: { next: NEXT } });
  ctx.store.set("me", null);
  const signedIn = [];
  ctx.session.signedIn = async (next) => { signedIn.push(next); };
  const out = login.render(ctx);
  const el = out.el || out;
  if (out.destroy) pages.push(out);
  document.getElementById("app").appendChild(el);
  await tick(10);
  const field = (name) => el.querySelector('[name="' + name + '"]');
  const errorOf = (name) => { const p = document.getElementById(field(name).id + "-error"); return p.hidden ? "" : textOf(p); };
  const submit = async () => { fire(el.querySelector("form"), "submit"); await tick(10); };
  const password = async () => {
    type(field("email"), "demo-analyst");
    type(field("password"), "the password");
    await submit();
  };
  return { ctx, el, field, errorOf, submit, password, signedIn, tokens, callsTo: (name) => ctx.calls.filter((c) => c.name === name) };
}

test("a sign-in that needs a second step says which, and the client keeps what comes next", () => {
  // The server's 403 carries the next step beside the error; lib/api.js keeps it.
  const verify = refused("verify");
  assert.equal(verify.status, 403);
  assert.equal(verify.code, "mfa_required");
  assert.deepEqual(Object.keys(verify.details.mfa).sort(), ["csrf_token", "expires_in", "methods", "next", "required", "step"]);
  assert.deepEqual(verify.details.mfa.next, { method: "POST", path: "/v1/auth/mfa/verify" });
  assert.deepEqual(twostep.secondStep(verify), { step: "verify", csrfToken: SECOND.verify.body.mfa.csrf_token, expiresIn: 300 });
  const enroll = refused("enroll");
  assert.equal(enroll.code, "mfa_enrollment_required");
  assert.deepEqual(enroll.details.mfa.next, { method: "POST", path: "/v1/auth/mfa/setup" });
  assert.equal(twostep.secondStep(enroll).step, "enroll");
  // Any other refusal is not a second step.
  assert.equal(twostep.secondStep(errorFromResponse(401, { error: { code: "unauthenticated", message: "invalid user name or password" } })), null);
  assert.equal(twostep.secondStep(null), null);

  // The two 401s of the step differ only in their words: a code to type again, or a
  // step that is over.
  assert.deepEqual(twostep.stepProblem(refused("wrong_code", "/v1/auth/mfa/verify")), { field: "That code is not right or was already used; wait for the next code in your authenticator app, or use a recovery code." });
  assert.deepEqual(twostep.stepProblem(refused("expired", "/v1/auth/mfa/verify")), { restart: true, message: "This sign-in has expired or was already used. Start again with your password." });
  assert.equal(twostep.stepProblem(errorFromResponse(503, { error: { code: "unavailable", message: "The metadata store is not reachable." } })), null);
  assert.equal(twostep.expiryText(300), "This step stays open for 5 minutes.");
  assert.equal(twostep.expiryText(60), "This step stays open for 1 minute.");
  assert.equal(twostep.expiryText(0), "");
  assert.equal(twostep.groupedKey("JBSWY3DPEHPK3PXP"), "JBSW Y3DP EHPK 3PXP");
});

test("signing in with a code: wrong codes stay on the step, a recovery code works, then the app opens", async () => {
  let mode = "wrong";
  const s = await open({
    login: async () => { throw refused("verify"); },
    mfaVerify: async () => {
      if (mode === "wrong") throw refused("wrong_code", "/v1/auth/mfa/verify");
      return fixture("POST_v1_auth_mfa_verify.json");
    },
  });
  await s.password();
  // The same card now asks for the code; the password form is gone.
  assert.equal(textOf(s.el.querySelector("h1")), "Enter your sign-in code");
  assert.equal(s.field("password"), null);
  assert.match(textOf(s.el), /Your password is right\. Open your authenticator app and enter the code it shows for Trailgrep\./);
  assert.match(textOf(s.el), /This step stays open for 5 minutes\./);
  // The requests of this step carry the token that came with the refusal.
  assert.deepEqual(s.tokens, [SECOND.verify.body.mfa.csrf_token]);
  const code = s.field("code");
  same(document.activeElement, code, "the code field has focus");
  assert.equal(code.getAttribute("autocomplete"), "one-time-code");
  assert.equal(code.getAttribute("inputmode"), "numeric");
  assert.deepEqual(a11yProblems(document), []);

  await s.submit();
  assert.equal(s.errorOf("code"), "Enter the 6-digit code your authenticator app shows.");
  type(code, "12345");
  await s.submit();
  assert.equal(s.errorOf("code"), "The code is 6 digits. If you want to use a recovery code, choose that below.");
  assert.equal(s.callsTo("mfaVerify").length, 0, "nothing is sent until the code can be one");

  // A wrong code: the server's words under the field, and the step stays.
  type(code, "000 000");
  await s.submit();
  assert.deepEqual(s.callsTo("mfaVerify")[0].args, [{ code: "000000" }, { quiet401: true }]);
  assert.equal(s.errorOf("code"), "That code is not right or was already used; wait for the next code in your authenticator app, or use a recovery code.");
  assert.equal(code.value, "", "the wrong code is cleared");
  assert.equal(textOf(s.el.querySelector("h1")), "Enter your sign-in code");
  assert.deepEqual(s.signedIn, []);

  // A recovery code goes in the same field and to the same route, as typed.
  fire(findByText(s.el, "Use a recovery code instead", "button"), "click");
  assert.match(textOf(s.el.querySelector('label[for="' + code.id + '"]')), /^Recovery code/);
  assert.equal(code.getAttribute("inputmode"), "text");
  assert.equal(s.errorOf("code"), "");
  assert.ok(findByText(s.el, "Use the authenticator app instead", "button"));
  await s.submit();
  assert.equal(s.errorOf("code"), "Enter one of your recovery codes.");
  mode = "right";
  type(code, " abcd-efgh-jkmn-pq22 ");
  await s.submit();
  assert.deepEqual(s.callsTo("mfaVerify").at(-1).args, [{ code: "abcd-efgh-jkmn-pq22" }, { quiet401: true }]);
  // The session has started: its token replaces the step's, and the app opens where
  // the person was going.
  assert.equal(s.tokens.at(-1), fixture("POST_v1_auth_mfa_verify.json").csrf_token);
  assert.deepEqual(s.signedIn, [NEXT]);
  assert.deepEqual(a11yProblems(document), []);
});

test("a step that is over goes back to the password form and says why", async () => {
  const s = await open({
    login: async () => { throw refused("verify"); },
    mfaVerify: async () => { throw refused("expired", "/v1/auth/mfa/verify"); },
  });
  await s.password();
  type(s.field("code"), "123456");
  await s.submit();
  assert.equal(textOf(s.el.querySelector("h1")), "Sign in");
  assert.ok(s.field("password"), "the password form is back");
  assert.equal(s.field("password").value, "", "the password is not kept");
  assert.equal(textOf(s.el.querySelector(".notice")), "This sign-in has expired or was already used. Start again with your password.");
  assert.deepEqual(s.signedIn, []);
  assert.deepEqual(a11yProblems(document), []);

  // The person can also go back on their own; nothing is said then.
  await s.password();
  assert.equal(textOf(s.el.querySelector("h1")), "Enter your sign-in code");
  fire(findByText(s.el, "Start again with your password", "button"), "click");
  assert.equal(textOf(s.el.querySelector("h1")), "Sign in");
  assert.equal(Boolean(s.el.querySelector(".notice")), false);
  // Another problem is shown as it is, on the step.
  const down = await open({
    login: async () => { throw refused("verify"); },
    mfaVerify: async () => { throw errorFromResponse(503, { error: { code: "unavailable", message: "The metadata store is not reachable." } }, "POST", "/v1/auth/mfa/verify"); },
  });
  await down.password();
  type(down.field("code"), "123456");
  await down.submit();
  assert.match(textOf(down.el.querySelector(".error-panel")), /Could not verify the code.*The metadata store is not reachable\./);
  assert.equal(textOf(down.el.querySelector("h1")), "Enter your sign-in code");
});

test("the first sign-in where the step is required: the key as text, the first code, the recovery codes once", async () => {
  const SETUP = fixture("POST_v1_auth_mfa_setup.json");
  const DONE = fixture("POST_v1_auth_mfa_setup_confirm.json");
  assert.equal(DONE.recovery_codes.length, 10);
  let mode = "wrong";
  const s = await open({
    login: async () => { throw refused("enroll"); },
    mfaSetup: async () => SETUP,
    mfaSetupConfirm: async () => {
      if (mode === "wrong") throw refused("wrong_code", "/v1/auth/mfa/setup/confirm");
      return DONE;
    },
  });
  await s.password();
  await tick(5);
  assert.equal(textOf(s.el.querySelector("h1")), "Set up two-step sign-in");
  assert.deepEqual(s.tokens, [SECOND.enroll.body.mfa.csrf_token]);
  assert.deepEqual(s.callsTo("mfaSetup")[0].args, [undefined, { quiet401: true }]);
  // The key and the address are text to type or copy: there is no picture to scan.
  assert.equal(textOf(s.el.querySelector("[data-secret]")), twostep.groupedKey(SETUP.secret));
  assert.ok(textOf(s.el).includes(SETUP.otpauth_uri));
  assert.equal(s.el.querySelectorAll("img, canvas").length, 0);
  assert.equal(s.el.querySelectorAll('a[href^="otpauth:"]').length, 0, "the address is text, not a link");
  assert.ok(textOf(s.el).includes("Account: " + SETUP.account + ". Issuer: " + SETUP.issuer + ". Time-based, 6 digits, a new code every 30 seconds, SHA1."));
  assert.ok(s.el.querySelector('button[aria-label="Copy the setup key"]'));
  assert.equal(Boolean(findByText(s.el, "Use a recovery code instead", "button")), false, "there are no recovery codes yet");
  same(document.activeElement, s.field("code"));
  assert.deepEqual(a11yProblems(document), []);

  type(s.field("code"), "000000");
  await s.submit();
  assert.match(s.errorOf("code"), /^That code is not right or was already used/);
  mode = "right";
  type(s.field("code"), "123456");
  await s.submit();
  assert.deepEqual(s.callsTo("mfaSetupConfirm").at(-1).args, [{ code: "123456" }, { quiet401: true }]);
  // Signed in, but the app waits until the codes were seen: they are shown once.
  assert.equal(s.tokens.at(-1), DONE.csrf_token);
  assert.equal(textOf(s.el.querySelector("h1")), "Save your recovery codes");
  assert.deepEqual(s.el.querySelectorAll(".auth-recovery-codes li").map((li) => textOf(li)), DONE.recovery_codes);
  assert.match(textOf(s.el), /They are not shown again/);
  assert.deepEqual(s.signedIn, []);
  const go = findByText(s.el, "I saved them, continue", "button");
  same(document.activeElement, go);
  assert.deepEqual(a11yProblems(document), []);
  go.click();
  await tick(5);
  assert.deepEqual(s.signedIn, [NEXT]);

  // The set-up cannot start: said, with the way back.
  const broken = await open({
    login: async () => { throw refused("enroll"); },
    mfaSetup: async () => { throw errorFromResponse(503, { error: { code: "unavailable", message: "The metadata store is not reachable." } }, "POST", "/v1/auth/mfa/setup"); },
  });
  await broken.password();
  await tick(5);
  assert.match(textOf(broken.el.querySelector(".notice")), /Could not start the setup: The metadata store is not reachable\./);
  fire(findByText(broken.el, "Start again with your password", "button"), "click");
  assert.equal(textOf(broken.el.querySelector("h1")), "Sign in");
  // The step ran out before the set-up began: back to the password, with the reason.
  const late = await open({
    login: async () => { throw refused("enroll"); },
    mfaSetup: async () => { throw refused("expired", "/v1/auth/mfa/setup"); },
  });
  await late.password();
  await tick(5);
  assert.equal(textOf(late.el.querySelector("h1")), "Sign in");
  assert.equal(textOf(late.el.querySelector(".notice")), "This sign-in has expired or was already used. Start again with your password.");
});
