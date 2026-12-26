// Recent activity in words: one sentence per kind of action ("Dana Admin signed in",
// "demo created the saved query 'Large S3 downloads'") instead of the audit record's
// own "who did action on id". An action this file does not know keeps the server's
// summary, so nothing is ever hidden.

// What a record is about, by the first half of its action (or its target kind).
const THINGS = {
  alert: "alert",
  api_key: "API key",
  backfill: "backfill",
  case: "case",
  compliance_pack: "compliance pack",
  connection: "connection",
  dashboard: "dashboard",
  index: "index",
  lookup: "lookup table",
  playbook: "playbook",
  playbook_run: "playbook run",
  report: "report",
  role: "role",
  rule: "rule",
  rule_pack: "rule pack",
  saved_query: "saved query",
  setting: "setting",
  sink: "alert destination",
  sso_connection: "single sign-on connection",
  storage_account: "storage account",
  user: "user",
};

// What was done, by the second half: [past, after "to"].
const DID = {
  acknowledge: ["acknowledged", "acknowledge"],
  approve: ["approved", "approve"],
  assign: ["assigned", "assign"],
  cancel: ["cancelled", "cancel"],
  close: ["closed", "close"],
  create: ["created", "create"],
  delete: ["deleted", "delete"],
  disable: ["turned off", "turn off"],
  enable: ["turned on", "turn on"],
  export: ["exported", "export"],
  install: ["installed", "install"],
  mute: ["muted", "mute"],
  override: ["set overrides for", "set overrides for"],
  pause: ["paused", "pause"],
  promote: ["promoted", "promote"],
  reject: ["rejected", "reject"],
  reopen: ["reopened", "reopen"],
  request: ["asked to run", "ask to run"],
  resume: ["resumed", "resume"],
  revert: ["went back to an earlier version of", "go back to an earlier version of"],
  rotate: ["changed the secret of", "change the secret of"],
  run: ["ran", "run"],
  take_ownership: ["took ownership of", "take ownership of"],
  test: ["tested", "test"],
  unmute: ["unmuted", "unmute"],
  update: ["changed", "change"],
};

// Actions that are a sentence of their own: [past, after "to"].
const WHOLE = {
  "alert.backfill": ["checked past data for alerts", "check past data for alerts"],
  "auth.lockout": ["was locked out after too many wrong passwords", null],
  "auth.login": ["signed in", "sign in"],
  "auth.logout": ["signed out", "sign out"],
  "auth.mfa": ["passed the second sign-in step", "pass the second sign-in step"],
  "auth.password_change": ["changed their password", "change their password"],
  "auth.setup": ["set up this workspace", "set up this workspace"],
  "auth.sso": ["signed in with single sign-on", "sign in with single sign-on"],
  "demo.seed": ["loaded the demo data", "load the demo data"],
  "mfa.enroll": ["turned on two-step sign-in", "turn on two-step sign-in"],
  "mfa.enroll_start": ["started setting up two-step sign-in", "start setting up two-step sign-in"],
  "mfa.recovery_code_used": ["signed in with a recovery code", "sign in with a recovery code"],
  "mfa.recovery_codes": ["made new recovery codes", "make new recovery codes"],
  "rate_limit.exceeded": ["sent requests faster than the limit allows", null],
  "respond.switch": ["changed whether playbooks may act", "change whether playbooks may act"],
};

const ID_LIKE = /^[a-z]{2,8}_[0-9a-f]{4,}$/i;

function singular(kind) {
  const word = String(kind || "");
  if (THINGS[word]) return word;
  if (word.endsWith("ies") && THINGS[word.slice(0, -3) + "y"]) return word.slice(0, -3) + "y";
  if (word.endsWith("s") && THINGS[word.slice(0, -1)]) return word.slice(0, -1);
  return null;
}

// A name for the person or key that acted: a name we know for the id, else what the
// record says, and never an id when either exists.
export function actorName(item, names) {
  const known = names && item.actor_id ? names[item.actor_id] : null;
  if (known) return known;
  if (item.actor && !(names && names[item.actor])) return item.actor === "unknown" || item.actor_kind === "system" ? "The system" : item.actor;
  return (names && names[item.actor]) || "Someone";
}

function targetName(item, names) {
  const known = names && item.target_id ? names[item.target_id] : null;
  if (known) return known;
  if (!item.target || (ID_LIKE.test(item.target) && item.target === item.target_id)) return null;
  return String(item.target);
}

// The ids in these records that are shown as ids because no name came with them.
export function unnamedPeople(items, names) {
  const out = [];
  for (const item of items || []) {
    for (const id of [item.actor === item.actor_id ? item.actor_id : null, singular(item.target_kind) === "user" && !targetName(item, names) ? item.target_id : null]) {
      if (id && /^usr_/.test(id) && !(names && names[id]) && !out.includes(id)) out.push(id);
    }
  }
  return out;
}

// One sentence for one audit record.
export function activitySentence(item, names) {
  const who = actorName(item, names);
  const action = String((item && item.action) || "");
  const refused = item.outcome === "denied";
  const failed = item.outcome === "failure";
  const say = (pair) => {
    if ((refused || failed) && !pair[1]) return null;
    return who + " " + (refused ? "was not allowed to " + pair[1] : failed ? "could not " + pair[1] : pair[0]);
  };
  let sentence = null;
  if (WHOLE[action]) {
    sentence = say(WHOLE[action]);
  } else {
    const dot = action.indexOf(".");
    const verb = dot > 0 ? DID[action.slice(dot + 1)] : null;
    const thing = singular(item.target_kind) || (dot > 0 ? singular(action.slice(0, dot)) : null);
    if (verb && thing) {
      const start = say(verb);
      const name = targetName(item, names);
      const word = THINGS[thing];
      // A setting's name is a key, said bare; other names are someone's words, quoted.
      const what = name ? "the " + word + " " + (thing === "setting" ? name : "\u2018" + name + "\u2019") : (/^[aeiou]/i.test(word) && word !== "user" ? "an " : "a ") + word;
      sentence = start ? start + " " + what : null;
    }
  }
  if (sentence) return sentence;
  // Unknown: the server's own words, with the name in place of an id when we have one.
  const summary = String((item && item.summary) || action || "");
  return item.actor && who !== item.actor && summary.startsWith(item.actor + " ") ? who + summary.slice(item.actor.length) : summary;
}

// One request can leave two records (the route's and the store's). Keep the one that
// names what was changed.
export function withoutEchoes(items) {
  const out = [];
  const at = new Map();
  for (const item of items || []) {
    const key = item.request_id && item.action ? item.request_id + " " + item.action + " " + (item.outcome || "") : null;
    if (key && at.has(key)) {
      const index = at.get(key);
      if (!out[index].target_kind && item.target_kind) out[index] = item;
      continue;
    }
    if (key) at.set(key, out.length);
    out.push(item);
  }
  return out;
}
