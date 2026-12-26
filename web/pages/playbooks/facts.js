// What the action catalogue (GET /v1/playbooks/actions) says about an action, in words:
// what it changes, the action that takes the change back, and what it gives to the
// steps after it. And the tickets a run opened. Nothing here knows an action by name:
// a new action on the server shows up with whatever the catalogue says about it.

import { h } from "../../lib/dom.js";
import { listWords } from "../alerts/kit.js";
import { ticketsOf, undoOf } from "./model.js";

const fact = (key, ...value) => h("p", { class: "playbooks-fact" }, h("span", { class: "playbooks-fact-key" }, key + ": "), value);

// "To undo it: run <label of the undoing action> (<its name>)." Null when the catalogue
// names no action that undoes this one.
export function undoFact(action, actions) {
  const undo = undoOf(action, actions);
  if (!undo) return null;
  return fact("To undo it", "run ", undo.label ? undo.label + " (" : "the action ", h("span", { class: "mono" }, undo.name), undo.label ? ")." : ".");
}

// actionFacts(action, actions, {stepId}) -> the lines for one step of the editor or of
// a playbook's page; an empty list for an action the catalogue does not have.
export function actionFacts(action, actions, opts) {
  if (!action) return [];
  const o = opts || {};
  const outputs = (action.outputs || []).map(String).filter(Boolean);
  const first = outputs[0];
  return [
    // A high-risk action is one that changes another system; the others act inside Trailgrep
    // or send a message.
    action.about ? fact(action.risk === "high" ? "What it changes" : "What it does", action.about + (action.needs_alert ? " The run must be for an alert." : "")) : null,
    undoFact(action, actions),
    first ? fact("Gives back", listWords(outputs.map((name) => name.replace(/_/g, " "))) + ". A later step can use " + (outputs.length === 1 ? "it" : "them") + ", for example ", h("span", { class: "mono" }, "{{ steps." + (o.stepId || "ID") + "." + first + " }}"), ".") : null,
  ].filter(Boolean);
}

// One ticket as a link to its page, or as plain text when the service gave no address.
export function ticketLink(ticket) {
  if (!ticket.url) return h("span", { class: "playbooks-ticket" }, ticket.key);
  return h("a", { class: "playbooks-ticket", href: ticket.url, target: "_blank", rel: "noopener noreferrer", title: ticket.url }, ticket.key);
}

// The tickets of a run in one line, or null when its steps opened none.
export function ticketLinks(steps) {
  const tickets = ticketsOf(steps);
  if (!tickets.length) return null;
  return h("span", { class: "playbooks-tickets" }, tickets.map((ticket, index) => [index ? ", " : "", ticketLink(ticket)]));
}
