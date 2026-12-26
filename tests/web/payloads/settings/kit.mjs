// Shared by the settings page tests: the captured server answers in this folder (see
// capture.py), each built-in role's GET /v1/me, and the helpers of the connections kit.

import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { errorFrom, payloadIn } from "../connections/kit.mjs";

export { buttonNamed, deferred, fieldNamed, resetPage } from "../connections/kit.mjs";

export const payload = payloadIn(dirname(fileURLToPath(import.meta.url)));
export const apiError = (name) => errorFrom(payload(name));
export const rejects = (name) => () => Promise.reject(apiError(name));
export const answers = (name) => () => Promise.resolve(payload(name));

export const ROLES = ["admin", "detection_engineer", "analyst", "reader", "ingest", "agent", "contractor"];
export const ME = Object.fromEntries(ROLES.map((role) => [role, payload("me_" + role)]));

export function visiblePanel(root) {
  return root.querySelectorAll('[role="tabpanel"]').find((p) => !p.hidden) || null;
}
