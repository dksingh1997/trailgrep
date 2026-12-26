// The Sending tab of a push connection: the settings to paste into whatever sends the
// logs, with this connection's address and receiver filled in, and its syslog listeners.
// The token is not here: Trailgrep keeps only its hash, so it is shown once, when the
// connection is made or its credentials are rotated.

import { h } from "../../lib/dom.js";
import { kvList, skeleton } from "../../components/index.js";
import { isSyslogSource, pageHost } from "./intake_model.js";
import { connectionListeners } from "./listeners.js";
import { doorsFor, senderPicker } from "./senders.js";
import { loader } from "./ui.js";

export function sendingPanel(ctx, connection) {
  const r = connection.receiver || {};
  return loader({
    what: "Could not load the sender settings",
    noun: "the sender settings",
    skeleton: () => skeleton({ lines: 6 }),
    load: async () => {
      // A listener of this connection puts its own port and protocol into the snippets.
      let mine = null;
      try {
        const all = await ctx.api.listIntakeListeners();
        mine = ((all && all.items) || []).find((item) => item.receiver_id === r.id && item.enabled !== false) || null;
      } catch (err) {
        if (err && err.cancelled) throw err;
      }
      const query = { receiver_id: r.id };
      if (mine) query.listener_id = mine.id;
      return ctx.api.listIntakeEndpoints(query);
    },
    draw: (data) => {
      const syslog = isSyslogSource(connection.source_type, data.items);
      const host = String(data.base_url || "").includes("<host>") ? pageHost() : null;
      return h(
        "div",
        { class: "stack-lg conn-sending" },
        h(
          "section",
          { class: "stack", "aria-labelledby": "conn-send-title" },
          h("h2", { id: "conn-send-title" }, "Settings for the sender"),
          h("p", { class: "muted" }, "Trailgrep keeps only a hash of the token, so it is not filled in below. Use the one you copied when the connection was made, or rotate the credentials for a new one."),
          kvList([
            { key: "Endpoint", value: r.url, mono: true, copy: true },
            { key: "Splunk HEC endpoint", value: r.hec_url, mono: true, copy: true },
            { key: "Receiver ID", value: r.id, mono: true, copy: true },
          ]),
          senderPicker({ doors: doorsFor(data.items, syslog), preferSyslog: syslog, known: { receiverId: r.id, host }, hostGuessed: Boolean(host) }),
        ),
        syslog
          ? h(
              "section",
              { class: "stack", "aria-labelledby": "conn-listeners-title" },
              h("h2", { id: "conn-listeners-title" }, "Syslog listeners"),
              h("p", { class: "muted" }, "A listener opens a port for syslog lines from firewalls, switches and servers, and hands every line to this connection."),
              connectionListeners(ctx, connection),
            )
          : null,
      );
    },
  });
}
