// "How will you send it?": the tools a person sends logs with, and for the chosen one
// the settings to paste, with what is known filled in: the address, the receiver and,
// right after the connection is made, its token. The doors and their snippets are the
// server's (GET /v1/intake/endpoints); nothing here knows a tool's configuration.

import { h, replace, uid } from "../../lib/dom.js";
import { codeBlock, kvList, notice, select } from "../../components/index.js";
import { defaultTool, fillSnippet, leftToFill, routeFor, toolChoices } from "./intake_model.js";

// senderPicker({doors, tool, door, preferSyslog, known: {token, receiverId, host},
//               hostGuessed, onChange({tool, door})})
// `.update({doors, known})` redraws with new doors or newly known values;
// `.forget()` drops the token from the page.
export function senderPicker(opts) {
  const o = opts || {};
  let doors = o.doors || [];
  let known = Object.assign({}, o.known);
  const state = { tool: o.tool || "", door: o.door || "" };
  const group = "tool-" + uid("s");
  const picker = h("div", { class: "conn-tools", role: "radiogroup", "aria-label": "The tool that sends the logs" });
  const detail = h("div", { class: "conn-sender stack", role: "region", "aria-label": "Settings to paste" });
  const el = h("div", { class: "conn-senders stack" }, picker, detail);

  function changed() {
    if (o.onChange) o.onChange({ tool: state.tool, door: state.door });
  }

  function drawDetail(tools) {
    const tool = tools.find((item) => item.id === state.tool);
    const route = routeFor(tool, state.door, o.preferSyslog);
    if (!tool || !route) {
      replace(detail);
      return;
    }
    state.door = route.door.id;
    const { door, snippet } = route;
    const text = fillSnippet(snippet.text, known);
    const left = leftToFill(text);
    const where = door.url || door.address;
    replace(
      detail,
      tool.routes.length > 1
        ? select({
            label: "Send as",
            name: "door",
            value: door.id,
            options: tool.routes.map((item) => ({ value: item.door.id, label: item.door.title })),
            hint: tool.label + " can send in more than one way. The first is the plainest.",
            onChange: (value) => {
              state.door = value;
              drawDetail(tools);
              changed();
            },
          })
        : null,
      h("p", { class: "muted small" }, door.summary ? String(door.summary).replace(/\s*Create one with POST \/v1\/\S+\.?/, "") : ""),
      kvList([{ key: door.address ? "Sends to" : "Endpoint", value: where ? fillSnippet(where, known) : null, mono: true, copy: Boolean(where) }]),
      codeBlock(text, { label: snippet.title || tool.label, wrap: false, maxHeight: 360 }),
      snippet.note ? h("p", { class: "muted small" }, snippet.note) : null,
      o.hostGuessed && known.host ? h("p", { class: "muted small" }, "Trailgrep does not know its public address, so the host above is the one in this browser's address bar. Check it, and the port, before pasting.") : null,
      left.length ? h("div", { class: "conn-left" }, h("p", { class: "small strong" }, "Still to fill in by hand"), h("ul", { class: "conn-needs" }, left.map((line) => h("li", { class: "small" }, line)))) : null,
    );
  }

  function draw() {
    const tools = toolChoices(doors);
    if (!tools.length) {
      replace(picker);
      replace(detail, notice("No sender settings are available on this deployment.", { tone: "info" }));
      return;
    }
    if (!tools.some((tool) => tool.id === state.tool)) state.tool = defaultTool(tools, o.preferSyslog);
    replace(
      picker,
      tools.map((tool) => {
        const id = group + "-" + tool.id;
        const radio = h("input", {
          type: "radio",
          name: group,
          id,
          value: tool.id,
          onChange: () => {
            state.tool = tool.id;
            drawDetail(tools);
            changed();
          },
        });
        radio.checked = tool.id === state.tool;
        return h("label", { class: "conn-tool", for: id, "data-tool": tool.id }, radio, h("span", null, tool.label));
      }),
    );
    drawDetail(tools);
  }

  el.update = (patch) => {
    const p = patch || {};
    if (p.doors) doors = p.doors;
    if (p.known) known = Object.assign({}, known, p.known);
    draw();
  };
  el.forget = () => {
    known = Object.assign({}, known, { token: null });
    replace(detail);
  };
  el.choice = () => ({ tool: state.tool, door: state.door });
  draw();
  return el;
}

// The doors a source can use: syslog only for a source whose lines a listener hands on.
export function doorsFor(doors, syslog) {
  return (doors || []).filter((door) => door.id !== "syslog" || syslog);
}
