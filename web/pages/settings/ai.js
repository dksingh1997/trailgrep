// Settings, AI and MCP: whether the built-in analyst can run, and how to connect an
// assistant of your own to Trailgrep's MCP endpoint. GET /v1/agent/status. The MCP endpoint
// (POST /mcp) takes an API key whose role holds agents:use; a browser session is refused.

import { h } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { button, codeBlock, kvList, notice, statusDot, tabs } from "../../components/index.js";
import { loader, sectionTitle, settingsPage } from "./layout.js";

export function mcpUrl() {
  const loc = globalThis.location;
  const origin = loc && loc.origin && loc.origin !== "null" ? loc.origin : "https://trailgrep.example.com";
  return origin + "/mcp";
}

export function clientConfig(url) {
  return JSON.stringify({ mcpServers: { trailgrep: { type: "http", url, headers: { Authorization: "Bearer YOUR_API_KEY" } } } }, null, 2);
}

export function render(ctx) {
  const url = mcpUrl();
  return settingsPage(ctx, "ai", {}, () => {
    const status = loader({
      what: "Could not load the state of the AI analyst",
      noun: "the AI analyst",
      load: () => ctx.api.getAgentStatus(),
      draw: (data) => {
        const limits = data.limits || {};
        return h(
          "div",
          { class: "card card-pad stack", "data-configured": String(Boolean(data.configured)) },
          h("div", { class: "row" }, statusDot(data.configured ? "ok" : "paused", { label: data.configured ? "Ready" : "Not configured" })),
          data.configured ? null : notice(data.reason || "No model credential is configured, so no model is called. Everything else works.", { tone: "info" }),
          kvList([
            { key: "Model", value: data.model, mono: true },
            { key: "Effort", value: data.effort },
            { key: "Limit per run", value: limits.max_steps ? limits.max_steps + " steps, " + formatNumber(limits.max_tokens || 0) + " tokens, " + Math.round((limits.max_seconds || 0) / 60) + " minutes" : null },
            { key: "Credential", value: data.credential ? "Set" : "Not set" },
          ]),
          h("p", { class: "muted small" }, "The analyst reads with the permissions of the person who started it, never more. Every run is in the audit log."),
        );
      },
    });
    return h(
      "div",
      { class: "stack-lg" },
      h("section", { class: "stack" }, sectionTitle("Built-in analyst"), status),
      h(
        "section",
        { class: "stack", "data-mcp": url },
        sectionTitle("Connect your own assistant (MCP)"),
        h("p", null, "Any assistant that speaks the Model Context Protocol can search events, read alerts and rules, and draft detections through this endpoint. It sees exactly what its API key's role may see: the data scope, restriction filter and masked fields all apply."),
        kvList([{ key: "Endpoint", value: url, mono: true, copy: true }, { key: "Transport", value: "Streamable HTTP" }, { key: "Sign-in", value: "An API key in the Authorization header. A browser session is refused." }]),
        h(
          "ol",
          { class: "settings-steps" },
          h("li", null, "Create a user for the assistant with the role agent, or another role that holds agents:use. ", ctx.can(["users:read", "users:manage"]) ? h("a", { href: ctx.href("/settings/users") }, "Open users") : null),
          h("li", null, "Create an API key that acts as that user, and copy it when it is shown. ", ctx.can(["keys:read", "keys:manage"]) ? h("a", { href: ctx.href("/settings/api-keys") }, "Open API keys") : null),
          h("li", null, "Add the endpoint to the assistant with the key. Most clients take the settings below."),
        ),
        tabs({
          label: "How to connect",
          tabs: [
            { id: "config", label: "Client settings", render: () => codeBlock(clientConfig(url), { label: "MCP client settings" }) },
            { id: "curl", label: "Check with curl", render: () => codeBlock("curl -sS " + url + " \\\n  -H 'Authorization: Bearer YOUR_API_KEY' \\\n  -H 'Content-Type: application/json' \\\n  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'", { label: "curl check" }) },
          ],
        }),
        ctx.can("audit:read") ? h("div", null, button({ label: "See what assistants did in the audit log", size: "sm", href: ctx.href("/settings/audit") })) : null,
      ),
    );
  });
}
