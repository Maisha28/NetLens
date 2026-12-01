/* Ask NetLens - an offline helper (no AI service, no network, no cost). Student mode only. */
"use strict";

const Assistant = {
  el: null,
  busy: false,
  started: false,

  init() {
    const fab = h("button", { class: "ask-fab", id: "askFab", title: "Ask NetLens a question", "aria-label": "Ask NetLens", onclick: () => this.toggle() },
      h("span", { html: icon("bulb") }), h("b", {}, "Ask NetLens"));
    const panel = h("section", { class: "ask-panel hidden", id: "askPanel", role: "dialog", "aria-label": "Ask NetLens" },
      h("header", {},
        h("div", {}, h("b", {}, "Ask NetLens"), h("small", {}, "Offline helper - answers from NetLens's own knowledge and your live data. Not an AI service: free, private, and it says so when it doesn't know.")),
        h("button", { class: "ask-x", "aria-label": "Close", onclick: () => this.toggle(false) }, "×")),
      h("div", { class: "ask-log", id: "askLog", "aria-live": "polite" }),
      h("div", { class: "ask-chips", id: "askChips" }),
      h("form", { class: "ask-form", onsubmit: (e) => { e.preventDefault(); const i = $("#askInput"); const q = i.value.trim(); if (q) { i.value = ""; this.ask(q); } } },
        h("input", { id: "askInput", type: "text", maxlength: "300", placeholder: "Ask about an alert, a device, your score, or a term...", autocomplete: "off" }),
        h("button", { class: "btn small primary", type: "submit" }, "Ask")));
    document.body.append(fab, panel);
    this.el = panel;
  },

  toggle(force) {
    const open = force === undefined ? this.el.classList.contains("hidden") : force;
    this.el.classList.toggle("hidden", !open);
    if (open && !this.started) {
      this.started = true;
      this.say("assistant", { blocks: [{ t: "p", text: "Hi! I can explain why something was flagged, whether it is dangerous, what to do about it, why a device got its security grade, and what terms like baseline, port or ARP mean." }],
        suggestions: ["Why was I flagged?", "Is this dangerous?", "Why is my security score low?", "What is a baseline?"] });
    }
    if (open) setTimeout(() => $("#askInput") && $("#askInput").focus(), 50);
  },

  async ask(question, alertId) {
    if (this.busy) return;
    this.toggle(true);
    this.say("user", { blocks: [{ t: "p", text: question }] });
    this.busy = true;
    const thinking = this.say("assistant", { blocks: [{ t: "p", text: "..." }] });
    try {
      const res = await api("/api/ask", { question, alert_id: alertId });
      thinking.remove();
      this.say("assistant", res);
    } catch (e) {
      thinking.remove();
      this.say("assistant", { blocks: [{ t: "p", text: "I couldn't reach NetLens just now (" + e.message + "). Is it still running?" }], suggestions: [] });
    }
    this.busy = false;
  },

  say(who, res) {
    const log = $("#askLog");
    const body = (res.blocks || []).map((b) => {
      if (b.t === "h") return `<h4>${esc(b.text)}</h4>`;
      if (b.t === "ul") return `<ul>${b.items.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`;
      if (b.t === "link") return `<a class="ask-link" href="${esc(b.href)}">${esc(b.text)} →</a>`;
      return `<p>${esc(b.text)}</p>`;
    }).join("");
    const msg = h("div", { class: "ask-msg " + who, html: body });
    log.append(msg);
    if (who === "assistant") {
      const chips = $("#askChips");
      chips.innerHTML = "";
      (res.suggestions || []).slice(0, 4).forEach((s) => chips.append(h("button", { class: "ask-chip", onclick: () => this.ask(s) }, s)));
    }
    log.scrollTop = log.scrollHeight;
    return msg;
  },
};

document.addEventListener("DOMContentLoaded", () => Assistant.init());
