// Shared by every page: the BOOMSTACK namespace, the DOM helper, the theme toggle and the
// copy buttons on command blocks.
//
// Security rule for the whole site: text from a report can be written by the author of a
// malicious package. el() turns every string into a text node and never parses markup, and only
// values from a fixed list become class names or data attributes (see known()).

"use strict";

(() => {
  const BOOMSTACK = (window.BOOMSTACK = window.BOOMSTACK || {});

  function append(node, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  // el("p", { class: "note", onclick: fn, style: { color: "red" } }, "text", otherNode)
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "style") {
        // Through the CSSOM: the CSP blocks style attributes, not style properties.
        for (const [property, setting] of Object.entries(value)) node.style.setProperty(property, setting);
      } else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    return append(node, children);
  }

  // A value from a fixed list, or "other" (shown as a grey badge with the value's own word).
  const known = (value, list) => (list.includes(value) ? value : "other");

  BOOMSTACK.el = el;
  BOOMSTACK.append = append;
  BOOMSTACK.known = known;

  // One polite live region for short confirmations such as "Copied".
  const announcer = el("p", { class: "visually-hidden", "aria-live": "polite" });
  document.body.append(announcer);
  BOOMSTACK.announce = (message) => {
    announcer.textContent = "";
    // A new text node in a later frame, so a repeated message is announced again.
    requestAnimationFrame(() => {
      announcer.textContent = message;
    });
  };

  // Theme: theme.js applies a saved choice before paint; this wires the toggle.
  const toggle = document.getElementById("theme-toggle");
  const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
  const currentTheme = () => document.documentElement.dataset.theme || (systemDark.matches ? "dark" : "light");

  function paintToggle() {
    if (!toggle) return;
    const dark = currentTheme() === "dark";
    toggle.setAttribute("aria-pressed", dark ? "true" : "false");
    toggle.textContent = dark ? "Light theme" : "Dark theme";
  }

  if (toggle) {
    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      const next = currentTheme() === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try {
        localStorage.setItem("boomstack-theme", next);
      } catch {
        // Not saved; the choice lasts until the page is closed.
      }
      paintToggle();
    });
    systemDark.addEventListener("change", paintToggle);
    paintToggle();
  }

  // The text a copy button copies: the command without its "$ " prompt.
  function copyText(code) {
    const clone = code.cloneNode(true);
    for (const prompt of clone.querySelectorAll(".prompt")) prompt.remove();
    return clone.textContent.trim();
  }

  // Copy buttons, added only where the clipboard is available, so no button ever does nothing.
  if (navigator.clipboard && window.isSecureContext !== false) {
    for (const block of document.querySelectorAll("pre[data-copy]")) {
      const code = block.querySelector("code") || block;
      const label = block.dataset.copy || "Copy";
      const button = el("button", { type: "button", class: "copy-button" }, el("span", { class: "copy-label" }, label));
      let reset = 0;
      button.addEventListener("click", () => {
        navigator.clipboard.writeText(copyText(code)).then(
          () => {
            button.dataset.state = "done";
            button.firstChild.textContent = "Copied";
            BOOMSTACK.announce("Copied to the clipboard");
            clearTimeout(reset);
            reset = setTimeout(() => {
              button.dataset.state = "";
              button.firstChild.textContent = label;
            }, 1600);
          },
          () => BOOMSTACK.announce("The browser did not allow copying. Select the text instead."),
        );
      });
      block.classList.add("has-copy");
      block.append(button);
    }
  }
})();
