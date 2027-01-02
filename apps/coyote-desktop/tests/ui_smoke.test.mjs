// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Node.js DOM, accessibility, security-guardrail, and interactive workflow smoke suite
 * for Coyote Desktop (`apps/coyote-desktop/ui/{index.html,styles.css,app.js}`).
 *
 * Mounts `index.html` and `app.js` against a synthetic Tauri IPC harness to verify modal ARIA contracts,
 * CSP/offline asset rules, virtualized 50,000-item list rendering, unsaved-edit guards, Quick Access /
 * Mini Window isolation, SimpleLogin alias flows, Distress PIN UX, and zero-leakage secret handling.
 */

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(__dirname, "../ui");
const INDEX_HTML_PATH = path.join(UI_DIR, "index.html");
const APP_JS_URL = pathToFileURL(path.join(UI_DIR, "app.js")).href;

const VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

const SVG_TAGS = new Set([
  "svg",
  "symbol",
  "path",
  "circle",
  "rect",
  "use",
  "image",
  "g",
  "line",
  "polyline",
  "polygon",
]);

class NodeListArray extends Array {
  item(index) {
    return this[index] ?? null;
  }
}

const HTML_ENTITIES = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#39;": "'",
};

function decodeEntities(raw) {
  return raw.replace(/&(?:amp|lt|gt|quot|#39);/g, (entity) => HTML_ENTITIES[entity]);
}

function camelToDataAttr(prop) {
  return `data-${String(prop).replace(/[A-Z]/g, (ch) => `-${ch.toLowerCase()}`)}`;
}

function dataAttrToCamel(attr) {
  return attr
    .slice(5)
    .replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

class DomEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.bubbles = init.bubbles ?? true;
    this.cancelable = init.cancelable ?? true;
    this.key = init.key ?? "";
    this.metaKey = Boolean(init.metaKey);
    this.ctrlKey = Boolean(init.ctrlKey);
    this.altKey = Boolean(init.altKey);
    this.shiftKey = Boolean(init.shiftKey);
    this.isComposing = Boolean(init.isComposing);
    this.clientX = typeof init.clientX === "number" ? init.clientX : undefined;
    this.clientY = typeof init.clientY === "number" ? init.clientY : undefined;
    this.defaultPrevented = false;
    this._propagationStopped = false;
    this.target = null;
    this.currentTarget = null;
  }

  preventDefault() {
    if (this.cancelable) this.defaultPrevented = true;
  }

  stopPropagation() {
    this._propagationStopped = true;
  }
}

class ClassList {
  constructor(element) {
    this._el = element;
  }

  _tokens() {
    const raw = this._el.getAttribute("class") || "";
    return raw.split(/\s+/).filter(Boolean);
  }

  _commit(tokens) {
    if (tokens.length > 0) this._el.setAttribute("class", tokens.join(" "));
    else this._el.removeAttribute("class");
  }

  add(...names) {
    const set = new Set(this._tokens());
    for (const name of names) if (name) set.add(name);
    this._commit([...set]);
  }

  remove(...names) {
    const removeSet = new Set(names);
    this._commit(this._tokens().filter((token) => !removeSet.has(token)));
  }

  contains(name) {
    return this._tokens().includes(name);
  }

  toggle(name, force) {
    const has = this.contains(name);
    const shouldHave = force === undefined ? !has : Boolean(force);
    if (shouldHave) this.add(name);
    else this.remove(name);
    return shouldHave;
  }
}

class DomNode {
  constructor(nodeType, ownerDocument) {
    this.nodeType = nodeType;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this._listeners = new Map();
  }

  get parentElement() {
    return this.parentNode?.nodeType === 1 ? this.parentNode : null;
  }

  get children() {
    const list = new NodeListArray();
    for (const child of this.childNodes) {
      if (child.nodeType === 1) list.push(child);
    }
    return list;
  }

  get firstElementChild() {
    return this.children[0] ?? null;
  }

  addEventListener(type, listener, options = false) {
    if (typeof listener !== "function") return;
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const list = this._listeners.get(type) || [];
    list.push({ listener, capture });
    this._listeners.set(type, list);
  }

  removeEventListener(type, listener, options = false) {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const list = this._listeners.get(type);
    if (!list) return;
    this._listeners.set(
      type,
      list.filter((entry) => !(entry.listener === listener && entry.capture === capture))
    );
  }

  listenerCount(type) {
    return (this._listeners.get(type) || []).length;
  }

  dispatchEvent(event) {
    event.target = this;
    const path = [];
    for (let cursor = this; cursor; cursor = cursor.parentNode) {
      path.push(cursor);
    }
    if (this.ownerDocument && path[path.length - 1] !== this.ownerDocument) {
      path.push(this.ownerDocument);
    }

    const invokeEntry = (node, entry) => {
      event.currentTarget = node;
      try {
        const result = entry.listener.call(node, event);
        if (result && typeof result.then === "function") {
          this.ownerDocument?._trackPromise(result, event.type, this);
        }
      } catch (error) {
        this.ownerDocument?._recordError(error, event.type, this);
      }
    };

    for (let i = path.length - 1; i >= 1 && !event._propagationStopped; i -= 1) {
      const node = path[i];
      for (const entry of [...(node._listeners.get(event.type) || [])]) {
        if (entry.capture) invokeEntry(node, entry);
        if (event._propagationStopped) break;
      }
    }

    if (!event._propagationStopped) {
      for (const entry of [...(this._listeners.get(event.type) || [])]) {
        invokeEntry(this, entry);
        if (event._propagationStopped) break;
      }
    }

    if (event.bubbles) {
      for (let i = 1; i < path.length && !event._propagationStopped; i += 1) {
        const node = path[i];
        for (const entry of [...(node._listeners.get(event.type) || [])]) {
          if (!entry.capture) invokeEntry(node, entry);
          if (event._propagationStopped) break;
        }
      }
    }

    return !event.defaultPrevented;
  }

  _adoptNode(node) {
    if (typeof node === "string") return new TextNode(node, this.ownerDocument);
    if (node.parentNode) node.remove();
    node.parentNode = this;
    return node;
  }

  append(...nodes) {
    for (const raw of [...nodes]) {
      if (raw == null) continue;
      if (raw.nodeType === 11) {
        for (const child of [...raw.childNodes]) this.childNodes.push(this._adoptNode(child));
      } else {
        this.childNodes.push(this._adoptNode(raw));
      }
    }
  }

  replaceChildren(...nodes) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    this.append(...nodes);
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.childNodes.indexOf(this);
    if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
    this.parentNode = null;
  }

  before(...nodes) {
    if (!this.parentNode) return;
    const parent = this.parentNode;
    const index = parent.childNodes.indexOf(this);
    if (index < 0) return;
    const adopted = [];
    for (const raw of [...nodes]) {
      if (raw == null) continue;
      adopted.push(parent._adoptNode(raw));
    }
    const targetIndex = parent.childNodes.indexOf(this);
    parent.childNodes.splice(targetIndex, 0, ...adopted);
  }

  get textContent() {
    return this.childNodes.map((child) => child.textContent).join("");
  }

  set textContent(value) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    const text = String(value ?? "");
    if (text.length > 0) this.append(new TextNode(text, this.ownerDocument));
  }
}

class TextNode extends DomNode {
  constructor(text, ownerDocument) {
    super(3, ownerDocument);
    this._text = String(text);
  }

  get textContent() {
    return this._text;
  }

  set textContent(value) {
    this._text = String(value ?? "");
  }

  cloneNode() {
    return new TextNode(this._text, this.ownerDocument);
  }
}

class DocumentFragmentNode extends DomNode {
  constructor(ownerDocument) {
    super(11, ownerDocument);
  }

  cloneNode(deep = false) {
    const clone = new DocumentFragmentNode(this.ownerDocument);
    if (deep) {
      for (const child of this.childNodes) clone.append(child.cloneNode(true));
    }
    return clone;
  }
}

class DomElement extends DomNode {
  constructor(tagName, ownerDocument) {
    super(1, ownerDocument);
    this.tagName = tagName.toUpperCase();
    this._attrs = new Map();
    this.style = {
      setProperty(prop, val) {
        this[prop] = String(val);
      },
      removeProperty(prop) {
        delete this[prop];
      },
    };
    this.classList = new ClassList(this);
    this._value = undefined;
    this._checked = false;
    this._checkedDirty = false;
    this.tabIndex = 0;
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.dataset = new Proxy(
      {},
      {
        get: (_, prop) => {
          if (typeof prop !== "string") return undefined;
          const attr = camelToDataAttr(prop);
          return this._attrs.has(attr) ? this._attrs.get(attr) : undefined;
        },
        set: (_, prop, val) => {
          this.setAttribute(camelToDataAttr(prop), String(val));
          return true;
        },
        deleteProperty: (_, prop) => {
          this.removeAttribute(camelToDataAttr(prop));
          return true;
        },
        ownKeys: () =>
          [...this._attrs.keys()]
            .filter((key) => key.startsWith("data-"))
            .map(dataAttrToCamel),
        getOwnPropertyDescriptor: (_, prop) => {
          const attr = camelToDataAttr(prop);
          if (!this._attrs.has(attr)) return undefined;
          return { enumerable: true, configurable: true, value: this._attrs.get(attr) };
        },
      }
    );
  }

  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    const str = String(value);
    this._attrs.set(key, str);
    if (key === "tabindex") this.tabIndex = Number(str) || 0;
    if (key === "checked" && !this._checkedDirty) this._checked = true;
    if (key === "value" && this._value === undefined) this._value = str;
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }

  hasAttribute(name) {
    return this._attrs.has(String(name).toLowerCase());
  }

  removeAttribute(name) {
    const key = String(name).toLowerCase();
    this._attrs.delete(key);
    if (key === "checked" && !this._checkedDirty) this._checked = false;
  }

  get id() {
    return this.getAttribute("id") || "";
  }
  set id(val) {
    if (val) this.setAttribute("id", val);
    else this.removeAttribute("id");
  }

  get className() {
    return this.getAttribute("class") || "";
  }
  set className(val) {
    if (val) this.setAttribute("class", val);
    else this.removeAttribute("class");
  }

  get hidden() {
    return this.hasAttribute("hidden");
  }
  set hidden(val) {
    if (val) this.setAttribute("hidden", "");
    else this.removeAttribute("hidden");
  }

  get disabled() {
    return this.hasAttribute("disabled");
  }
  set disabled(val) {
    if (val) this.setAttribute("disabled", "");
    else this.removeAttribute("disabled");
  }

  get readOnly() {
    return this.hasAttribute("readonly");
  }
  set readOnly(val) {
    if (val) this.setAttribute("readonly", "");
    else this.removeAttribute("readonly");
  }

  get required() {
    return this.hasAttribute("required");
  }
  set required(val) {
    if (val) this.setAttribute("required", "");
    else this.removeAttribute("required");
  }

  get open() {
    return this.hasAttribute("open");
  }
  set open(val) {
    const prev = this.open;
    if (val) this.setAttribute("open", "");
    else this.removeAttribute("open");
    if (this.tagName === "DETAILS" && prev !== Boolean(val)) {
      this.dispatchEvent(new DomEvent("toggle", { bubbles: false }));
    }
  }

  get title() {
    return this.getAttribute("title") || "";
  }
  set title(val) {
    this.setAttribute("title", val);
  }

  get name() {
    return this.getAttribute("name") || "";
  }
  set name(val) {
    this.setAttribute("name", val);
  }

  get placeholder() {
    return this.getAttribute("placeholder") || "";
  }
  set placeholder(val) {
    this.setAttribute("placeholder", val);
  }

  get type() {
    if (this.tagName === "BUTTON") return (this.getAttribute("type") || "submit").toLowerCase();
    if (this.tagName === "INPUT") return (this.getAttribute("type") || "text").toLowerCase();
    return this.getAttribute("type") || "";
  }
  set type(val) {
    this.setAttribute("type", val);
  }

  get checked() {
    return Boolean(this._checked);
  }
  set checked(val) {
    this._checkedDirty = true;
    const next = Boolean(val);
    this._checked = next;
    if (next && this.tagName === "INPUT" && this.type === "radio" && this.name && this.ownerDocument) {
      for (const peer of this.ownerDocument.querySelectorAll(`input[type=radio][name="${this.name}"]`)) {
        if (peer !== this) {
          peer._checkedDirty = true;
          peer._checked = false;
        }
      }
    }
  }

  get value() {
    if (this._value !== undefined) return this._value;
    if (this.hasAttribute("value")) return this.getAttribute("value");
    if (this.tagName === "TEXTAREA" || this.tagName === "OUTPUT") return this.textContent;
    return "";
  }
  set value(val) {
    const str = String(val ?? "");
    this._value = str;
    if (this.tagName === "OUTPUT") this.textContent = str;
  }

  focus() {
    if (!this.disabled && this.ownerDocument) this.ownerDocument.activeElement = this;
  }

  select() {}

  scrollIntoView() {}

  getClientRects() {
    if (this.hidden || this.closest("[hidden]")) return [];
    const closedDetails = this.closest("details:not([open])");
    if (closedDetails && this !== closedDetails.querySelector("summary")) return [];
    return [{ width: 120, height: 32 }];
  }

  click() {
    if (this.disabled) return;
    if (this.tagName === "INPUT" && this.type === "checkbox") {
      this.checked = !this.checked;
    } else if (this.tagName === "INPUT" && this.type === "radio") {
      this.checked = true;
    }
    const event = new DomEvent("click", { bubbles: true, cancelable: true });
    const notCancelled = this.dispatchEvent(event);
    if (notCancelled && this.tagName === "BUTTON" && this.type === "submit") {
      this.closest("form")?.requestSubmit();
    }
  }

  closest(selector) {
    for (let cur = this; cur && cur.nodeType === 1; cur = cur.parentNode) {
      if (matchesSelector(cur, selector)) return cur;
    }
    return null;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  querySelectorAll(selector) {
    const results = new NodeListArray();
    const visit = (node) => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (matchesSelector(child, selector)) results.push(child);
          visit(child);
        }
      }
    };
    visit(this);
    return results;
  }

  cloneNode(deep = false) {
    const clone = this.ownerDocument.createElement(this.tagName);
    for (const [k, v] of this._attrs.entries()) clone.setAttribute(k, v);
    clone._value = this._value;
    clone._checked = this._checked;
    clone._checkedDirty = this._checkedDirty;
    if (deep) {
      for (const child of this.childNodes) clone.append(child.cloneNode(true));
    }
    return clone;
  }
}


class SVGDomElement extends DomElement {}
class HTMLDomElement extends DomElement {}
class HTMLInputDomElement extends HTMLDomElement {}
class HTMLTextAreaDomElement extends HTMLDomElement {}
class HTMLButtonDomElement extends HTMLDomElement {}

class HTMLOptionDomElement extends HTMLDomElement {
  get value() {
    return this.hasAttribute("value") ? this.getAttribute("value") : this.textContent.trim();
  }
  set value(val) {
    this.setAttribute("value", String(val ?? ""));
  }
}

class HTMLSelectDomElement extends HTMLDomElement {
  constructor(tagName, ownerDocument) {
    super(tagName, ownerDocument);
    this._selectedValue = null;
    this._explicitUnmatched = false;
  }

  get options() {
    return this.querySelectorAll("option");
  }

  get selectedOptions() {
    const opts = this.options;
    const current = this.value;
    const matched = opts.filter((opt) => opt.value === current);
    return matched.length > 0 ? matched : opts.slice(0, 1);
  }

  replaceChildren(...nodes) {
    this._explicitUnmatched = false;
    super.replaceChildren(...nodes);
  }

  get value() {
    const opts = this.options;
    if (this._selectedValue !== null && opts.some((opt) => opt.value === this._selectedValue)) {
      return this._selectedValue;
    }
    if (this._explicitUnmatched) return "";
    return opts[0]?.value ?? "";
  }

  set value(val) {
    const str = String(val ?? "");
    if (this.options.some((opt) => opt.value === str)) {
      this._selectedValue = str;
      this._explicitUnmatched = false;
    } else {
      this._selectedValue = null;
      this._explicitUnmatched = true;
    }
  }
}

class HTMLFormDomElement extends HTMLDomElement {
  reset() {
    for (const control of this.querySelectorAll("input, textarea, select")) {
      if (control.tagName === "SELECT") {
        control._selectedValue = null;
        control._explicitUnmatched = false;
      } else if (control.tagName === "INPUT" && ["checkbox", "radio"].includes(control.type)) {
        control._checkedDirty = false;
        control._checked = control.hasAttribute("checked");
      } else {
        control.value = control.getAttribute("value") || "";
      }
    }
  }

  requestSubmit() {
    const submitEvent = new DomEvent("submit", { bubbles: true, cancelable: true });
    this.dispatchEvent(submitEvent);
  }
}

class HTMLTemplateDomElement extends HTMLDomElement {
  constructor(tagName, ownerDocument) {
    super(tagName, ownerDocument);
    this.content = new DocumentFragmentNode(ownerDocument);
  }

  cloneNode(deep = false) {
    const clone = super.cloneNode(false);
    if (deep) clone.content = this.content.cloneNode(true);
    return clone;
  }
}

class HTMLCanvasDomElement extends HTMLDomElement {
  constructor(tagName, ownerDocument) {
    super(tagName, ownerDocument);
    this._width = 300;
    this._height = 150;
  }

  get width() {
    return Number(this.getAttribute("width") ?? this._width);
  }
  set width(val) {
    this._width = Number(val) || 0;
    this.setAttribute("width", String(this._width));
  }

  get height() {
    return Number(this.getAttribute("height") ?? this._height);
  }
  set height(val) {
    this._height = Number(val) || 0;
    this.setAttribute("height", String(this._height));
  }

  getContext() {
    return {
      fillStyle: "#000",
      font: "",
      textAlign: "left",
      imageSmoothingEnabled: true,
      clearRect() {},
      fillRect() {},
      fillText() {},
      drawImage() {},
      setTransform() {},
    };
  }

  toDataURL() {
    return "data:image/png;base64,iVBORw0KGgo=";
  }
}

class HTMLVideoDomElement extends HTMLDomElement {
  constructor(tagName, ownerDocument) {
    super(tagName, ownerDocument);
    this.readyState = 0;
    this.videoWidth = 640;
    this.videoHeight = 480;
    this.srcObject = null;
  }

  play() {
    return Promise.resolve();
  }
}

// --- Zero-Dependency CSS Selector Engine ---

function splitTopLevel(input, delimiterChar) {
  const parts = [];
  let depthBracket = 0;
  let depthParen = 0;
  let quote = null;
  let start = 0;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "[") depthBracket += 1;
    else if (ch === "]") depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === "(") depthParen += 1;
    else if (ch === ")") depthParen = Math.max(0, depthParen - 1);
    else if (ch === delimiterChar && depthBracket === 0 && depthParen === 0) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}

function parseChain(selector) {
  const steps = [];
  let depthBracket = 0;
  let depthParen = 0;
  let quote = null;
  let current = "";
  let pendingCombinator = " ";

  const flush = (nextCombinator) => {
    const trimmed = current.trim();
    if (trimmed) {
      steps.push({ compound: trimmed, combinator: steps.length === 0 ? null : pendingCombinator });
      pendingCombinator = nextCombinator;
      current = "";
    } else if (nextCombinator === ">") {
      pendingCombinator = ">";
    }
  };

  for (let i = 0; i < selector.length; i += 1) {
    const ch = selector[i];
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (ch === "[") {
      depthBracket += 1;
      current += ch;
    } else if (ch === "]") {
      depthBracket = Math.max(0, depthBracket - 1);
      current += ch;
    } else if (ch === "(") {
      depthParen += 1;
      current += ch;
    } else if (ch === ")") {
      depthParen = Math.max(0, depthParen - 1);
      current += ch;
    } else if (depthBracket === 0 && depthParen === 0 && ch === ">") {
      flush(">");
    } else if (depthBracket === 0 && depthParen === 0 && /\s/.test(ch)) {
      if (current.trim()) flush(" ");
    } else {
      current += ch;
    }
  }
  flush(" ");
  return steps;
}

function matchesCompound(element, compound) {
  let i = 0;
  while (i < compound.length) {
    const ch = compound[i];
    if (ch === "*") {
      i += 1;
    } else if (ch === "#") {
      let end = i + 1;
      while (end < compound.length && !/[#.[:)]/.test(compound[end])) end += 1;
      if (element.id !== compound.slice(i + 1, end)) return false;
      i = end;
    } else if (ch === ".") {
      let end = i + 1;
      while (end < compound.length && !/[#.[:)]/.test(compound[end])) end += 1;
      if (!element.classList.contains(compound.slice(i + 1, end))) return false;
      i = end;
    } else if (ch === "[") {
      let end = i + 1;
      let quote = null;
      while (end < compound.length) {
        const c = compound[end];
        if (quote) {
          if (c === quote) quote = null;
        } else if (c === '"' || c === "'") {
          quote = c;
        } else if (c === "]") {
          break;
        }
        end += 1;
      }
      const inside = compound.slice(i + 1, end).trim();
      const eqIdx = inside.indexOf("=");
      if (eqIdx < 0) {
        if (!element.hasAttribute(inside)) return false;
      } else {
        const attrName = inside.slice(0, eqIdx).trim().toLowerCase();
        let expected = inside.slice(eqIdx + 1).trim();
        if (
          (expected.startsWith('"') && expected.endsWith('"')) ||
          (expected.startsWith("'") && expected.endsWith("'"))
        ) {
          expected = expected.slice(1, -1);
        }
        const actual = attrName === "type" ? element.type : element.getAttribute(attrName);
        if (actual !== expected) return false;
      }
      i = end + 1;
    } else if (ch === ":") {
      if (compound.startsWith(":not(", i)) {
        let depth = 1;
        let end = i + 5;
        while (end < compound.length && depth > 0) {
          if (compound[end] === "(") depth += 1;
          else if (compound[end] === ")") depth -= 1;
          end += 1;
        }
        const inner = compound.slice(i + 5, end - 1);
        if (matchesSelector(element, inner)) return false;
        i = end;
      } else if (compound.startsWith(":checked", i)) {
        if (!element.checked) return false;
        i += 8;
      } else if (compound.startsWith(":disabled", i)) {
        if (!element.disabled) return false;
        i += 9;
      } else {
        return false;
      }
    } else {
      let end = i;
      while (end < compound.length && !/[#.[:]/.test(compound[end])) end += 1;
      const tag = compound.slice(i, end).toUpperCase();
      if (element.tagName !== tag) return false;
      i = end;
    }
  }
  return true;
}

function matchesChain(element, steps, index) {
  const step = steps[index];
  if (!matchesCompound(element, step.compound)) return false;
  if (index === 0) return true;
  if (step.combinator === ">") {
    const parent = element.parentElement;
    return Boolean(parent && matchesChain(parent, steps, index - 1));
  }
  for (let anc = element.parentElement; anc; anc = anc.parentElement) {
    if (matchesChain(anc, steps, index - 1)) return true;
  }
  return false;
}

function matchesSelector(element, selectorGroup) {
  if (!element || element.nodeType !== 1) return false;
  for (const part of splitTopLevel(selectorGroup, ",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const steps = parseChain(trimmed);
    if (steps.length > 0 && matchesChain(element, steps, steps.length - 1)) return true;
  }
  return false;
}

class DomDocument extends DomNode {
  constructor() {
    super(9, null);
    this.ownerDocument = this;
    this.documentElement = null;
    this.body = null;
    this.activeElement = null;
    this.hidden = false;
    this._pendingPromises = new Set();
    this._asyncErrors = [];
  }

  _trackPromise(promise, eventType, target) {
    const tracked = Promise.resolve(promise)
      .catch((error) => {
        this._recordError(error, eventType, target);
      })
      .finally(() => {
        this._pendingPromises.delete(tracked);
      });
    this._pendingPromises.add(tracked);
  }

  _recordError(error, eventType, target) {
    this._asyncErrors.push({
      eventType,
      target: describeElement(target),
      error,
    });
  }

  createElement(tagName) {
    const lower = String(tagName).toLowerCase();
    if (SVG_TAGS.has(lower)) return new SVGDomElement(lower, this);
    if (lower === "input") return new HTMLInputDomElement(lower, this);
    if (lower === "textarea") return new HTMLTextAreaDomElement(lower, this);
    if (lower === "select") return new HTMLSelectDomElement(lower, this);
    if (lower === "option") return new HTMLOptionDomElement(lower, this);
    if (lower === "button") return new HTMLButtonDomElement(lower, this);
    if (lower === "form") return new HTMLFormDomElement(lower, this);
    if (lower === "template") return new HTMLTemplateDomElement(lower, this);
    if (lower === "canvas") return new HTMLCanvasDomElement(lower, this);
    if (lower === "video") return new HTMLVideoDomElement(lower, this);
    return new HTMLDomElement(lower, this);
  }

  getElementById(id) {
    const target = String(id);
    if (!target || !this.documentElement) return null;
    const search = (node) => {
      if (node.nodeType === 1 && node.id === target) return node;
      for (const child of node.childNodes) {
        const found = search(child);
        if (found) return found;
      }
      return null;
    };
    return search(this.documentElement);
  }

  querySelector(selector) {
    return this.documentElement?.querySelector(selector) ?? null;
  }

  querySelectorAll(selector) {
    if (!this.documentElement) return new NodeListArray();
    const results = new NodeListArray();
    if (matchesSelector(this.documentElement, selector)) results.push(this.documentElement);
    results.push(...this.documentElement.querySelectorAll(selector));
    return results;
  }
}

function parseHtmlDocument(html) {
  const doc = new DomDocument();
  const stack = [{ container: doc, closeTag: null }];
  const tokenRegex = /<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-zA-Z0-9:-]+)\s*>|<([a-zA-Z0-9:-]+)([^>]*?)(\/?)>/gi;
  const attrRegex = /([a-zA-Z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

  let lastIndex = 0;
  for (const match of html.matchAll(tokenRegex)) {
    const textChunk = html.slice(lastIndex, match.index);
    if (textChunk) {
      stack[stack.length - 1].container.append(new TextNode(decodeEntities(textChunk), doc));
    }
    lastIndex = match.index + match[0].length;

    const [, closingTag, openingTag, rawAttrs, selfClosingSlash] = match;
    if (closingTag) {
      const lowerClose = closingTag.toLowerCase();
      for (let i = stack.length - 1; i >= 1; i -= 1) {
        if (stack[i].closeTag === lowerClose) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    if (!openingTag) continue;

    const lowerOpen = openingTag.toLowerCase();
    const el = doc.createElement(lowerOpen);
    for (const attrMatch of rawAttrs.matchAll(attrRegex)) {
      const attrName = attrMatch[1];
      const rawVal = attrMatch[2] ?? attrMatch[3] ?? attrMatch[4] ?? "";
      el.setAttribute(attrName, decodeEntities(rawVal));
    }

    stack[stack.length - 1].container.append(el);
    if (lowerOpen === "html") doc.documentElement = el;
    if (lowerOpen === "body") doc.body = el;

    const isSelfClosing = Boolean(selfClosingSlash) || VOID_TAGS.has(lowerOpen);
    if (!isSelfClosing) {
      if (lowerOpen === "template") {
        stack.push({ container: el.content, closeTag: "template" });
      } else {
        stack.push({ container: el, closeTag: lowerOpen });
      }
    }
  }
  return doc;
}

function describeElement(el) {
  if (!el || el.nodeType !== 1) return String(el);
  const idPart = el.id ? `#${el.id}` : "";
  const classPart = el.className ? `.${el.className.trim().replace(/\s+/g, ".")}` : "";
  const label = (el.textContent || el.getAttribute("aria-label") || "").trim().slice(0, 40);
  return `<${el.tagName.toLowerCase()}${idPart}${classPart}> (${label || "no-label"})`;
}


// --- Mock Stateful Tauri Backend ---

function createTauriHarness(doc) {
  const calls = [];
  const qrModules41 = Array.from({ length: 41 * 41 }, (_, i) => i % 5 === 0);
  const validCyq1Key = "CYQ1-AESCI-JBEEQ-SCIJB-EEQSC-IJBEE-QSCIJ-BEEQS-CIJBE-EQSCI-JBEEQ-SCJUX-5SAOA";
  const recoveryQr = () => ({
    compact_code: validCyq1Key.replaceAll("-", ""),
    grouped_code: validCyq1Key,
    qr_size: 41,
    qr_modules: qrModules41,
  });

  const state = {
    sessionState: "cold_locked",
    vaultExists: true,
    biometricAvailable: true,
    biometricEnrolled: true,
    keychainEnrolled: true,
    distressConfigured: false,
    distressShreds: false,
    failNextUnlock: false,
    failCreateBiometric: false,
    updateRequiredBytes: null,
    vaultGeneration: 1,
    nextDialogFile: "/Users/test/Documents/sample.txt",
    nextDialogSaveFile: "/Users/test/Documents/exported-output.txt",
    nextDialogDir: "/Users/test/iCloud/CoyoteVault",
    profiles: [
      {
        profile_id: "77777777-7777-4777-8777-777777777777",
        display_name: "Personal Vault",
        data_dir: "/Users/test/iCloud/CoyoteVault",
        blind_channel_id: "01".repeat(32),
        last_opened_unix: 1700000900,
        active: true,
      },
      {
        profile_id: "88888888-8888-4888-8888-888888888888",
        display_name: "Work Vault",
        data_dir: "/Users/test/Dropbox/WorkVault",
        blind_channel_id: "02".repeat(32),
        last_opened_unix: 1700000800,
        active: false,
      },
    ],
    preferences: {
      last_profile_id: "77777777-7777-4777-8777-777777777777",
      clipboard_clear_seconds: 30,
      sidebar_collapsed: false,
      sort_by: "title_asc",
      lock_requires_password: false,
      theme_mode: "system",
      keep_in_background: true,
      auto_lock_seconds: 1200,
      fixed_lock_seconds: 0,
      lock_on_window_close: false,
      lock_on_screen_lock: true,
      master_password_cadence_seconds: 2592000,
      item_icon_seeds: {},
    },
    masterPasswordRequired: false,
    masterPasswordCadenceSecs: 2592000,
    masterPasswordDueAtUnix: Math.floor(Date.now() / 1000) + 2592000,
    masterPasswordWarningDue: false,
    personalFolders: [
      {
        folder_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        revision: 1,
        name: "Work",
        updated_at_unix: 1700000000,
      },
    ],
    sharedFolders: [
      {
        folder_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        name: "Engineering",
        key_epoch: 1,
        member_count: 2,
        is_owner: true,
      },
    ],
    slots: [
      {
        slot_id: "11111111-1111-4111-8111-111111111111",
        label: "Primary",
        requires_keyfile: true,
        keychain_backed: true,
        has_yubikey: false,
        created_at_unix: 1700000000,
        active: true,
      },
      {
        slot_id: "22222222-2222-4222-8222-222222222222",
        label: "Emergency USB Backup",
        requires_keyfile: true,
        keychain_backed: false,
        has_yubikey: false,
        created_at_unix: 1700000100,
        active: false,
      },
      {
        slot_id: "33333333-3333-4333-8333-333333333333",
        label: "biometric:This Mac",
        requires_keyfile: true,
        keychain_backed: false,
        has_yubikey: false,
        created_at_unix: 1700000200,
        active: false,
      },
    ],
    items: [
      {
        id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        revision: 2,
        title: "GitHub",
        username: "alice",
        item_type: "login",
        subtitle: "alice",
        has_password: true,
        has_totp: true,
        password_history_count: 1,
        url: "github.com",
        notes: "Primary engineering account",
        updated_at_unix: 1700000500,
        folder_id: null,
        favorite: true,
        personal_folder_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        tags: ["work", "dev"],
        trashed_at_unix: null,
        attachment_count: 1,
        linked_item_ids: ["dddddddd-dddd-4ddd-8ddd-dddddddddddd"],
        custom_fields: [
          { label: "Deploy token", kind: "hidden", has_secret: true, value: null },
          {
            label: "SSH key",
            kind: "item_link",
            has_secret: false,
            value: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
          },
        ],
        details: null,
      },
      {
        id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        revision: 1,
        title: "Prod Ed25519",
        username: "",
        item_type: "ssh_key",
        subtitle: "ssh-ed25519",
        has_password: false,
        has_totp: false,
        password_history_count: 0,
        url: null,
        notes: null,
        updated_at_unix: 1700000600,
        folder_id: null,
        favorite: false,
        personal_folder_id: null,
        tags: ["infra"],
        trashed_at_unix: null,
        attachment_count: 0,
        linked_item_ids: [],
        custom_fields: [],
        details: {
          kind: "ssh_key",
          public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test",
          has_private_key: true,
          private_key: null,
          fingerprint: "SHA256:testfingerprint",
          key_type: "ssh-ed25519",
        },
      },
      {
        id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        revision: 1,
        title: "Old Staging Login",
        username: "staging",
        item_type: "login",
        subtitle: "staging",
        has_password: true,
        has_totp: false,
        password_history_count: 0,
        url: "staging.local",
        notes: null,
        updated_at_unix: 1700000700,
        folder_id: null,
        favorite: false,
        personal_folder_id: null,
        tags: [],
        trashed_at_unix: 1700000800,
        attachment_count: 0,
        linked_item_ids: [],
        custom_fields: [],
        details: null,
      },
    ],
    files: [
      {
        id: "ffffffff-ffff-4fff-8fff-ffffffffffff",
        revision: 1,
        filename: "recovery-codes.txt",
        mime_type: "text/plain",
        byte_len: 512,
        notes: null,
        updated_at_unix: 1700000500,
        folder_id: null,
        parent_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        trashed_at_unix: null,
      },
      {
        id: "12121212-1212-4212-8212-121212121212",
        revision: 1,
        filename: "trashed-secret.txt",
        mime_type: "text/plain",
        byte_len: 256,
        notes: null,
        updated_at_unix: 1700000550,
        folder_id: null,
        parent_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        trashed_at_unix: 1700000850,
      },
    ],
  };

  let clipboardGeneration = 0;
  let addedItemSeq = 0;
  const tauriEvents = new Map();
  const mockTitleCollator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });
  let mockIndexCache = { itemsRef: null, len: -1, firstTitle: "", sortedByMode: new Map(), metrics: null };

  function ensureMockSummaryCache() {
    if (
      mockIndexCache.itemsRef === state.items &&
      mockIndexCache.len === state.items.length &&
      mockIndexCache.firstTitle === (state.items[0]?.title || "")
    ) {
      return mockIndexCache;
    }
    let activeCount = 0;
    let favoriteCount = 0;
    let trashCount = 0;
    const byCat = new Map();
    const byPf = new Map();
    const tagMap = new Map();
    for (const item of state.items) {
      if (item.trashed_at_unix != null) {
        trashCount += 1;
        continue;
      }
      activeCount += 1;
      if (item.favorite) favoriteCount += 1;
      byCat.set(item.item_type, (byCat.get(item.item_type) || 0) + 1);
      if (item.personal_folder_id) {
        byPf.set(item.personal_folder_id, (byPf.get(item.personal_folder_id) || 0) + 1);
      }
      for (const tag of item.tags || []) {
        tagMap.set(tag, (tagMap.get(tag) || 0) + 1);
      }
    }
    const sortedTags = [...tagMap.entries()]
      .sort(([a], [b]) => mockTitleCollator.compare(a, b))
      .map(([tag, count]) => ({ tag, count }));
    mockIndexCache = {
      itemsRef: state.items,
      len: state.items.length,
      firstTitle: state.items[0]?.title || "",
      sortedByMode: new Map(),
      metrics: {
        active_count: activeCount,
        favorite_count: favoriteCount,
        trash_count: trashCount,
        by_category: [...byCat.entries()].map(([item_type, count]) => ({ item_type, count })),
        by_personal_folder: [...byPf.entries()].map(([folder_id, count]) => ({ folder_id, count })),
        sorted_tags: sortedTags,
      },
    };
    return mockIndexCache;
  }

  function mockOrderedItems(sortMode) {
    const cache = ensureMockSummaryCache();
    const key = sortMode || "title_asc";
    if (cache.sortedByMode.has(key)) return cache.sortedByMode.get(key);
    const ordered = [...state.items].sort((a, b) => {
      const titleCmp = () => mockTitleCollator.compare(a.title || "", b.title || "") || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
      if (key === "trash_desc") return (b.trashed_at_unix || 0) - (a.trashed_at_unix || 0) || titleCmp();
      if (key === "title_desc") return mockTitleCollator.compare(b.title || "", a.title || "") || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
      if (key === "updated_desc") return (b.updated_at_unix || 0) - (a.updated_at_unix || 0) || titleCmp();
      if (key === "updated_asc") return (a.updated_at_unix || 0) - (b.updated_at_unix || 0) || titleCmp();
      if (key === "size_desc") return (b.total_size_bytes || 0) - (a.total_size_bytes || 0) || titleCmp();
      if (key === "size_asc") return (a.total_size_bytes || 0) - (b.total_size_bytes || 0) || titleCmp();
      return titleCmp();
    });
    cache.sortedByMode.set(key, ordered);
    return ordered;
  }

  async function invoke(cmd, args = {}) {
    calls.push({ cmd, args });
    switch (cmd) {
      case "desktop_bootstrap":
        return {
          profiles: state.profiles.map((p) => ({ ...p })),
          remembered_profile_id: state.profiles[0]?.profile_id || null,
          home_dir: "/Users/test",
          platform: "macos",
          keychain_available: true,
          keychain_backend: "macos-keychain",
          system_chimes: state.systemChimes || [
            { id: "Tink", label: "Tink" },
            { id: "Pop", label: "Pop" },
            { id: "Glass", label: "Glass" },
          ],
          preferences: { ...state.preferences },
        };
      case "list_system_chimes":
        return state.systemChimes || [
          { id: "Tink", label: "Tink" },
          { id: "Pop", label: "Pop" },
          { id: "Glass", label: "Glass" },
        ];
      case "preview_system_chime":
        return null;
      case "list_profiles":
        return {
          profiles: state.profiles.map((p) => ({ ...p })),
        };
      case "daemon_status":
      case "ensure_daemon":
        if (state.pendingDaemonStatusHook) {
          const hook = state.pendingDaemonStatusHook;
          state.pendingDaemonStatusHook = null;
          return hook();
        }
        return {
          status: {
            state: state.sessionState,
            daemon_version: "0.2.10",
            protocol_revision: 1,
            biometric_backend: "macos-touch-id",
            biometric_available: state.biometricAvailable,
            keychain_backend: "macos-keychain",
            keychain_available: true,
            relay_helper_available: false,
            unlocked_slot_id:
              state.sessionState === "unlocked" ? state.slots[0].slot_id : null,
            active_profile_id: state.profiles[0]?.profile_id || null,
            active_profile_name: state.profiles[0]?.display_name || null,
            data_dir: state.profiles[0]?.data_dir || null,
            item_count: state.sessionState === "unlocked" ? state.items.length : null,
            public_key_fingerprint:
              state.sessionState === "unlocked" ? "0123456789abcdef0123456789abcdef" : null,
            vault_generation: state.vaultGeneration,
            last_synced_unix: 1700000900,
            last_sync_error: null,
            update_required_bytes: state.updateRequiredBytes,
            sync_capsule_rekey_pending: false,
            pending_recovery_kit_rotation:
              state.sessionState === "unlocked" && Boolean(state.pendingRecoveryKitRotation),
            recent_secret_targets_in_window:
              state.sessionState === "unlocked" ? Number(state.recentSecretTargetsInWindow || 0) : 0,
            last_lock_reason: state.lastLockReason || null,
            last_lookout_at_unix: state.sessionState === "unlocked" ? state.lastLookoutAtUnix ?? null : null,
            last_lookout_health_score: state.sessionState === "unlocked" ? state.lastLookoutHealthScore ?? null : null,
            last_lookout_issue_count: state.sessionState === "unlocked" ? state.lastLookoutIssueCount ?? null : null,
            lookout_scan_overdue: state.sessionState === "unlocked" && Boolean(state.lookoutScanOverdue),
            unacknowledged_harvest_incidents:
              state.sessionState === "unlocked" ? state.unacknowledgedIncidents || [] : [],
            distress_pin_configured: state.sessionState === "unlocked" && state.distressConfigured,
            lock_on_screen_lock: state.preferences.lock_on_screen_lock !== false,
            master_password_cadence_secs:
              state.sessionState === "unlocked" ? state.masterPasswordCadenceSecs : null,
            master_password_due_at_unix:
              state.sessionState === "unlocked" ? state.masterPasswordDueAtUnix : null,
            master_password_warning_due:
              state.sessionState === "unlocked" && Boolean(state.masterPasswordWarningDue),
          },
        };
      case "inspect_profile": {
        const selected =
          state.profiles.find((entry) => entry.profile_id === args.profileId) || state.profiles[0];
        return {
          inspection: {
            profile_id: selected?.profile_id || null,
            display_name: selected?.display_name || "Personal Vault",
            data_dir: selected?.data_dir || null,
            vault_exists: state.vaultExists,
            valid_vault: state.vaultExists,
            biometric_available: state.biometricAvailable,
            biometric_backend: "macos-touch-id",
            keychain_available: true,
            keychain_backend: "macos-keychain",
            keychain_key_enrolled: state.keychainEnrolled,
            has_human_password_slot: true,
            biometric_enrolled: state.biometricEnrolled,
            biometric_requires_yubikey: false,
            biometric_requires_fido2: false,
            detected_keyfile_path: null,
            password_requires_keyfile: true,
            password_only_yubikey: false,
            has_yubikey_slot: false,
            has_fido2_slot: false,
            master_password_required: Boolean(state.masterPasswordRequired),
          },
        };
      }
      case "path_is_regular_file":
        return true;
      case "save_desktop_preferences":
        state.preferences = { ...state.preferences, ...(args.preferences || {}) };
        return { ...state.preferences };
      case "set_soft_lock_policy":
        return {};
      case "create_vault": {
        state.sessionState = "unlocked";
        state.vaultExists = true;
        const bioDone = Boolean(args.enrollBiometric && !state.failCreateBiometric);
        return {
          profile: {
            profile_id: state.profiles[0].profile_id,
            display_name: args.displayName || "Personal Vault",
            data_dir: args.dataDir,
            blind_channel_id: "01".repeat(32),
            last_opened_unix: 1700001000,
            active: true,
          },
          slot_id: state.slots[0].slot_id,
          recovery_qr: recoveryQr(),
          keyfile_path: args.rememberInKeychain ? null : args.keyfilePath || "/Users/test/coyote.key",
          stored_in_keychain: Boolean(args.rememberInKeychain),
          biometric_enrolled: bioDone,
          public_key: {
            version: 1,
            suite: "X25519-ML-KEM-1024-HKDF-SHA384-AES-256-GCM",
            max_supported_object_bytes: 524288,
            x25519_public_key: "A".repeat(43),
            mlkem1024_public_key: "B".repeat(2091),
          },
        };
      }
      case "unlock_vault":
        if (state.failNextUnlock) {
          state.failNextUnlock = false;
          throw new Error("authentication failed or vault data tampered");
        }
        state.sessionState = "unlocked";
        state.masterPasswordRequired = false;
        state.lastLockReason = null;
        return {
          slot_id: state.slots[0].slot_id,
          item_count: state.items.length,
          state: "unlocked",
          used_keychain: true,
        };
      case "unlock_biometric":
        if (state.masterPasswordRequired) {
          throw new Error("authentication failed or vault data tampered");
        }
        state.sessionState = "unlocked";
        return {
          slot_id: state.slots[0].slot_id,
          item_count: state.items.length,
          state: "unlocked",
          used_keychain: true,
        };
      case "lock_vault":
        if (args.requireMasterPassword) {
          state.sessionState = "cold_locked";
          state.masterPasswordRequired = true;
          state.lastLockReason = { kind: "master_password_required" };
        } else {
          state.sessionState = args.hard ? "cold_locked" : "soft_locked";
        }
        return { state: state.sessionState };
      case "reverify_master_password":
        state.masterPasswordWarningDue = false;
        state.masterPasswordDueAtUnix = Math.floor(Date.now() / 1000) + state.masterPasswordCadenceSecs;
        return {};
      case "set_master_password_cadence":
        if (args.cadenceSecs > state.masterPasswordCadenceSecs && !args.currentPassword) {
          throw new Error("[step_up_required] Confirm your Master Password to update this periodic security schedule.");
        }
        state.masterPasswordCadenceSecs = args.cadenceSecs;
        if (args.currentPassword) {
          state.masterPasswordWarningDue = false;
        }
        state.masterPasswordDueAtUnix = Math.floor(Date.now() / 1000) + args.cadenceSecs;
        return {};
      case "list_items":
        if (state.pendingListItemsHook) {
          const hook = state.pendingListItemsHook;
          state.pendingListItemsHook = null;
          return hook();
        }
        return { items: state.items.map((item) => ({ ...item })) };
      case "query_items": {
        if (state.pendingQueryItemsHook) {
          const hook = state.pendingQueryItemsHook;
          state.pendingQueryItemsHook = null;
          return hook(args.query);
        }
        const q = args.query || {};
        const scope = q.scope || { kind: "all" };
        const wantTrash = scope.kind === "trash";
        const sortMode = wantTrash ? "trash_desc" : q.sort_by || "title_asc";
        const cache = ensureMockSummaryCache();
        const ordered = mockOrderedItems(sortMode);
        const firstActive = ordered.find((item) => item.trashed_at_unix == null)?.id || null;
        const rawTokens = String(q.search_query || "")
          .trim()
          .toLowerCase()
          .split(/\s+/)
          .filter(Boolean);
        const nowUnix = Number(q.now_unix || Math.floor(Date.now() / 1000));
        const terms = [];
        let reqTotp = Boolean(q.require_totp);
        let reqFiles = Boolean(q.require_files);
        let reqFav = Boolean(q.require_favorites);
        let onlyExpired = false;
        const tagFilters = [];
        for (const tok of rawTokens) {
          if (tok === "has:2fa" || tok === "has:totp") reqTotp = true;
          else if (tok === "has:file" || tok === "has:files" || tok === "has:attachment") reqFiles = true;
          else if (tok === "is:fav" || tok === "is:favorite" || tok === "is:starred") reqFav = true;
          else if (tok === "is:expired") onlyExpired = true;
          else if (tok.startsWith("tag:") && tok.length > 4) tagFilters.push(tok.slice(4).replace(/^#+/, ""));
          else if (tok.startsWith("#") && tok.length > 1) tagFilters.push(tok.slice(1));
          else terms.push(tok);
        }
        const matched = [];
        for (const item of ordered) {
          if (wantTrash !== (item.trashed_at_unix != null)) continue;
          if (scope.kind === "favorites" && !item.favorite) continue;
          if (scope.kind === "category" && item.item_type !== scope.item_type) continue;
          if (scope.kind === "personal" && item.personal_folder_id !== scope.folder_id) continue;
          if (scope.kind === "shared" && item.folder_id !== scope.folder_id) continue;
          if (scope.kind === "tag" && !(item.tags || []).includes(scope.tag)) continue;
          if (reqFav && !item.favorite) continue;
          if (reqTotp && !item.has_totp) continue;
          if (reqFiles && !(item.attachment_count > 0)) continue;
          const expired = typeof item.expires_at_unix === "number" && item.expires_at_unix <= nowUnix;
          if (onlyExpired && !expired) continue;
          if (q.exclude_expired && !onlyExpired && expired) continue;
          if (tagFilters.length > 0 && !tagFilters.every((tf) => (item.tags || []).some((t) => t.toLowerCase().includes(tf)))) {
            continue;
          }
          if (terms.length > 0) {
            const blob = `${item.title || ""} ${item.url || ""} ${item.username || ""} ${item.subtitle || ""} ${(item.tags || []).join(" ")} ${item.item_type || ""}`.toLowerCase();
            if (!terms.every((term) => blob.includes(term))) continue;
          }
          matched.push(item);
        }
        const limit = Math.min(500, Math.max(1, Number(q.limit || 200)));
        const offset = Math.min(matched.length, Math.max(0, Number(q.offset || 0)));
        const slice = matched.slice(offset, offset + limit).map((item) => ({ ...item }));
        let selectedIndex = null;
        let prevItemId = null;
        let nextItemId = null;
        if (q.selected_id) {
          const pos = matched.findIndex((item) => item.id === q.selected_id);
          if (pos >= 0) {
            selectedIndex = pos;
            prevItemId = pos > 0 ? matched[pos - 1].id : null;
            nextItemId = pos + 1 < matched.length ? matched[pos + 1].id : null;
          }
        }
        return {
          page: {
            items: slice,
            offset,
            total_matched: matched.length,
            scope_total: wantTrash ? cache.metrics.trash_count : cache.metrics.active_count,
            total_items: state.items.length,
            selected_index: selectedIndex,
            prev_item_id: prevItemId,
            next_item_id: nextItemId,
            first_active_item_id: firstActive,
            sidebar_metrics: q.include_sidebar_metrics ? cache.metrics : null,
          },
        };
      }
      case "get_item_summaries": {
        const wanted = new Set(args.ids || []);
        return {
          items: state.items.filter((entry) => wanted.has(entry.id)).map((entry) => ({ ...entry })),
        };
      }
      case "get_linked_items": {
        const source = state.items.find((entry) => entry.id === args.id);
        const links = [];
        for (const field of source?.custom_fields || []) {
          if (field.kind === "item_link" && field.value) {
            const target = state.items.find((entry) => entry.id === field.value);
            if (target) links.push({ label: field.label, incoming: false, item: { ...target } });
          }
        }
        for (const candidate of state.items) {
          if (candidate.id !== args.id && (candidate.linked_item_ids || []).includes(args.id)) {
            links.push({ label: "Linked from", incoming: true, item: { ...candidate } });
          }
        }
        return { links };
      }
      case "get_item_summary": {
        const summary = state.items.find((entry) => entry.id === args.id);
        if (!summary) throw new Error("item not found");
        return { item: { ...summary } };
      }
      case "get_item": {
        const found = state.items.find((entry) => entry.id === args.id) || state.items[0];
        const isSecureNote = found.item_type === "secure_note";
        return {
          item: {
            ...found,
            password: args.reveal && !isSecureNote ? "revealed-item-secret" : null,
            notes: isSecureNote ? (args.reveal ? found.notes : null) : found.notes,
            totp: args.reveal ? "JBSWY3DPEHPK3PXP" : null,
          },
        };
      }
      case "add_item": {
        addedItemSeq += 1;
        const id =
          addedItemSeq === 1
            ? "99999999-9999-4999-8999-999999999999"
            : `99999999-9999-4999-8999-${String(addedItemSeq).padStart(12, "0")}`;
        state.items.push({
          id,
          revision: 1,
          title: args.title,
          username: args.username || "",
          item_type: args.itemType || "login",
          subtitle: args.username || "Item",
          has_password: Boolean(args.password),
          has_totp: Boolean(args.totp),
          password_history_count: 0,
          url: args.url || null,
          notes: args.notes || null,
          updated_at_unix: 1700001000,
          folder_id: args.folderId || null,
          favorite: Boolean(args.favorite),
          personal_folder_id: args.personalFolderId || null,
          tags: args.tags || [],
          trashed_at_unix: null,
          attachment_count: 0,
          linked_item_ids: [],
          custom_fields: [],
          details: null,
        });
        return { id };
      }
      case "update_item": {
        const existing = state.items.find((entry) => entry.id === args.id);
        if (existing) {
          if (args.title !== undefined) existing.title = args.title;
          if (args.username !== undefined) existing.username = args.username;
          if (args.url !== undefined) existing.url = args.url;
          if (!args.keepExistingNotes && args.notes !== undefined) existing.notes = args.notes;
          if (args.folderId !== undefined) existing.folder_id = args.folderId;
          if (args.personalFolderId !== undefined) existing.personal_folder_id = args.personalFolderId;
          if (args.favorite !== undefined) existing.favorite = Boolean(args.favorite);
          if (args.tags !== undefined) existing.tags = args.tags;
          existing.revision = (existing.revision || 1) + 1;
        }
        return { revision: existing?.revision || 3 };
      }
      case "set_item_favorite": {
        const existing = state.items.find((entry) => entry.id === args.id);
        if (existing) {
          existing.favorite = Boolean(args.favorite);
          existing.revision = (existing.revision || 1) + 1;
        }
        return { revision: existing?.revision || 3 };
      }
      case "trash_item": {
        const existing = state.items.find((entry) => entry.id === args.id);
        if (existing) existing.trashed_at_unix = 1700009900;
        return { revision: 3 };
      }
      case "restore_item": {
        const existing = state.items.find((entry) => entry.id === args.id);
        if (existing) existing.trashed_at_unix = null;
        return { revision: 3 };
      }
      case "clear_password_history":
        return { revision: 3 };
      case "delete_item":
        state.items = state.items.filter((entry) => entry.id !== args.id);
        return null;
      case "delete_personal_folder":
        state.personalFolders = state.personalFolders.filter((f) => f.folder_id !== args.folderId);
        for (const item of state.items) {
          if (item.personal_folder_id === args.folderId) item.personal_folder_id = null;
        }
        return null;
      case "delete_file":
      case "revoke_slot":
      case "clear_clipboard":
      case "clear_locked_drop_secrets":
      case "copy_public_text":
      case "disarm_clipboard_timer":
      case "print_window":
      case "set_quick_access_window":
      case "open_quick_access_window":
      case "open_mini_item_window":
      case "open_item_in_main_window":
      case "hide_auxiliary_window":
      case "reveal_auxiliary_window":
      case "open_item_url":
      case "reveal_in_folder":
      case "send_to_background":
      case "quit_application":
        return null;
      case "empty_trash":
        return { purged: 1 };
      case "copy_secret":
      case "copy_item_secret":
        clipboardGeneration += 1;
        return {
          clear_after_secs: state.preferences.clipboard_clear_seconds,
          generation: clipboardGeneration,
        };
      case "reveal_item_secret":
        return "revealed-field-secret";
      case "generate_totp":
        return {
          code: "482910",
          period: 30,
          seconds_remaining: 24,
          digits: 6,
          algorithm: "SHA1",
          issuer: "GitHub",
        };
      case "get_password_history":
        return {
          entries: [{ password: "previous-secret-password", replaced_at_unix: 1699999900 }],
        };
      case "list_files":
        return { files: state.files.map((file) => ({ ...file })) };
      case "add_file":
        return { id: "abababab-abab-4bab-8bab-abababababab" };
      case "update_file":
      case "replace_file":
      case "trash_file":
      case "restore_file":
        return { revision: 2 };
      case "save_file":
      case "save_public_key":
      case "export_ssh_public_key":
      case "backup_keyfile":
      case "export_device_key_backup":
      case "save_recovery_png":
        return args.outPath || args.destPath || args.path || state.nextDialogSaveFile;
      case "list_folders":
        return { folders: state.sharedFolders.map((f) => ({ ...f })) };
      case "create_folder":
        return { folder_id: "cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd" };
      case "invite_folder_member":
      case "revoke_folder_member":
        return { path: args.outPath };
      case "accept_folder_invite":
        return { folder_id: state.sharedFolders[0].folder_id };
      case "list_personal_folders":
        return { folders: state.personalFolders.map((f) => ({ ...f })) };
      case "create_personal_folder": {
        const folderId = `efefefef-efef-4fef-8fef-${String(state.personalFolders.length + 1).padStart(12, "0")}`;
        state.personalFolders.push({
          folder_id: folderId,
          revision: 1,
          name: args.name,
          updated_at_unix: 1700001200,
        });
        return { folder_id: folderId };
      }
      case "rename_personal_folder": {
        const target = state.personalFolders.find((f) => f.folder_id === args.folderId);
        if (target && args.name) target.name = args.name;
        return { revision: 2 };
      }
      case "list_slots":
        return { slots: state.slots.map((s) => ({ ...s })) };
      case "enroll_biometric":
        state.biometricEnrolled = true;
        return { slot_id: "44444444-4444-4444-8444-444444444444" };
      case "add_unlock_slot":
        return {
          slot_id: "55555555-5555-4555-8555-555555555555",
          keyfile_path: args.newKeyfilePath || null,
        };
      case "rotate_master_password":
        if (state.distressLockNextSecurityOp) {
          state.distressLockNextSecurityOp = false;
          state.sessionState = "cold_locked";
          throw new Error("authentication failed or vault data tampered");
        }
        return { slot_id: state.slots[0].slot_id };
      case "inspect_recovery_qr":
        return {
          inspection: {
            version: 1,
          },
        };
      case "generate_recovery_qr":
        return {
          qr: {
            compact_code: validCyq1Key.replaceAll("-", ""),
            grouped_code: validCyq1Key,
            qr_size: 41,
            qr_modules: qrModules41,
          },
        };
      case "decode_qr_image_file":
        return validCyq1Key;
      case "decode_totp_qr_image_file":
        return "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
      case "read_private_key_file":
        return "-----BEGIN OPENSSH PRIVATE KEY-----\nmock\n-----END OPENSSH PRIVATE KEY-----\n";
      case "generate_ssh_key": {
        const algo = args.algorithm || "ed25519";
        const keyType =
          algo === "ecdsa_p256"
            ? "ecdsa-sha2-nistp256"
            : algo === "ecdsa_p384"
              ? "ecdsa-sha2-nistp384"
              : "ssh-ed25519";
        return {
          key_type: keyType,
          public_key: `${keyType} AAAAMockPublicKey ${args.comment || "mock"}`,
          private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nmock\n-----END OPENSSH PRIVATE KEY-----\n",
          fingerprint: `SHA256:mockfingerprint-${algo}`,
        };
      }
      case "inspect_ssh_key":
        return {
          key_type: "ssh-ed25519",
          public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey mock",
          private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nmock\n-----END OPENSSH PRIVATE KEY-----\n",
          fingerprint: "SHA256:mockfingerprint",
        };
      case "audit_lookout":
        state.vaultGeneration += 1;
        state.lastLookoutAtUnix = 1700002000;
        if (state.customLookoutReport) {
          state.lastLookoutHealthScore = state.customLookoutReport.health_score;
          state.lastLookoutIssueCount = state.customLookoutReport.items.length;
          state.lookoutScanOverdue = false;
          return { report: state.customLookoutReport };
        }
        state.lastLookoutHealthScore = 92;
        state.lastLookoutIssueCount = 1;
        state.lookoutScanOverdue = false;
        return {
          report: {
            health_score: 92,
            reused_passwords: 0,
            weak_passwords: 1,
            missing_two_factor: 0,
            expiring_or_expired: 0,
            items: [
              {
                item_id: state.items[0].id,
                title: "GitHub",
                item_type: "login",
                issues: ["weak_password"],
              },
            ],
          },
        };
      case "snooze_lookout_nudge":
        state.lookoutScanOverdue = false;
        return {};
      case "acknowledge_harvest_incident":
        if (!args.currentPassword) {
          throw new Error("authentication failed or vault data tampered");
        }
        state.unacknowledgedIncidents = (state.unacknowledgedIncidents || []).filter(
          (entry) => entry.incident_id !== args.incidentId
        );
        return {};
      case "export_vault":
        state.vaultGeneration += 1;
        return {
          report: {
            path: args.outPath,
            format: args.format,
            exported_items: state.items.filter((i) => args.includeTrashed || !i.trashed_at_unix).length,
            exported_files: args.format === "csv" ? 0 : 1,
            exported_folders: 1,
            encrypted: args.format === "kdbx",
            omitted_files: args.format === "csv" ? 1 : 0,
            omitted_password_history_entries: args.format === "csv" ? 1 : 0,
            spreadsheet_neutralized_cells: args.format === "csv" ? 1 : 0,
            formula_like_secret_cells: 0,
          },
        };
      case "import_1pux":
        return {
          report: {
            imported_items: 4,
            created_folders: 1,
            resolved_links: 1,
            unresolved_links: 0,
            imported_attachments: 1,
            imported_trashed: 0,
            skipped_oversized_attachments: 0,
            skipped_excess_attachments: 0,
            passkey_notes_count: 1,
            truncated_fields: 0,
          },
        };
      case "import_kdbx":
        return {
          report: {
            imported_items: 3,
            created_folders: 1,
            imported_attachments: 1,
            trashed_items: args.includeRecycleBin ? 1 : 0,
            skipped_recycle_bin: args.includeRecycleBin ? 0 : 1,
            skipped_oversized_attachments: 0,
            skipped_excess_attachments: 0,
            truncated_fields: 0,
          },
        };
      case "rotate_recovery_kit":
        state.pendingRecoveryKitRotation = true;
        return { qr: recoveryQr() };
      case "retrieve_pending_recovery_kit":
        if (!args.currentPassword) {
          throw new Error("authentication failed or vault data tampered");
        }
        return { qr: recoveryQr() };
      case "finalize_recovery_kit_rotation":
        state.pendingRecoveryKitRotation = false;
        return {};
      case "load_recovery_kit":
        return validCyq1Key;
      case "connect_vault_data_folder":
        state.sessionState = "unlocked";
        return {
          profile: {
            profile_id: state.profiles[0].profile_id,
            display_name: args.displayName || "Personal Vault",
            data_dir: args.dataDir,
            blind_channel_id: "01".repeat(32),
            last_opened_unix: 1700001050,
            active: true,
          },
          slot_id: state.slots[0].slot_id,
          imported_items: 3,
          imported_files: 1,
          used_keychain: Boolean(args.rememberInKeychain),
          biometric_enrolled: Boolean(args.enrollBiometric),
          keyfile_path: args.rememberInKeychain ? null : args.keyfilePath || "/Users/test/coyote.key",
        };
      case "set_distress_pin":
        assert.equal(args.shredVaultHeaders, undefined, "shredVaultHeaders flag must be removed (unconditional shredding)");
        state.distressConfigured = true;
        state.distressPinValue = args.distressPin || "7391-8462";
        return {};
      case "verify_distress_pin":
        assert.equal(args.currentPassword, undefined, "verify_distress_pin must be single-input without Master Password");
        return {
          matches: args.candidatePin === (state.distressPinValue || "7391-8462"),
        };
      case "clear_distress_pin":
        state.distressConfigured = false;
        state.distressPinValue = null;
        return {};
      case "sync_data_directory":
        return { report: { inserted: 1, merged: 0, unchanged: 2, skipped_invalid: 0 } };
      case "compact_data_directory":
        return { compacted_groups: 5, reclaimed_blobs: 1 };
      case "choose_file":
        return state.nextDialogFile;
      case "choose_save_file":
        return args.defaultName
          ? `/Users/test/Exports/${args.defaultName}`
          : state.nextDialogSaveFile;
      case "choose_folder":
      case "choose_directory":
        return state.nextDialogDir;
      case "load_public_key":
        return {
          version: 1,
          suite: "X25519-ML-KEM-1024-HKDF-SHA384-AES-256-GCM",
          max_supported_object_bytes: 524288,
          x25519_public_key: "A".repeat(43),
          mlkem1024_public_key: "B".repeat(2091),
        };
      case "check_risky_keyfile_path":
        return null;
      case "get_integration_capabilities":
        return {
          capabilities: state.integrationCapabilities || {
            password_breach_mode: "PublicDefault",
            account_breach_mode: "PublicDefault",
            email_alias_mode: "Disabled",
            can_generate_aliases: false,
            has_simplelogin_key: false,
            has_hibp_key: false,
            local_raw_dump_configured: false,
            supported_alias_modes: ["Disabled", "Byok"],
            supported_account_modes: ["Disabled", "PublicDefault", "Byok"],
            simplelogin_base_url: null,
            simplelogin_default_mailbox_ids: [],
            simplelogin_share_hostname: false,
            hibp_rpm_limit: 10,
            hibp_raw_dump_path: null,
          },
        };
      case "update_integration_settings": {
        const prev = state.integrationCapabilities || {};
        const hasSl = args.clearSimpleloginKey
          ? false
          : Boolean(args.simpleloginApiKey) || Boolean(prev.has_simplelogin_key);
        const hasHibp = args.clearHibpKey
          ? false
          : Boolean(args.hibpApiKey) || Boolean(prev.has_hibp_key);
        const rawPath = args.clearHibpRawDumpPath ? null : (args.hibpRawDumpPath || prev.hibp_raw_dump_path || null);
        const slMode = args.simpleloginMode === "Byok" && hasSl ? "Byok" : "Disabled";
        const accMode = args.hibpAccountMode === "Byok" && hasHibp ? "Byok" : (args.hibpAccountMode || "PublicDefault");
        state.integrationCapabilities = {
          password_breach_mode: rawPath ? "LocalRawDump" : "PublicDefault",
          account_breach_mode: accMode,
          email_alias_mode: slMode,
          can_generate_aliases: slMode === "Byok",
          has_simplelogin_key: hasSl,
          has_hibp_key: hasHibp,
          local_raw_dump_configured: Boolean(rawPath),
          supported_alias_modes: ["Disabled", "Byok"],
          supported_account_modes: ["Disabled", "PublicDefault", "Byok"],
          simplelogin_base_url: args.simpleloginBaseUrl || null,
          simplelogin_default_mailbox_ids: args.simpleloginDefaultMailboxIds || [],
          simplelogin_share_hostname: Boolean(args.simpleloginShareHostname),
          hibp_rpm_limit: Number(args.hibpRpmLimit || 10),
          hibp_raw_dump_path: rawPath,
        };
        return { capabilities: state.integrationCapabilities };
      }
      case "fetch_alias_options":
        return {
          options: state.aliasOptionsMock || {
            can_create: true,
            prefix_suggestion: "github",
            suffixes: [
              {
                suffix: "@alias.example.org",
                signed_suffix: "signed_tok_1",
                is_custom: true,
                is_premium: true,
              },
            ],
            mailboxes: [
              { id: 7, email: "me@example.org", is_default: true, verified: true },
              { id: 9, email: "work@example.org", is_default: false, verified: true },
            ],
            recommendation: {
              alias: "github.reuse@alias.example.org",
              hostname: "github.com",
            },
          },
        };
      case "create_random_alias":
        return {
          created: {
            alias: args.kind === "uuid" ? "4e0f2a@alias.example.org" : "amber.coyote@alias.example.org",
            id: 101,
          },
        };
      case "create_custom_alias":
        return {
          created: {
            alias: `${args.aliasPrefix}@alias.example.org`,
            id: 102,
          },
        };
      case "start_breach_audit":
        state.breachAuditStatus = state.nextBreachAuditStatus || {
          running: true,
          phase: "checking_accounts",
          completed_steps: 1,
          total_steps: 3,
          checked_at_unix: 1700009000,
          compromised_passwords: 1,
          breached_sites: 1,
          breached_accounts: 0,
          error_message: null,
          findings: [
            {
              item_id: state.items[0].id,
              pwned_password_count: 1337,
              site_breach_names: ["ExampleCorp 2025"],
              account_breach_names: [],
              checked_at_unix: 1700009000,
            },
          ],
        };
        return { status: state.breachAuditStatus };
      case "get_breach_audit_status":
        return {
          status: state.breachAuditStatus || {
            running: false,
            phase: "idle",
            completed_steps: 0,
            total_steps: 0,
            checked_at_unix: null,
            compromised_passwords: 0,
            breached_sites: 0,
            breached_accounts: 0,
            error_message: null,
            findings: [],
          },
        };
      case "cancel_breach_audit":
        state.breachAuditStatus = {
          ...(state.breachAuditStatus || {}),
          running: false,
          phase: "cancelled",
          completed_steps: 0,
          total_steps: 0,
          error_message: null,
          findings: state.breachAuditStatus?.findings || [],
        };
        return { status: state.breachAuditStatus };
      case "get_emergency_recovery_status":
        return {
          status: state.emergencyStatus || {
            active: false,
            relationship_id: null,
            owner_display_name: null,
            policy_epoch: 0,
            threshold: 2,
            total_guardians: 3,
            cooldown_hours: 48,
            verification_question: null,
            guardians: [],
          },
        };
      case "export_contact_card":
        return { path: args.outPath };
      case "load_contact_card": {
        const seq = (state.loadedContactSeq || 0) + 1;
        state.loadedContactSeq = seq;
        const hexDigit = String(seq % 10);
        return {
          label_hint: `Contact ${seq}`,
          fingerprint: hexDigit.repeat(32),
          public_key: {
            suite: "coyote-hybrid-x25519-mlkem1024-v1",
            max_supported_object_bytes: 524288,
            x25519_public_key: `${hexDigit}${"A".repeat(42)}`,
            mlkem1024_public_key: `${hexDigit}${"B".repeat(2090)}`,
          },
        };
      }
      case "configure_emergency_recovery": {
        const guardians = (args.guardians || []).map((entry, idx) => ({
          guardian_index: idx + 1,
          label: entry.label,
          fingerprint: String((idx + 1) % 10).repeat(32),
          public_key: entry.public_key,
        }));
        const epoch = ((state.emergencyStatus?.policy_epoch) || 0) + 1;
        state.emergencyStatus = {
          active: true,
          relationship_id: "12121212-3434-4567-89ab-cdef01234567",
          owner_display_name: args.ownerDisplayName || "Personal Vault",
          policy_epoch: epoch,
          threshold: args.threshold,
          total_guardians: guardians.length,
          cooldown_hours: args.cooldownHours,
          verification_question: args.verificationQuestion || null,
          guardians,
        };
        const invites = guardians.map((g) => ({
          guardian_index: g.guardian_index,
          label: g.label,
          fingerprint: g.fingerprint,
          invite_token: `CYGI1-MOCKINVITE${g.guardian_index}${"X".repeat(32)}`,
          saved_path: null,
        }));
        return { status: state.emergencyStatus, invites };
      }
      case "save_guardian_invite":
        return { path: args.outPath };
      case "disable_emergency_recovery":
        state.emergencyStatus = {
          active: false,
          relationship_id: null,
          owner_display_name: null,
          policy_epoch: (state.emergencyStatus?.policy_epoch || 1) + 1,
          threshold: 2,
          total_guardians: 3,
          cooldown_hours: 48,
          verification_question: null,
          guardians: [],
        };
        return { status: state.emergencyStatus };
      case "accept_guardian_invite":
      case "accept_guardian_invite_from_path": {
        if (!state.guardianPasses) state.guardianPasses = [];
        const pass = {
          pass_id: `dededede-dede-4ede-8ede-${String(state.guardianPasses.length + 1).padStart(12, "0")}`,
          relationship_id: "12121212-3434-4567-89ab-cdef01234567",
          owner_display_name: "Jamie Vault",
          guardian_index: 1,
          guardian_fingerprint: "1".repeat(32),
          threshold: 2,
          total_guardians: 3,
          cooldown_hours: state.nextGuardianCooldownHours ?? 48,
          verification_question: "Where did we hike in 2024?",
          accepted_at_unix: 1700002000,
          active_claim: null,
        };
        state.guardianPasses.push(pass);
        return { pass: { ...pass } };
      }
      case "list_guardian_passes":
        return { passes: (state.guardianPasses || []).map((p) => ({ ...p })) };
      case "delete_guardian_pass":
        state.guardianPasses = (state.guardianPasses || []).filter((p) => p.pass_id !== args.passId);
        return null;
      case "inspect_emergency_recovery_request": {
        const pass = (state.guardianPasses || []).find((p) => p.pass_id === args.passId) || null;
        return {
          inspection: {
            pass_id: pass?.pass_id || null,
            relationship_id: pass?.relationship_id || "12121212-3434-4567-89ab-cdef01234567",
            owner_display_name: pass?.owner_display_name || "Jamie Vault",
            guardian_index: pass?.guardian_index || 1,
            threshold: pass?.threshold || 2,
            total_guardians: pass?.total_guardians || 3,
            cooldown_hours: pass?.cooldown_hours ?? 48,
            verification_question: pass?.verification_question || null,
            request_id_hex: "aa".repeat(48),
            recovery_fingerprint: "f".repeat(32),
            sas_words: ["amber", "coyote", "harbor", "velvet"],
            requester_note: "Lost laptop in transit",
            active_claim: pass?.active_claim || null,
            matches_active_claim: Boolean(pass?.active_claim),
          },
        };
      }
      case "start_guardian_recovery_claim": {
        const pass = (state.guardianPasses || []).find((p) => p.pass_id === args.passId);
        if (!pass) throw new Error("guardian pass not found");
        const nowUnix = Math.floor(Date.now() / 1000);
        const waitSecs = Number(pass.cooldown_hours || 0) * 3600;
        pass.active_claim = {
          request_id_hex: "aa".repeat(48),
          recovery_fingerprint: "f".repeat(32),
          sas_words: ["amber", "coyote", "harbor", "velvet"],
          requester_note: "Lost laptop in transit",
          started_at_unix: nowUnix,
          unlocks_at_unix: nowUnix + waitSecs,
          remaining_seconds: waitSecs,
          ready: waitSecs === 0,
        };
        return { pass: { ...pass } };
      }
      case "export_guardian_locator_token":
        return { token: `CYEL1-MOCKLOCATOR${"L".repeat(40)}` };
      case "approve_guardian_recovery_share":
        return { token: `CYRS1-MOCKSHAREREPLY${"S".repeat(40)}` };
      case "cancel_guardian_recovery_claim": {
        const pass = (state.guardianPasses || []).find((p) => p.pass_id === args.passId);
        if (pass) pass.active_claim = null;
        return { pass: pass ? { ...pass } : null };
      }
      case "read_emergency_token_file":
        return state.nextEmergencyTokenFromFile || `CYER1-MOCKREQUEST${"R".repeat(40)}`;
      case "save_emergency_token_file":
        return args.outPath;
      case "begin_emergency_recovery_ceremony": {
        const nowUnix = Math.floor(Date.now() / 1000);
        state.emergencyCeremony = {
          active: true,
          data_dir: args.dataDir,
          requester_note: args.requesterNote || null,
          request_token: `CYER1-MOCKREQUEST${"R".repeat(40)}`,
          recovery_fingerprint: "f".repeat(32),
          sas_words: ["amber", "coyote", "harbor", "velvet"],
          created_at_unix: nowUnix,
          expires_at_unix: nowUnix + 7 * 86400,
          locator_applied: false,
          relationship_id: null,
          policy_epoch: null,
          threshold: null,
          total_guardians: null,
          cooldown_hours: null,
          challenges: [],
          collected_guardian_indices: [],
          ready_to_complete: false,
        };
        return { ceremony: { ...state.emergencyCeremony } };
      }
      case "resume_emergency_recovery_ceremony":
        return {
          ceremony: state.emergencyCeremony
            ? { ...state.emergencyCeremony }
            : { active: false, challenges: [], collected_guardian_indices: [], ready_to_complete: false },
        };
      case "apply_emergency_locator_token": {
        if (!state.emergencyCeremony) throw new Error("no active ceremony");
        state.emergencyCeremony = {
          ...state.emergencyCeremony,
          locator_applied: true,
          relationship_id: "12121212-3434-4567-89ab-cdef01234567",
          policy_epoch: 1,
          threshold: 2,
          total_guardians: 3,
          cooldown_hours: 48,
          challenges: [
            {
              guardian_index: 1,
              recipient_fingerprint: "1".repeat(32),
              policy_cooldown_hours: 48,
              challenge_token: `CYEC1-CHALLENGE1${"C".repeat(36)}`,
              reply_received: false,
            },
            {
              guardian_index: 2,
              recipient_fingerprint: "2".repeat(32),
              policy_cooldown_hours: 48,
              challenge_token: `CYEC1-CHALLENGE2${"C".repeat(36)}`,
              reply_received: false,
            },
            {
              guardian_index: 3,
              recipient_fingerprint: "3".repeat(32),
              policy_cooldown_hours: 48,
              challenge_token: `CYEC1-CHALLENGE3${"C".repeat(36)}`,
              reply_received: false,
            },
          ],
          collected_guardian_indices: [],
          ready_to_complete: false,
        };
        return { ceremony: { ...state.emergencyCeremony } };
      }
      case "submit_emergency_share_reply": {
        if (!state.emergencyCeremony) throw new Error("no active ceremony");
        const nextIdx = (state.emergencyCeremony.collected_guardian_indices?.length || 0) + 1;
        const collected = [...(state.emergencyCeremony.collected_guardian_indices || []), nextIdx];
        const challenges = (state.emergencyCeremony.challenges || []).map((c) =>
          collected.includes(c.guardian_index) ? { ...c, reply_received: true } : c
        );
        const ready = collected.length >= (state.emergencyCeremony.threshold || 2);
        state.emergencyCeremony = {
          ...state.emergencyCeremony,
          challenges,
          collected_guardian_indices: collected,
          ready_to_complete: ready,
        };
        return { ceremony: { ...state.emergencyCeremony } };
      }
      case "complete_emergency_recovery": {
        state.emergencyCeremony = null;
        state.sessionState = "unlocked";
        state.pendingRecoveryKitRotation = true;
        return {
          profile: state.profiles[0],
          slot_id: state.slots[0].slot_id,
          recovery_qr: recoveryQr(),
          imported_items: 4,
          imported_files: 1,
          used_keychain: Boolean(args.rememberInKeychain),
          keyfile_path: args.rememberInKeychain ? null : (args.keyfilePath || "/Users/test/.coyote/recovered.key"),
          biometric_enrolled: Boolean(args.enrollBiometric),
        };
      }
      case "cancel_emergency_recovery_ceremony":
        state.emergencyCeremony = null;
        return null;
      case "begin_browser_pairing":
        return {
          result: "browser_pairing_ticket_issued",
          pairing_code: "acorn-brisk-cobalt-ember",
          expires_at_unix: 1798700120,
          label: args.label || "Chrome / Firefox",
        };
      case "list_browser_pairings":
        return {
          result: "browser_pairings",
          pairings: state.browserPairings || [],
        };
      case "revoke_browser_pairing":
        state.browserPairings = (state.browserPairings || []).filter(
          (item) => item.pairing_id !== args.pairingId
        );
        return { result: "ack" };
      case "install_browser_native_host":
        return {
          result: "browser_native_host_installed",
          host_binary_path: "/usr/local/bin/coyote-nm-host",
          written_manifests: ["/Users/test/Library/Application Support/Mozilla/NativeMessagingHosts/com.coyotevault.nm.json"],
        };
      case "create_coyote_drop":
        return {
          result: "coyote_drop_created",
          token: "CYDP1-MOCKTOKEN",
          passphrase: args.usePassphrase ? "amber-cedar-delta-frost-orbit" : null,
          expires_at_unix: 1700086400,
          output_path: null,
        };
      case "open_coyote_drop":
        if (state.nextOpenedCoyoteDropPayload) {
          return {
            result: "coyote_drop_opened",
            payload: state.nextOpenedCoyoteDropPayload,
          };
        }
        return {
          result: "coyote_drop_opened",
          payload: {
            title: "Mock Drop",
            item_type: "login",
            username: "alice",
            password: "drop-password",
            totp: null,
            url: null,
            notes: null,
            details: null,
            custom_fields: [],
            sender_note: null,
            created_at_unix: 1700000000,
            expires_at_unix: 1700086400,
          },
        };
      default:
        throw new Error(`Unhandled Tauri invoke command in smoke test: ${cmd}`);
    }
  }

  async function flushAsync() {
    for (let pass = 0; pass < 8; pass += 1) {
      while (doc._pendingPromises.size > 0) {
        await Promise.allSettled([...doc._pendingPromises]);
      }
      await new Promise((resolve) => setImmediate(resolve));
      if (doc._pendingPromises.size === 0) break;
    }
    if (doc._asyncErrors.length > 0) {
      const [first] = doc._asyncErrors.splice(0, doc._asyncErrors.length);
      throw new Error(
        `Uncaught error in '${first.eventType}' handler on ${first.target}: ${first.error?.stack || first.error}`
      );
    }
  }

  return {
    state,
    calls,
    validCyq1Key,
    invoke,
    tauriEvents,
    flushAsync,
  };
}


// --- Install Browser Globals & Boot `app.js` Once ---

const activeTimers = new Set();
const realSetTimeout = globalThis.setTimeout;
const realSetInterval = globalThis.setInterval;
const realClearTimeout = globalThis.clearTimeout;
const realClearInterval = globalThis.clearInterval;

const rawHtml = fs.readFileSync(INDEX_HTML_PATH, "utf8");
const document = parseHtmlDocument(rawHtml);
const harness = createTauriHarness(document);

let prefersLightScheme = false;
const mediaChangeListeners = new Set();

const windowStub = {
  __TAURI__: {
    core: { invoke: (cmd, args) => harness.invoke(cmd, args) },
    event: {
      listen: (name, cb) => {
        harness.tauriEvents.set(name, cb);
        return Promise.resolve(() => harness.tauriEvents.delete(name));
      },
    },
  },
  matchMedia(query) {
    return {
      media: query,
      get matches() {
        return query.includes("light") ? prefersLightScheme : !prefersLightScheme;
      },
      addEventListener(type, cb) {
        if (type === "change") mediaChangeListeners.add(cb);
      },
      removeEventListener(type, cb) {
        if (type === "change") mediaChangeListeners.delete(cb);
      },
    };
  },
  crypto: webcrypto,
  devicePixelRatio: 2,
  print() {},
  addEventListener(type, cb, opts) {
    document.addEventListener(`window:${type}`, cb, opts);
  },
  dispatchEvent(event) {
    return document.dispatchEvent(new DomEvent(`window:${event.type}`));
  },
};

globalThis.window = windowStub;
globalThis.document = document;
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: {
    userAgent: "Macintosh",
    platform: "MacIntel",
    clipboard: { writeText: () => Promise.resolve() },
    mediaDevices: null,
  },
});
globalThis.Element = DomElement;
globalThis.HTMLElement = HTMLDomElement;
globalThis.HTMLInputElement = HTMLInputDomElement;
globalThis.HTMLTextAreaElement = HTMLTextAreaDomElement;
globalThis.HTMLSelectElement = HTMLSelectDomElement;
globalThis.HTMLButtonElement = HTMLButtonDomElement;
globalThis.HTMLFormElement = HTMLFormDomElement;
globalThis.Event = DomEvent;
globalThis.Image = class {
  constructor() {
    this.src = "";
  }
  decode() {
    return Promise.resolve();
  }
};
globalThis.setTimeout = (fn, ms, ...args) => {
  const wrapped = (...cbArgs) => {
    activeTimers.delete(handle);
    if (Number(ms) >= 1000 && harness.state.pauseBackgroundHeartbeat) {
      return;
    }
    return fn(...cbArgs);
  };
  const handle = realSetTimeout(wrapped, ms, ...args);
  handle.unref?.();
  activeTimers.add(handle);
  return handle;
};
globalThis.setInterval = (fn, ms, ...args) => {
  const wrapped = (...cbArgs) => {
    if (Number(ms) >= 5000 && (harness.state.pendingDaemonStatusHook || harness.state.pendingListItemsHook || harness.state.pauseBackgroundHeartbeat)) {
      return;
    }
    return fn(...cbArgs);
  };
  const handle = realSetInterval(wrapped, ms, ...args);
  handle.unref?.();
  activeTimers.add(handle);
  return handle;
};
globalThis.clearTimeout = (handle) => {
  activeTimers.delete(handle);
  realClearTimeout(handle);
};
globalThis.clearInterval = (handle) => {
  activeTimers.delete(handle);
  realClearInterval(handle);
};

const unhandledRejections = [];
process.on("unhandledRejection", (reason) => {
  unhandledRejections.push(reason);
});

await import(APP_JS_URL);
await harness.flushAsync();

test.after(() => {
  for (const timer of activeTimers) {
    realClearTimeout(timer);
    realClearInterval(timer);
  }
  activeTimers.clear();
});

// --- Smoke Tests ---

test("index.html structural, ARIA, and data-target references all resolve", () => {
  assert.equal(decodeEntities("&amp;lt;script&amp;gt; &quot;&#39;"), "&lt;script&gt; \"'");
  const seenIds = new Set();
  for (const el of document.querySelectorAll("[id]")) {
    assert.ok(!seenIds.has(el.id), `Duplicate HTML id="#${el.id}"`);
    seenIds.add(el.id);
  }

  for (const dialog of document.querySelectorAll('[role="dialog"]')) {
    assert.equal(dialog.getAttribute("aria-modal"), "true", `${describeElement(dialog)} missing aria-modal="true"`);
    const labelId = dialog.getAttribute("aria-labelledby");
    assert.ok(labelId && document.getElementById(labelId), `${describeElement(dialog)} aria-labelledby="${labelId}" does not resolve`);
  }

  for (const label of document.querySelectorAll("label[for]")) {
    const targetId = label.getAttribute("for");
    assert.ok(document.getElementById(targetId), `<label for="${targetId}"> target does not exist`);
  }

  for (const eye of document.querySelectorAll("[data-toggle-password]")) {
    const target = document.getElementById(eye.dataset.togglePassword);
    assert.ok(target, `${describeElement(eye)} points to missing #${eye.dataset.togglePassword}`);
    assert.ok(target.hasAttribute("data-secret"), `#${target.id} must carry [data-secret]`);
  }

  for (const picker of document.querySelectorAll("[data-picker]")) {
    const targetId = picker.dataset.target;
    assert.ok(targetId && document.getElementById(targetId), `${describeElement(picker)} data-target="${targetId}" missing`);
  }

  for (const toggle of document.querySelectorAll("[data-collapse-section]")) {
    const sectionId = toggle.dataset.collapseSection;
    assert.ok(sectionId && document.getElementById(sectionId), `${describeElement(toggle)} data-collapse-section="${sectionId}" missing`);
  }
});

test("every <form>, <button>, and modal in index.html is bound by app.js", () => {
  const forms = document.querySelectorAll("form");
  assert.ok(forms.length >= 18, `Expected at least 18 forms, found ${forms.length}`);

  const unboundForms = forms
    .filter((form) => !form.id || form.listenerCount("submit") === 0)
    .map(describeElement);
  assert.deepEqual([...unboundForms], [], `Forms missing submit listeners in app.js:\n  ${unboundForms.join("\n  ")}`);

  const buttons = document.querySelectorAll("button");
  assert.ok(buttons.length >= 100, `Expected at least 100 buttons in index.html, found ${buttons.length}`);

  const unboundButtons = buttons
    .filter((btn) => {
      if (btn.listenerCount("click") > 0) return false;
      if (btn.type === "submit") {
        const parentForm = btn.closest("form");
        if (parentForm && parentForm.listenerCount("submit") > 0) return false;
      }
      return true;
    })
    .map(describeElement);
  assert.deepEqual([...unboundButtons], [], `Buttons missing click/submit bindings in app.js:\n  ${unboundButtons.join("\n  ")}`);

  const modals = document.querySelectorAll("#modal-backdrop > .modal");
  assert.ok(modals.length >= 16, `Expected at least 16 modals in #modal-backdrop, found ${modals.length}`);
  for (const modal of modals) {
    if (modal.id === "quick-access-modal") continue;
    const closeButtons = modal.querySelectorAll("[data-close-modal]");
    assert.ok(closeButtons.length >= 1, `Modal #${modal.id} has no [data-close-modal] button`);
    for (const closeBtn of closeButtons) {
      assert.ok(closeBtn.listenerCount("click") > 0, `Close button in #${modal.id} is not bound`);
    }
  }
});

test("auth-screen modals, onboarding forms, and emergency recovery kit execute cleanly", async () => {
  const byId = (id) => document.getElementById(id);

  // 0. Locked #vault-switcher and #sidebar-preferences are hidden on startup; Cmd+, opens General Preferences only without flashing vault security cards
  assert.equal(byId("vault-switcher").hidden, true);
  assert.equal(byId("sidebar-preferences").hidden, true);
  assert.equal(byId("unlock-vault-quick-switch").hidden, false);
  assert.equal(byId("unlock-vault-quick-switch").children.length, 2);
  assert.equal(
    byId("init-protection-copy").textContent.includes("macOS Keychain"),
    false,
    "Onboarding Device Key copy must be generic across operating systems"
  );
  assert.ok(byId("init-protection-copy").textContent.includes("system credential store"));

  document.dispatchEvent(new DomEvent("keydown", { key: ",", metaKey: true }));
  await harness.flushAsync();
  assert.equal(byId("security-view").hidden, false);
  assert.equal(byId("preferences-locked-bar").hidden, false);
  assert.equal(byId("preferences-tabs").hidden, true);
  for (const vaultOnlyCard of document.querySelectorAll("#security-view [data-vault-only]")) {
    assert.equal(vaultOnlyCard.hidden, true, "Vault-only Preferences cards must remain hidden while locked");
  }
  // Background status poll must NOT yank the user out of General Preferences while locked
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("security-view").hidden, false);
  byId("preferences-back-auth").click();
  assert.equal(byId("auth-view").hidden, false);

  // 1. Unified Connect Existing Vault Folder Modal (CYQ1 + Master Password)
  byId("open-connect-vault").click();
  await harness.flushAsync();
  assert.equal(byId("connect-vault-modal").hidden, false);
  byId("choose-connect-data-dir").click();
  await harness.flushAsync();
  byId("load-connect-recovery-kit").click();
  await harness.flushAsync();
  byId("connect-master-password").value = "correct horse battery staple";
  byId("connect-submit").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "connect_vault_data_folder"));

  // Lock again to exercise Create New Vault (#init-form) requiring Vault Data Folder + biometric skip resilience
  byId("lock-button").click();
  await harness.flushAsync();
  harness.state.sessionState = "cold_locked";

  byId("show-init").click();
  byId("init-password").value = "correct horse battery staple";
  byId("init-password").dispatchEvent(new DomEvent("input"));
  byId("init-confirm").value = "correct horse battery staple";
  byId("init-confirm").dispatchEvent(new DomEvent("input"));
  // Submitting without choosing a Vault Data Folder is blocked client-side before invoking create_vault
  const createsBefore = harness.calls.filter((c) => c.cmd === "create_vault").length;
  byId("init-submit").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "create_vault").length, createsBefore);
  assert.equal(byId("init-error").hidden, false);

  byId("choose-init-data-dir").click();
  await harness.flushAsync();
  harness.state.failCreateBiometric = true;
  byId("init-enable-biometric").checked = true;
  byId("init-submit").click();
  await harness.flushAsync();
  harness.state.failCreateBiometric = false;
  assert.equal(harness.calls.filter((c) => c.cmd === "create_vault").length, createsBefore + 1);
  assert.equal(byId("emergency-keyfile-modal").hidden, false);
  assert.ok(byId("notice-text").textContent.includes("Biometric unlock was skipped"));
  byId("emergency-ack").click();
  byId("emergency-ack").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("emergency-continue").disabled, false);
  byId("emergency-continue").click();
  assert.equal(byId("emergency-keyfile-modal").hidden, true);
  // Onboarding Distress PIN prompt opens automatically with a 1-click "Skip for now" button
  assert.equal(byId("distress-pin-modal").hidden, false);
  assert.equal(byId("skip-distress-pin-onboarding").hidden, false);
  byId("skip-distress-pin-onboarding").click();
  assert.equal(byId("distress-pin-modal").hidden, true);

  // Lock & verify failed unlock_vault scrubs clipboard WITHOUT calling inspect_profile (Distress PIN zero-giveaway)
  byId("lock-button").click();
  await harness.flushAsync();
  byId("show-password-unlock").click();
  const inspectsBeforeFail = harness.calls.filter((c) => c.cmd === "inspect_profile").length;
  const clearsBeforeFail = harness.calls.filter((c) => c.cmd === "clear_clipboard").length;
  harness.state.failNextUnlock = true;
  byId("unlock-password").value = "7391-8462";
  byId("unlock-submit").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "inspect_profile").length, inspectsBeforeFail);
  assert.equal(harness.calls.filter((c) => c.cmd === "clear_clipboard").length, clearsBeforeFail + 1);
  assert.equal(byId("unlock-error").hidden, false);

  // Standard Master Password unlock (#unlock-form)
  byId("unlock-password").value = "correct horse battery staple";
  byId("unlock-submit").click();
  await harness.flushAsync();
  assert.equal(byId("vault-view").hidden, false);
});


test("unlocked workspace modals, generator Fill & Copy, spacebar tags, and all forms execute cleanly", async () => {
  const byId = (id) => document.getElementById(id);

  // 1. New Item Type Picker -> Composer -> Generator Fill & Copy -> Spacebar Tags -> Save
  byId("new-item").click();
  assert.equal(byId("item-type-picker").hidden, false);
  document.querySelector('[data-new-type="login"]').click();
  assert.equal(byId("item-type-picker").hidden, true);
  assert.equal(byId("item-form").hidden, false);

  byId("generate-password").click();
  assert.equal(byId("generator-modal").hidden, false);
  const copyCallsBefore = harness.calls.filter((c) => c.cmd === "copy_secret").length;
  byId("fill-generated-secret").click();
  await harness.flushAsync();
  assert.equal(byId("generator-modal").hidden, true);
  assert.ok(byId("item-password").value.length >= 24, "Generated secret must populate #item-password");
  assert.equal(
    harness.calls.filter((c) => c.cmd === "copy_secret").length,
    copyCallsBefore + 1,
    "Fill & Copy must copy the generated secret before scrubbing generator state"
  );
  assert.notEqual(byId("notice-text").textContent, "There is no secret to copy.");

  // Spacebar tag pill coagulation + custom field
  const tagInput = byId("item-tag-entry");
  tagInput.value = "production";
  tagInput.dispatchEvent(new DomEvent("keydown", { key: " " }));
  assert.equal(tagInput.value, "");
  assert.equal(byId("tag-chip-list").children.length, 1);

  byId("add-custom-field").click();
  assert.equal(byId("custom-field-list").children.length, 1);
  byId("custom-field-list").querySelector("[data-custom-label]").value = "Environment";
  byId("custom-field-list").querySelector("[data-custom-value]").value = "us-east";

  byId("item-title").value = "Production Dashboard";
  byId("item-username").value = "ops@example.com";
  byId("item-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "add_item"));

  // 2. Large Type Modal + DOM scrub on [data-close-modal]
  byId("inspector-more-button").click();
  assert.equal(byId("inspector-more-menu").hidden, false);
  byId("large-type-menu").click();
  await harness.flushAsync();
  assert.equal(byId("large-type-modal").hidden, false);
  assert.ok(byId("large-type-grid").children.length > 0);
  byId("large-type-modal").querySelector("[data-close-modal]").click();
  assert.equal(byId("large-type-modal").hidden, true);
  assert.equal(byId("large-type-grid").children.length, 0);

  // 3. Quick Access Modal + Escape dismissal
  byId("quick-access-open").click();
  assert.equal(byId("quick-access-modal").hidden, false);
  byId("quick-access-search").value = ">lookout";
  byId("quick-access-search").dispatchEvent(new DomEvent("input"));
  document.dispatchEvent(new DomEvent("keydown", { key: "Escape" }));
  assert.equal(byId("quick-access-modal").hidden, true);

  // 4. Personal Folder Modal & Form
  byId("add-personal-folder").click();
  assert.equal(byId("personal-folder-modal").hidden, false);
  byId("personal-folder-name").value = "Travel";
  byId("personal-folder-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("personal-folder-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "create_personal_folder"));

  // 5. Files View & #file-form (trashed files are filtered out of #file-list)
  document.querySelector('[data-category="files"]').click();
  assert.equal(byId("files-view").hidden, false);
  assert.equal(byId("file-list").children.length, 1);
  document.querySelector('[data-target="file-input"][data-picker="open"]').click();
  await harness.flushAsync();
  byId("file-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "add_file"));

  // 5b. Trash inspector hides #edit-item, #menu-attach-file, and #item-attachments; active items exclude trashed attachments
  document.querySelector('[data-view="vault"][data-scope="trash"]').click();
  await harness.flushAsync();
  byId("item-list").children[0].click();
  await harness.flushAsync();
  assert.equal(byId("edit-item").hidden, true);
  assert.equal(byId("menu-attach-file").hidden, true);
  assert.equal(byId("item-attachments").hidden, true);
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  byId("item-list").children[0].click();
  await harness.flushAsync();
  const attachmentButtons = byId("item-attachment-list").querySelectorAll("button");
  const removeAttachmentButton = attachmentButtons.find((btn) => btn.textContent === "Remove");
  assert.ok(removeAttachmentButton, "Expected attachment Remove button in #item-attachment-list");
  assert.ok(removeAttachmentButton.classList.contains("danger"), "Attachment Remove button must carry .danger styling");
  // 5c. Selecting TOTP-bearing items during rapid browsing never auto-calls generate_totp without an explicit gesture
  const totpCallsBeforeBrowse = harness.calls.filter((c) => c.cmd === "generate_totp").length;
  byId("item-list").children[0].click();
  await harness.flushAsync();
  assert.equal(byId("live-totp").hidden, false);
  assert.equal(byId("totp-code").textContent, "••• •••");
  assert.equal(
    harness.calls.filter((c) => c.cmd === "generate_totp").length,
    totpCallsBeforeBrowse,
    "Selecting a TOTP item must not automatically decrypt TOTP material"
  );
  byId("reveal-totp").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "generate_totp").length, totpCallsBeforeBrowse + 1);
  assert.equal(byId("totp-code").textContent, "482 910");
  byId("reveal-totp").click();
  assert.equal(byId("totp-code").textContent, "••• •••");

  // 6. Shared Folders View, #folder-create-form, and #invite-form
  byId("sidebar-new-shared").click();
  assert.equal(byId("folders-view").hidden, false);
  byId("folder-name").value = "Design";
  byId("folder-create-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "create_folder"));

  document.querySelector("[data-public-key-picker]").click();
  await harness.flushAsync();
  document.querySelector('[data-target="invite-output"][data-picker="save"]').click();
  await harness.flushAsync();
  byId("invite-label").value = "Sam";
  byId("invite-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("shared-step-up-modal").hidden, false);
  assert.equal(
    byId("current-auth-fields").closest("#shared-step-up-form"),
    byId("shared-step-up-form")
  );
  byId("current-password").value = "correct horse battery staple";
  byId("shared-step-up-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("shared-step-up-modal").hidden, true);
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));
  assert.ok(
    harness.calls.some(
      (c) =>
        c.cmd === "invite_folder_member" &&
        c.args.currentPassword === "correct horse battery staple"
    )
  );

  // Member revocation also requires human step-up confirmation via #shared-step-up-modal
  document.querySelector('[data-target="revoke-member-output"][data-picker="save"]').click();
  await harness.flushAsync();
  byId("revoke-member-fingerprint").value = "0123456789abcdef0123456789abcdef";
  byId("revoke-member-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("shared-step-up-modal").hidden, false);
  byId("current-password").value = "correct horse battery staple";
  byId("shared-step-up-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("shared-step-up-modal").hidden, true);
  assert.ok(
    harness.calls.some(
      (c) =>
        c.cmd === "revoke_folder_member" &&
        c.args.currentPassword === "correct horse battery staple"
    )
  );

  // 6b. SecureNote unrevealed redaction, keepExistingNotes preservation, Large Type concealed copy, and personal-to-shared item promotion step-up
  harness.state.items.push({
    id: "abab1212-1212-4212-8212-abab12121212",
    revision: 1,
    title: "Recovery Phrase Note",
    username: "",
    item_type: "secure_note",
    subtitle: "Note",
    has_password: true,
    has_totp: false,
    password_history_count: 0,
    url: null,
    notes: "top-secret-seed-words",
    updated_at_unix: 1700000990,
    folder_id: null,
    favorite: false,
    personal_folder_id: null,
    tags: [],
    trashed_at_unix: null,
    attachment_count: 0,
    linked_item_ids: [],
    custom_fields: [],
    details: null,
  });
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  await harness.invoke("list_items", { folderId: null });
  byId("sort-items").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  const noteRow = document.querySelector('[data-item-id="abab1212-1212-4212-8212-abab12121212"]');
  assert.ok(noteRow, "Expected SecureNote row in #item-list");
  noteRow.click();
  await harness.flushAsync();
  assert.equal(byId("item-notes").value, "", "Unrevealed SecureNote must keep #item-notes empty");

  // Large Type on SecureNote uses concealed copy_secret rather than copy_public_text
  byId("inspector-more-button").click();
  byId("large-type-menu").click();
  await harness.flushAsync();
  assert.equal(byId("large-type-modal").hidden, false);
  const secretCopiesBeforeLt = harness.calls.filter((c) => c.cmd === "copy_secret").length;
  const publicCopiesBeforeLt = harness.calls.filter((c) => c.cmd === "copy_public_text").length;
  byId("large-type-copy").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "copy_secret").length, secretCopiesBeforeLt + 1);
  assert.equal(harness.calls.filter((c) => c.cmd === "copy_public_text").length, publicCopiesBeforeLt);
  assert.equal(byId("clipboard-timer-pill").hidden, false);
  byId("large-type-modal").querySelector("[data-close-modal]").click();

  // Public copy hides active clipboard countdown pill only after succeeding
  byId("copy-item-id").click();
  await harness.flushAsync();
  assert.equal(byId("clipboard-timer-pill").hidden, true);

  // Metadata edit on unrevealed SecureNote hydrates #item-form lazily on Edit Item and sends keepExistingNotes: true
  byId("edit-item").click();
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-notes").value, "", "Unrevealed SecureNote must keep #item-notes empty in edit form");
  assert.equal(byId("item-notes").dataset.present, "true");
  assert.equal(byId("item-folder").disabled, false);
  byId("item-title").value = "Recovery Phrase Note Renamed";
  byId("item-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(
    harness.calls.some(
      (c) =>
        c.cmd === "update_item" &&
        c.args.id === "abab1212-1212-4212-8212-abab12121212" &&
        c.args.keepExistingNotes === true &&
        c.args.notes === null
    )
  );
  byId("edit-item").click();
  byId("item-folder").value = harness.state.sharedFolders[0].folder_id;
  byId("item-folder").dispatchEvent(new DomEvent("change"));
  byId("item-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("shared-step-up-modal").hidden, false);
  byId("current-password").value = "correct horse battery staple";
  byId("shared-step-up-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("shared-step-up-modal").hidden, true);
  assert.ok(
    harness.calls.some(
      (c) =>
        c.cmd === "update_item" &&
        c.args.id === "abab1212-1212-4212-8212-abab12121212" &&
        c.args.folderId === harness.state.sharedFolders[0].folder_id &&
        c.args.currentPassword === "correct horse battery staple"
    )
  );

  // Entering Distress PIN in an unlocked security modal immediately parks #current-auth-fields, scrubs DOM, and switches to Lock screen
  document.querySelector('[data-view="security"]').click();
  byId("rotate-password-open").click();
  assert.equal(byId("rotate-password-modal").hidden, false);
  harness.state.distressLockNextSecurityOp = true;
  byId("rotate-new-password").value = "another-passphrase-1234";
  byId("rotate-confirm-password").value = "another-passphrase-1234";
  byId("current-password").value = "7391-8462";
  byId("rotate-password-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("rotate-password-modal").hidden, true);
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("vault-switcher").hidden, true);

  // Unlock again to continue remaining workspace checks
  byId("show-password-unlock").click();
  byId("unlock-password").value = "correct horse battery staple";
  byId("unlock-submit").click();
  await harness.flushAsync();

  // 7. Lookout View requires explicit Step-Up Auth (never auto-runs on view switch)
  const lookoutCallsBeforeSwitch = harness.calls.filter((c) => c.cmd === "audit_lookout").length;
  document.querySelector('[data-view="lookout"]').click();
  await harness.flushAsync();
  assert.equal(byId("lookout-view").hidden, false);
  assert.equal(byId("health-score").textContent, "—");
  assert.equal(
    harness.calls.filter((c) => c.cmd === "audit_lookout").length,
    lookoutCallsBeforeSwitch
  );
  byId("run-lookout").click();
  assert.equal(byId("step-up-lookout-modal").hidden, false);
  assert.equal(
    byId("current-auth-fields").closest("#step-up-lookout-form"),
    byId("step-up-lookout-form")
  );
  if (!byId("lookout-use-password").closest("[hidden]")) {
    byId("lookout-use-password").click();
  }
  byId("current-password").value = "correct horse battery staple";
  byId("step-up-lookout-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("step-up-lookout-modal").hidden, true);
  assert.equal(byId("health-score").textContent, "92");
  assert.ok(harness.calls.some((c) => c.cmd === "audit_lookout" && c.args.useBiometric === false));

  // Background generation change while Lookout is active renders persisted report cleanly without throwing or auto-running audit_lookout
  const lookoutCallsBeforeBgSync = harness.calls.filter((c) => c.cmd === "audit_lookout").length;
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("daemon-error").hidden, true);
  assert.equal(byId("health-score").textContent, "92");
  assert.equal(byId("run-lookout-label").textContent, "Run New Scan…");
  assert.equal(harness.calls.filter((c) => c.cmd === "audit_lookout").length, lookoutCallsBeforeBgSync);

  // 8. Security View: All 5 Unlock-Method Modals & Forms + Shared #current-auth-fields Parking
  document.querySelector('[data-view="security"]').click();
  assert.equal(byId("security-view").hidden, false);

  // 8a. Enable Biometric
  byId("enable-biometric-open").click();
  assert.equal(byId("enable-biometric-modal").hidden, false);
  assert.equal(byId("current-auth-fields").closest("#enable-biometric-form"), byId("enable-biometric-form"));
  byId("bio-device-label").value = "This Mac";
  byId("current-password").value = "correct horse battery staple";
  byId("enable-biometric-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("enable-biometric-modal").hidden, true);
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));
  assert.ok(harness.calls.some((c) => c.cmd === "enroll_biometric"));

  // 8b. Add YubiKey
  byId("add-yubikey-open").click();
  assert.equal(byId("add-yubikey-modal").hidden, false);
  byId("new-yubikey-mode").value = "fido2";
  byId("new-yubikey-mode").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("new-yubikey-pin-row").hidden, false);
  byId("new-yubikey-mode").value = "otp2";
  byId("new-yubikey-mode").dispatchEvent(new DomEvent("change"));
  byId("current-password").value = "correct horse battery staple";
  byId("add-yubikey-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("add-yubikey-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "add_unlock_slot"));

  // 8c. Export .key Backup
  byId("backup-slot-open").click();
  assert.equal(byId("backup-keyfile-modal").hidden, false);
  document.querySelector('[data-target="backup-keyfile-path"][data-picker="save"]').click();
  await harness.flushAsync();
  byId("current-password").value = "correct horse battery staple";
  byId("backup-keyfile-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("backup-keyfile-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "export_device_key_backup"));

  // 8d. Rotate Master Password
  byId("rotate-password-open").click();
  assert.equal(byId("rotate-password-modal").hidden, false);
  byId("rotate-new-password").value = "new strong master passphrase";
  byId("rotate-confirm-password").value = "new strong master passphrase";
  byId("current-password").value = "correct horse battery staple";
  byId("rotate-password-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("rotate-password-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "rotate_master_password"));

  // 8e. Remove Unlock Slot
  const removableBtn = byId("slot-list")
    .querySelectorAll("button.danger")
    .find((btn) => !btn.disabled);
  assert.ok(removableBtn, "Expected an enabled Remove button on non-primary slot");
  removableBtn.click();
  assert.equal(byId("remove-slot-modal").hidden, false);
  byId("current-password").value = "new strong master passphrase";
  byId("remove-slot-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("remove-slot-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "revoke_slot"));

  // 8f. Printable Recovery QR Generate -> Preview -> Done
  byId("recovery-qr-open").click();
  assert.equal(byId("recovery-qr-generate-modal").hidden, false);
  byId("recovery-tradeoff-ack").click();
  byId("recovery-tradeoff-ack").dispatchEvent(new DomEvent("change"));
  byId("current-password").value = "new strong master passphrase";
  byId("recovery-generate-submit").click();
  await harness.flushAsync();
  assert.equal(byId("recovery-qr-preview-modal").hidden, false);
  assert.ok(harness.calls.some((c) => c.cmd === "generate_recovery_qr"));
  byId("finish-recovery-preview").click();
  assert.equal(byId("recovery-qr-preview-modal").hidden, true);

  // Vault Data Folder sync/compact and immutable CYQ1 view/rotate operations.
  byId("sync-now-action").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((call) => call.cmd === "sync_data_directory"));
  byId("compact-data-folder").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((call) => call.cmd === "compact_data_directory"));

  byId("view-recovery-kit").click();
  assert.equal(byId("recovery-view-modal").hidden, false);
  byId("current-password").value = "new strong master passphrase";
  byId("recovery-view-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("recovery-qr-preview-modal").hidden, false);
  byId("finish-recovery-preview").click();
  assert.equal(byId("recovery-qr-preview-modal").hidden, true);

  byId("rotate-recovery-kit-open").click();
  assert.equal(byId("recovery-rotate-modal").hidden, false);
  byId("current-password").value = "new strong master passphrase";
  byId("recovery-rotate-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((call) => call.cmd === "rotate_recovery_kit"));
  assert.equal(byId("recovery-qr-preview-modal").hidden, false);
  byId("finish-recovery-preview").click();
  await harness.flushAsync();
  assert.equal(byId("recovery-qr-preview-modal").hidden, true);
  assert.ok(harness.calls.some((call) => call.cmd === "finalize_recovery_kit_rotation"));

  // 10. 1Password (.1pux) Dry-Run Preview & Import Modal
  byId("import-1pux-open").click();
  assert.equal(byId("import-1pux-modal").hidden, false);
  byId("choose-1pux-file").click();
  await harness.flushAsync();
  assert.equal(byId("import-preview").hidden, false);
  assert.equal(byId("import-1pux-submit").disabled, false);
  byId("import-1pux-submit").click();
  await harness.flushAsync();
  assert.equal(byId("import-1pux-modal").hidden, true);

  // 10a. KeePassXC (.kdbx) Dry-Run Preview & Import Modal
  harness.state.nextDialogFile = "/Users/test/Exports/Passwords.kdbx";
  byId("import-kdbx-open").click();
  assert.equal(byId("import-kdbx-modal").hidden, false);
  byId("choose-kdbx-file").click();
  await harness.flushAsync();
  assert.equal(byId("run-kdbx-preview").disabled, false);
  byId("import-kdbx-password").value = "kdbx-master-pass";
  byId("run-kdbx-preview").click();
  await harness.flushAsync();
  assert.equal(byId("import-kdbx-preview").hidden, false);
  assert.equal(byId("import-kdbx-submit").disabled, false);
  byId("import-kdbx-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("import-kdbx-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "import_kdbx" && c.args.dryRun === false));

  // 10b. Multi-Format Vault Export (.kdbx encrypted, .1pux & .csv with plaintext & omission disclosures)
  byId("export-vault-open").click();
  assert.equal(byId("export-vault-modal").hidden, false);
  assert.equal(byId("current-auth-fields").closest("#export-vault-form"), byId("export-vault-form"));
  if (!byId("export-use-password").closest("[hidden]")) {
    byId("export-use-password").click();
  }
  byId("choose-export-path").click();
  await harness.flushAsync();
  assert.ok(byId("export-out-path").value.endsWith(".kdbx"));
  byId("export-kdbx-password").value = "portable-kdbx-passphrase";
  byId("export-kdbx-confirm").value = "portable-kdbx-passphrase";
  byId("current-password").value = "new strong master passphrase";
  byId("export-vault-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("export-vault-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "export_vault" && c.args.format === "kdbx"));

  byId("export-vault-open").click();
  if (!byId("export-use-password").closest("[hidden]")) {
    byId("export-use-password").click();
  }
  byId("export-format").value = "1pux";
  byId("export-format").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("export-kdbx-fields").hidden, true);
  assert.equal(byId("export-plaintext-fields").hidden, false);
  assert.equal(byId("export-csv-omission-box").hidden, true);
  byId("choose-export-path").click();
  await harness.flushAsync();
  assert.ok(byId("export-out-path").value.endsWith(".1pux"));
  byId("export-plaintext-ack").checked = true;
  byId("current-password").value = "new strong master passphrase";
  byId("export-vault-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("export-vault-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "export_vault" && c.args.format === "one_pux"));

  byId("export-vault-open").click();
  if (!byId("export-use-password").closest("[hidden]")) {
    byId("export-use-password").click();
  }
  byId("export-format").value = "csv";
  byId("export-format").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("export-csv-omission-box").hidden, false);
  assert.ok(byId("export-csv-omission-note").textContent.includes("limited credential table"));
  byId("choose-export-path").click();
  await harness.flushAsync();
  assert.ok(byId("export-out-path").value.endsWith(".csv"));
  byId("export-csv-omission-ack").checked = true;
  byId("export-plaintext-ack").checked = true;
  byId("current-password").value = "new strong master passphrase";
  byId("export-vault-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.equal(byId("export-vault-modal").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "export_vault" && c.args.format === "csv"));

  // 10c. Homepage Advisories (#home-advisories): quiet by default, 6-month nudge + snooze, and harvest incident forensics
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  assert.equal(byId("home-advisories").hidden, true);

  harness.state.lookoutScanOverdue = true;
  harness.state.vaultGeneration += 1;
  harness.state.unacknowledgedIncidents = [
    {
      incident_id: "88888888-8888-4888-8888-888888888888",
      detected_at_unix: 1700003000,
      reason: "secret_burst",
      window_seconds: 10,
      blocked_target_id: harness.state.items[0].id,
      blocked_target_title: "GitHub",
      exposed_items: [
        {
          id: harness.state.items[0].id,
          is_file: false,
          title: "GitHub",
          item_type: "login",
          accessed_at_unix: 1700002995,
          access_kind: "secret_copy",
          rotated_since_incident: false,
        },
        {
          id: harness.state.items[1].id,
          is_file: false,
          title: "Metadata Only Item",
          item_type: "login",
          accessed_at_unix: 1700002996,
          access_kind: "metadata_scrape",
          rotated_since_incident: false,
        },
      ],
      acknowledged_at_unix: null,
    },
    {
      incident_id: "99999999-9999-4999-8999-999999999999",
      detected_at_unix: 1700003010,
      reason: "secret_burst",
      window_seconds: 10,
      blocked_target_id: harness.state.items[0].id,
      blocked_target_title: "GitHub",
      exposed_items: [],
      acknowledged_at_unix: null,
    },
  ];
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("home-advisories").hidden, false);
  assert.equal(byId("home-advisories").children.length, 2);
  // Newer 0-item incident never conceals earlier compromised items
  assert.ok(byId("home-advisories").textContent.includes("1 still awaiting secret rotation"));
  assert.equal(byId("home-advisories").textContent.includes("cold-locked"), false);

  // Open Harvest Incident forensic modal (auto-selects the incident with exposed items), distinguish metadata vs secret exposure, and verify human Master Password authentication before acknowledging both events
  byId("home-advisories").querySelector("button.danger").click();
  assert.equal(byId("harvest-incident-modal").hidden, false);
  assert.equal(
    Boolean(byId("harvest-incident-form").querySelector("#current-auth-fields")),
    true,
    "#current-auth-fields must mount inside #harvest-incident-form"
  );
  assert.equal(byId("harvest-incident-switcher").hidden, false);
  assert.ok(byId("harvest-incident-list").textContent.includes("Rotate secret"));
  assert.ok(byId("harvest-incident-list").textContent.includes("Details viewed"));
  byId("current-password").value = "new strong master passphrase";
  byId("acknowledge-incident-button").click();
  await harness.flushAsync();
  assert.equal(byId("harvest-incident-modal").hidden, false);
  byId("current-password").value = "new strong master passphrase";
  byId("acknowledge-incident-button").click();
  await harness.flushAsync();
  assert.equal(byId("harvest-incident-modal").hidden, true);
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));
  assert.ok(harness.calls.some((c) => c.cmd === "acknowledge_harvest_incident" && Boolean(c.args.currentPassword)));
  assert.equal(byId("home-advisories").children.length, 1);

  // Snooze the 6-month Lookout nudge -> #home-advisories returns to completely hidden
  const snoozeBtn = [...byId("home-advisories").querySelectorAll("button")].find((b) =>
    b.textContent.includes("Remind me in 30 days")
  );
  assert.ok(snoozeBtn);
  snoozeBtn.click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "snooze_lookout_nudge"));
  assert.equal(byId("home-advisories").hidden, true);

  // Device-key removal is never offered, even when multiple YubiKey slots are enrolled.
  harness.state.slots.push(
    {
      slot_id: "66666666-6666-4666-8666-666666666666",
      label: "YubiKey Primary",
      requires_keyfile: true,
      keychain_backed: true,
      has_yubikey: true,
      created_at_unix: 1700000300,
      active: false,
    },
    {
      slot_id: "76666666-6666-4666-8666-666666666666",
      label: "YubiKey Backup",
      requires_keyfile: true,
      keychain_backed: true,
      has_yubikey: true,
      created_at_unix: 1700000400,
      active: false,
    }
  );
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  document.querySelector('[data-view="security"]').click();
  await harness.flushAsync();
  const securityText = byId("security-view").textContent;
  assert.equal(securityText.includes("Remove .key"), false);
  assert.equal(securityText.includes("Remove Device Key"), false);
  assert.equal(securityText.includes("permanently required"), true);

  // Arrow navigation cannot clobber an open editor or fire while a form control has focus.
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  byId("new-item").click();
  document.querySelector('[data-new-type="login"]').click();
  byId("item-title").value = "Unsaved draft";
  byId("item-title").dispatchEvent(new DomEvent("keydown", { key: "ArrowDown" }));
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-title").value, "Unsaved draft");
  byId("cancel-item").click();

  document.querySelector('[data-view="security"]').click();
  await harness.flushAsync();

  // Set & Clear Distress PIN forms use the shared current-auth fields and park them on close; shred checkbox is absent.
  assert.equal(byId("distress-modal-shred-headers"), null);
  byId("set-distress-pin-open").click();
  assert.equal(byId("distress-pin-modal").hidden, false);
  assert.equal(byId("current-auth-fields").closest("#distress-pin-form"), byId("distress-pin-form"));
  // Reject Distress PIN identical to Master Password client-side before IPC
  byId("distress-pin-input").value = "new strong master passphrase";
  byId("distress-pin-confirm").value = "new strong master passphrase";
  byId("current-password").value = "new strong master passphrase";
  byId("distress-pin-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(byId("notice-text").textContent.includes("different from your Master Password"));
  byId("distress-pin-input").value = "7391-8462";
  byId("distress-pin-confirm").value = "7391-8462";
  byId("current-password").value = "new strong master passphrase";
  byId("distress-pin-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((call) => call.cmd === "set_distress_pin" && call.args.distressPin === "7391-8462"));
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));
  assert.equal(byId("clear-distress-pin-open").hidden, false);
  byId("clear-distress-pin-open").click();
  assert.equal(byId("current-auth-fields").closest("#clear-distress-pin-form"), byId("clear-distress-pin-form"));
  byId("current-password").value = "new strong master passphrase";
  byId("clear-distress-pin-form").querySelector("button[type=submit]").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((call) => call.cmd === "clear_distress_pin"));
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));

  // Unlocked switching opens a safe registered-profile popover menu, not an immediate native picker.
  const pickerCallsBeforeMenu = harness.calls.filter(
    (call) => call.cmd === "choose_file" || call.cmd === "choose_folder"
  ).length;
  assert.equal(byId("vault-switcher").hidden, false);
  byId("vault-switcher").click();
  assert.equal(byId("vault-switcher-menu").hidden, false);
  assert.ok(byId("vault-switcher-menu").children.length >= 4);
  assert.ok(byId("vault-switcher-menu").textContent.includes("Connect Existing Vault Folder…"));
  assert.ok(byId("vault-switcher-menu").textContent.includes("Create New Vault…"));
  document.dispatchEvent(new DomEvent("keydown", { key: "Escape" }));
  assert.equal(byId("vault-switcher-menu").hidden, true);
  assert.equal(
    harness.calls.filter((call) => call.cmd === "choose_file" || call.cmd === "choose_folder").length,
    pickerCallsBeforeMenu
  );

  // Locked clicks are inert and never invoke native file/folder pickers.
  byId("lock-button").click();
  await harness.flushAsync();
  assert.equal(byId("vault-switcher").hidden, true);
  const pickerCallsWhileLocked = harness.calls.filter(
    (call) => call.cmd === "choose_file" || call.cmd === "choose_folder"
  ).length;
  byId("vault-switcher").click();
  await harness.flushAsync();
  assert.equal(
    harness.calls.filter((call) => call.cmd === "choose_file" || call.cmd === "choose_folder").length,
    pickerCallsWhileLocked
  );
  assert.equal(byId("vault-switcher-menu").hidden, true);

  assert.deepEqual(unhandledRejections, []);
});


test("dark/light/system themes, Cmd+Q backgrounding, sort-by-size, multi-token/expiry search, history restore, and async race guards", async () => {
  const byId = (id) => document.getElementById(id);

  // 1. Dark / Light / System (Auto) theme switching & live OS media query reactivity
  assert.equal(document.documentElement.dataset.themeMode, "system");
  assert.equal(document.documentElement.dataset.theme, "dark");

  document.querySelector('[data-theme-mode="light"]').click();
  await harness.flushAsync();
  assert.equal(document.documentElement.dataset.themeMode, "light");
  assert.equal(document.documentElement.dataset.theme, "light");
  assert.equal(byId("pref-theme").value, "light");
  assert.equal(harness.state.preferences.theme_mode, "light");

  document.querySelector('[data-theme-mode="dark"]').click();
  await harness.flushAsync();
  assert.equal(document.documentElement.dataset.theme, "dark");

  document.querySelector('[data-theme-mode="system"]').click();
  await harness.flushAsync();
  prefersLightScheme = true;
  for (const listener of mediaChangeListeners) listener();
  assert.equal(document.documentElement.dataset.theme, "light");
  prefersLightScheme = false;
  for (const listener of mediaChangeListeners) listener();
  assert.equal(document.documentElement.dataset.theme, "dark");

  // 2. Cmd+Q sends to background instead of quitting; Opt+Cmd+Q invokes explicit quit
  const bgBefore = harness.calls.filter((c) => c.cmd === "send_to_background").length;
  const quitBefore = harness.calls.filter((c) => c.cmd === "quit_application").length;
  document.dispatchEvent(new DomEvent("keydown", { key: "q", metaKey: true }));
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "send_to_background").length, bgBefore + 1);
  assert.equal(harness.calls.filter((c) => c.cmd === "quit_application").length, quitBefore);

  document.dispatchEvent(new DomEvent("keydown", { key: "q", metaKey: true, altKey: true }));
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "quit_application").length, quitBefore + 1);

  // Unlock vault to test workspace search, size sorting, tray events, history restore, and race guards
  byId("show-password-unlock").click();
  byId("unlock-password").value = "new strong master passphrase";
  byId("unlock-submit").click();
  await harness.flushAsync();
  assert.equal(byId("vault-view").hidden, false);

  // Seed deterministic size + expiration metadata across active items
  harness.state.items[0].attachment_bytes = 9 * 1024 * 1024;
  harness.state.items[0].total_size_bytes = 9 * 1024 * 1024 + 512;
  harness.state.items[0].custom_field_labels = ["Deploy token", "SSH key"];
  harness.state.items[1].attachment_bytes = 0;
  harness.state.items[1].total_size_bytes = 2048;
  harness.state.items.push({
    id: "34343434-3434-4434-8434-343434343434",
    revision: 1,
    title: "Legacy GitHub Token",
    username: "ci-bot",
    item_type: "api_credential",
    subtitle: "ci-bot",
    has_password: true,
    has_totp: false,
    password_history_count: 0,
    url: "https://api.github.com",
    notes: null,
    updated_at_unix: 1700000100,
    folder_id: null,
    favorite: false,
    personal_folder_id: null,
    tags: ["legacy"],
    trashed_at_unix: null,
    attachment_count: 0,
    attachment_bytes: 0,
    total_size_bytes: 320,
    expires_at_unix: 1600000000, // Expired in the past
    custom_field_labels: ["CI Pipeline"],
    linked_item_ids: [],
    custom_fields: [],
    details: {
      kind: "api_credential",
      access_key_id: "AKIALEGACY",
      scope: "repo",
      expires_at_unix: 1600000000,
    },
  });
  harness.state.files.push({
    id: "56565656-5656-4656-8656-565656565656",
    revision: 1,
    filename: "aaa-large-archive.tar.zst",
    mime_type: "application/octet-stream",
    byte_len: 11 * 1024 * 1024,
    notes: null,
    updated_at_unix: 1700000950,
    folder_id: null,
    parent_id: null,
    trashed_at_unix: null,
  });
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();

  // 3. Sort by Size (size_desc & size_asc) on vault items and encrypted files
  byId("sort-items").value = "size_desc";
  byId("sort-items").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.preferences.sort_by, "size_desc");
  assert.equal(byId("item-list").children[0].dataset.itemId, harness.state.items[0].id);

  byId("sort-items").value = "size_asc";
  byId("sort-items").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  const lastSizeDescId = byId("item-list").children[byId("item-list").children.length - 1].dataset.itemId;
  assert.equal(lastSizeDescId, harness.state.items[0].id);

  document.querySelector('[data-category="files"]').click();
  assert.equal(byId("files-view").hidden, false);
  byId("sort-files").value = "size_desc";
  byId("sort-files").dispatchEvent(new DomEvent("change"));
  assert.ok(byId("file-list").children[0].textContent.includes("aaa-large-archive.tar.zst"));
  byId("sort-files").value = "size_asc";
  byId("sort-files").dispatchEvent(new DomEvent("change"));
  assert.ok(byId("file-list").children[0].textContent.includes("recovery-codes.txt"));

  // 4. Fast, accurate multi-token & domain/expiry search (never shows trashed or unmatched items)
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();

  // Searching by URL domain ("github.com") finds GitHub even though its subtitle is "alice",
  // and ranks active GitHub ahead of expired Legacy GitHub Token while never showing trashed Old Staging Login.
  byId("item-search").value = "github.com";
  byId("item-search").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("clear-search").hidden, false);
  const domainMatches = byId("item-list").children.map((el) => el.dataset.itemId);
  assert.equal(domainMatches[0], harness.state.items[0].id);
  assert.equal(domainMatches.includes("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), false);

  // Multi-token conjunctive search ("github work") requires ALL tokens to match
  byId("item-search").value = "github work";
  byId("item-search").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("item-list").children.length, 1);
  assert.equal(byId("item-list").children[0].dataset.itemId, harness.state.items[0].id);

  // Structured custom-field label & expiry tokens (`is:expired`, `is:active`, `Active` chip)
  byId("item-search").value = "is:expired pipeline";
  byId("item-search").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("item-list").children.length, 1);
  assert.equal(byId("item-list").children[0].dataset.itemId, "34343434-3434-4434-8434-343434343434");
  assert.ok(byId("item-list").children[0].textContent.includes("Expired"));

  byId("clear-search").click();
  assert.equal(byId("item-search").value, "");
  assert.equal(byId("clear-search").hidden, true);

  document.querySelector('[data-quick-filter="active_only"]').click();
  assert.equal(
    byId("item-list").children.some((el) => el.dataset.itemId === "34343434-3434-4434-8434-343434343434"),
    false,
    "Active quick-filter must exclude expired items"
  );
  document.querySelector('[data-quick-filter="active_only"]').click();

  // Quick Access (⌘K & Tray event) excludes expired items by default so Enter never copies an expired token
  harness.tauriEvents.get("coyote-tray-quick-access")?.();
  assert.equal(byId("quick-access-modal").hidden, false);
  byId("quick-access-search").value = "github";
  byId("quick-access-search").dispatchEvent(new DomEvent("input"));
  assert.equal(
    byId("quick-access-results").textContent.includes("Legacy GitHub Token"),
    false,
    "Quick Access must exclude expired credentials by default"
  );
  byId("quick-access-search").value = "is:expired github";
  byId("quick-access-search").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("quick-access-results").textContent.includes("Legacy GitHub Token"), true);
  // Clicking an item in Quick Access opens the focused single-item card with Open in Browser & Mini Window actions
  byId("quick-access-search").value = "github";
  byId("quick-access-search").dispatchEvent(new DomEvent("input"));
  byId("quick-access-results").children[0].click();
  await harness.flushAsync();
  assert.equal(byId("quick-access-browse").hidden, true);
  assert.equal(byId("quick-access-detail").hidden, false);
  assert.equal(byId("quick-detail-title").textContent, "GitHub");
  assert.equal(byId("quick-open-browser").hidden, false);
  byId("quick-open-browser").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "open_item_url" && c.args.id === harness.state.items[0].id));
  byId("quick-open-mini").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "open_mini_item_window" && c.args.id === harness.state.items[0].id));
  assert.equal(byId("quick-access-modal").hidden, true);

  // 5. Inspector password-history Restore opens #item-form visibly so Save is immediately actionable
  const githubRow = document.querySelector(`[data-item-id="${harness.state.items[0].id}"]`);
  githubRow.click();
  await harness.flushAsync();
  assert.equal(byId("inspector-content").hidden, false);
  assert.equal(byId("item-form").hidden, true);
  byId("password-history-panel").open = true;
  await harness.flushAsync();
  const restoreBtn = [...byId("password-history-list").querySelectorAll("button")].find(
    (b) => b.textContent === "Restore"
  );
  assert.ok(restoreBtn, "Expected Restore button in password history");
  restoreBtn.click();
  assert.equal(byId("item-form").hidden, false, "Restore must switch from read-only Inspector into #item-form");
  assert.equal(byId("item-password").value, "previous-secret-password");
  byId("cancel-item").click();
  assert.equal(byId("unsaved-changes-modal").hidden, false);
  byId("unsaved-discard-confirm").click();
  await harness.flushAsync();

  // 6. Desktop Preferences: OS inactivity auto-lock, Cmd+Q staying unlocked in background, concealed CYQ1 copy & Verify Remembered Distress PIN
  document.querySelector('[data-view="security"]').click();
  byId("pref-auto-lock").value = "1800";
  byId("pref-auto-lock").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.preferences.auto_lock_seconds, 1800);

  // Set Distress PIN, then verify both wrong and remembered PINs non-destructively
  byId("set-distress-pin-open").click();
  assert.equal(byId("distress-pin-modal").hidden, false);
  assert.equal(byId("skip-distress-pin-onboarding").hidden, true);
  byId("distress-pin-input").value = "9482-7163";
  byId("distress-pin-confirm").value = "9482-7163";
  byId("current-password").value = "correct horse battery staple";
  byId("distress-pin-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("verify-distress-pin-open").hidden, false);

  // Single-input Verify Remembered Distress PIN NEVER mounts #current-auth-fields (impossible to trigger a duress wipe!)
  byId("verify-distress-pin-open").click();
  assert.equal(byId("verify-distress-pin-modal").hidden, false);
  assert.equal(
    byId("current-auth-fields").parentNode,
    byId("auth-fields-parking"),
    "#verify-distress-pin-modal must never mount #current-auth-fields"
  );
  byId("verify-distress-pin-input").value = "0000-0000";
  byId("verify-distress-pin-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("verify-distress-pin-result").hidden, false);
  assert.ok(byId("verify-distress-pin-result").textContent.includes("Does not match"));

  byId("verify-distress-pin-input").value = "9482-7163";
  byId("verify-distress-pin-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.ok(byId("verify-distress-pin-result").textContent.includes("Verified:"));
  document.dispatchEvent(new DomEvent("keydown", { key: "Escape" }));

  // CYQ1 Recovery Kit copy uses concealed `copy_secret` (never `copy_public_text`)
  byId("recovery-qr-open").click();
  byId("recovery-tradeoff-ack").checked = true;
  byId("recovery-tradeoff-ack").dispatchEvent(new DomEvent("change"));
  byId("current-password").value = "correct horse battery staple";
  byId("recovery-qr-generate-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("recovery-qr-preview-modal").hidden, false);
  const publicCopiesBeforeRecovery = harness.calls.filter((c) => c.cmd === "copy_public_text").length;
  const secretCopiesBeforeRecovery = harness.calls.filter((c) => c.cmd === "copy_secret").length;
  byId("copy-recovery-code").click();
  await harness.flushAsync();
  assert.equal(
    harness.calls.filter((c) => c.cmd === "copy_public_text").length,
    publicCopiesBeforeRecovery,
    "CYQ1 recovery code must never use unconcealed copy_public_text"
  );
  assert.equal(
    harness.calls.filter((c) => c.cmd === "copy_secret").length,
    secretCopiesBeforeRecovery + 1,
    "CYQ1 recovery code must use concealed copy_secret"
  );
  byId("finish-recovery-preview").click();

  // Cmd+Q backgrounding (`coyote-window-backgrounded`) while an item with revealed password + 2FA is open keeps vault unlocked and scrubs revealed DOM cleanly
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  document.querySelector(`[data-item-id="${harness.state.items[0].id}"]`).click();
  await harness.flushAsync();
  byId("reveal-totp").click();
  await harness.flushAsync();
  assert.equal(byId("totp-code").textContent, "482 910");
  const pwEye = byId("inspector-fields").querySelector(".field-eye");
  pwEye.click();
  await harness.flushAsync();
  assert.ok(byId("inspector-fields").textContent.includes("revealed-field-secret"));
  harness.tauriEvents.get("coyote-window-backgrounded")?.();
  assert.equal(byId("auth-view").hidden, true, "Cmd+Q backgrounding must keep vault unlocked until OS inactivity timeout");
  assert.equal(byId("totp-code").textContent, "••• •••", "Cmd+Q backgrounding must re-mask revealed 2FA code");
  assert.equal(
    byId("inspector-fields").textContent.includes("revealed-field-secret"),
    false,
    "Cmd+Q backgrounding must re-mask revealed Inspector secrets"
  );
  document.querySelector('[data-view="security"]').click();
  await harness.flushAsync();

  byId("pref-keep-in-background").checked = false;
  byId("save-preferences").click();
  await harness.flushAsync();
  assert.equal(harness.state.preferences.keep_in_background, false);
  byId("pref-keep-in-background").checked = true;
  byId("pref-keep-in-background").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.preferences.keep_in_background, true);
  byId("quit-app-completely").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "quit_application").length, quitBefore + 2);

  // 6b. Login Composer Alias Popover, Draft-Preserving Integrations Setup, and Lookout Breach Checks
  assert.ok(
    byId("unlock-harvest-banner").textContent.includes("Locked automatically due to rapid bulk secret access")
  );
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  byId("new-item").click();
  document.querySelector('[data-new-type="login"]').click();
  assert.equal(byId("item-form").hidden, false);
  byId("item-title").value = "GitHub Unsaved Draft";
  byId("item-url").value = "github.com";
  byId("item-password").value = "DraftSecret!2026";

  // Clicking Alias while unconfigured redirects to Preferences -> Integrations WITHOUT losing the unsaved draft!
  byId("open-alias-popover").click();
  await harness.flushAsync();
  assert.equal(byId("security-view").hidden, false);
  assert.equal(byId("preferences-draft-return-bar").hidden, false);
  assert.equal(byId("integrations-preferences-card").hidden, false);
  assert.equal(byId("pref-sl-mode").value, "Byok");
  assert.equal(
    byId("pref-sl-mailbox-row").hidden,
    true,
    "Mailbox dropdown must stay hidden before SimpleLogin key is entered and verified"
  );
  assert.equal(byId("refresh-sl-mailboxes").disabled, true);
  byId("pref-sl-api-key").value = "sl-live-test-key";
  byId("pref-sl-api-key").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("refresh-sl-mailboxes").disabled, false);
  byId("pref-sl-base-url").value = "app.simplelogin.io";
  byId("refresh-sl-mailboxes").click();
  await harness.flushAsync();
  assert.equal(
    byId("pref-sl-mailbox-row").hidden,
    false,
    "Refreshing/verifying SimpleLogin key must reveal populated destination mailboxes"
  );
  assert.ok(
    ![...byId("pref-sl-default-mailbox").options].some((o) =>
      o.textContent.includes("Provider default mailbox")
    ),
    "SimpleLogin mailbox select must never show 'Provider default mailbox'"
  );
  assert.ok(byId("pref-sl-default-mailbox").options.length >= 1);
  byId("pref-hibp-password-source").value = "raw_dump";
  byId("pref-hibp-password-source").dispatchEvent(new DomEvent("change"));
  harness.state.nextDialogFile = "/Users/test/Dumps/pwnedpasswords.txt";
  byId("choose-hibp-dump-file").click();
  await harness.flushAsync();
  assert.equal(byId("pref-hibp-raw-dump-display").value, "~/Dumps/pwnedpasswords.txt");
  byId("integrations-settings-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();

  // Automatically returned to Vault view with the unsaved #item-form draft 100% preserved!
  assert.equal(byId("vault-view").hidden, false);
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-title").value, "GitHub Unsaved Draft");
  assert.equal(byId("item-password").value, "DraftSecret!2026");

  // Open Alias popover now that SimpleLogin is configured: Escape closes popover BEFORE closing #item-form!
  byId("open-alias-popover").click();
  await harness.flushAsync();
  assert.equal(byId("alias-popover").hidden, false);
  assert.equal(byId("alias-recommendation-box").hidden, false);
  assert.equal(byId("alias-custom-prefix").value, "github");
  document.dispatchEvent(new DomEvent("keydown", { key: "Escape" }));
  assert.equal(byId("alias-popover").hidden, true, "Escape must close #alias-popover first");
  assert.equal(byId("item-form").hidden, false, "Escape on #alias-popover must NOT discard #item-form");

  // 1-click recommendation reuse, random word alias, custom alias, and quota banner handling
  byId("open-alias-popover").click();
  await harness.flushAsync();
  byId("use-recommended-alias").click();
  assert.equal(byId("item-username").value, "github.reuse@alias.example.org");
  assert.equal(byId("alias-popover").hidden, true);

  byId("open-alias-popover").click();
  await harness.flushAsync();
  byId("create-random-word-alias").click();
  await harness.flushAsync();
  assert.equal(byId("item-username").value, "amber.coyote@alias.example.org");

  byId("open-alias-popover").click();
  await harness.flushAsync();
  byId("alias-custom-prefix").value = "gh.custom";
  byId("create-custom-alias-btn").click();
  await harness.flushAsync();
  assert.equal(byId("item-username").value, "gh.custom@alias.example.org");

  harness.state.aliasOptionsMock = {
    can_create: false,
    prefix_suggestion: "github",
    suffixes: [],
    mailboxes: [],
    recommendation: null,
  };
  byId("open-alias-popover").click();
  await harness.flushAsync();
  assert.equal(byId("alias-quota-banner").hidden, false);
  assert.equal(byId("create-random-word-alias").disabled, true);
  byId("close-alias-popover").click();
  byId("cancel-item").click();
  if (!byId("unsaved-changes-modal").hidden) {
    byId("unsaved-discard-confirm").click();
    await harness.flushAsync();
  }

  // Lookout opt-in Check Data Breaches + cancellable progress pill + breach metric cards
  document.querySelector('[data-view="lookout"]').click();
  await harness.flushAsync();
  byId("run-lookout").click();
  byId("lookout-use-password").click();
  byId("current-password").value = "correct horse battery staple";
  byId("step-up-lookout-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("step-up-lookout-modal").hidden, true);

  byId("check-data-breaches").click();
  await harness.flushAsync();
  assert.equal(byId("breach-audit-pill").hidden, false);
  assert.ok(byId("lookout-metrics").textContent.includes("Breached Passwords"));
  assert.ok(byId("lookout-results").textContent.includes("1,337"));
  byId("cancel-breach-audit").click();
  await harness.flushAsync();
  assert.equal(byId("breach-audit-pill").hidden, true);
  assert.ok(harness.calls.some((c) => c.cmd === "cancel_breach_audit"));

  // 7. Out-of-order async list_items race guard: an in-flight list_items resolving after tray lock cannot repopulate items
  let resolveDelayedItems;
  harness.state.pendingListItemsHook = () =>
    new Promise((resolve) => {
      resolveDelayedItems = resolve;
    });
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  // Wait a microtask so refreshItems() issues list_items, then lock via tray event before it resolves
  await Promise.resolve();
  harness.state.sessionState = "cold_locked";
  harness.tauriEvents.get("coyote-tray-locked")?.();
  resolveDelayedItems?.({ items: harness.state.items.map((item) => ({ ...item })) });
  await harness.flushAsync();
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("item-list").children.length, 0, "Stale list_items after lock must be discarded");
  assert.deepEqual(unhandledRejections, []);
});


test("clean list rows, 450-item progressive batching, persistent 2FA across refreshes, full alias preview, top-mounted rotate auth, and mandatory Master Password lock/cadence", async () => {
  const byId = (id) => document.getElementById(id);

  // Unlock vault into the 3-pane workspace
  byId("show-password-unlock").click();
  byId("unlock-password").value = "correct horse battery staple";
  byId("unlock-submit").click();
  await harness.flushAsync();
  assert.equal(byId("vault-view").hidden, false);

  // 1. Clean list rows (zero .row-copy-actions buttons) & progressive 200-item batched scrolling for 450 items
  const baselineItems = harness.state.items.map((item) => ({ ...item }));
  for (let idx = 0; idx < 450; idx += 1) {
    const hex = String(idx + 1).padStart(12, "0");
    harness.state.items.push({
      id: `70707070-7070-4070-8070-${hex}`,
      revision: 1,
      title: `Bulk Login ${String(idx).padStart(4, "0")}`,
      username: `user${idx}@corp.example`,
      item_type: "login",
      subtitle: `user${idx}@corp.example`,
      has_password: true,
      has_totp: true,
      password_history_count: 0,
      url: "corp.example",
      notes: null,
      updated_at_unix: 1700010000 + idx,
      folder_id: null,
      favorite: false,
      personal_folder_id: null,
      tags: ["bulk"],
      trashed_at_unix: null,
      attachment_count: 0,
      attachment_bytes: 0,
      total_size_bytes: 512,
      custom_field_labels: [],
      linked_item_ids: [],
      custom_fields: [],
      details: null,
    });
  }
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();

  const itemList = byId("item-list");
  assert.equal(
    itemList.children.length,
    200,
    "Large vault item list must render an initial 200-row batch instead of stalling DOM layout"
  );
  assert.equal(
    itemList.querySelectorAll(".row-copy-actions").length,
    0,
    "Item list rows must not render hover quick-copy buttons"
  );

  // Scrolling near the bottom progressively appends the next 200 rows, then the remaining items
  itemList.scrollTop = 10000;
  itemList.clientHeight = 600;
  itemList.scrollHeight = 10500;
  itemList.dispatchEvent(new DomEvent("scroll"));
  assert.equal(itemList.children.length, 400);
  itemList.dispatchEvent(new DomEvent("scroll"));
  assert.ok(itemList.children.length > 450);

  // Restore baseline item set for targeted Inspector & modal checks
  harness.state.items = baselineItems;
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();

  // 2. Persistent 2FA reveal across background vault_generation polls (only hides on toggle or item switch)
  const ghRow = document.querySelector(`[data-item-id="${harness.state.items[0].id}"]`);
  ghRow.click();
  await harness.flushAsync();
  assert.equal(byId("totp-code").textContent, "••• •••");
  byId("reveal-totp").click();
  await harness.flushAsync();
  assert.equal(byId("totp-code").textContent, "482 910");

  // Simulate background daemon sync advancing vault_generation while user is reading 2FA
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(
    byId("totp-code").textContent,
    "482 910",
    "Revealed 2FA code must stay visible across background vault_generation refreshes"
  );

  // Navigating to a different item resets revealed 2FA cleanly
  const sshRow = document.querySelector(`[data-item-id="${harness.state.items[1].id}"]`);
  sshRow.click();
  await harness.flushAsync();
  document.querySelector(`[data-item-id="${harness.state.items[0].id}"]`).click();
  await harness.flushAsync();
  assert.equal(byId("totp-code").textContent, "••• •••");

  // 3. Full-width custom alias suffix & live untruncated preview (`.bodacious869@8shield.net`)
  harness.state.aliasOptionsMock = {
    can_create: true,
    prefix_suggestion: "ops-team",
    suffixes: [
      {
        suffix: ".bodacious869@8shield.net",
        signed_suffix: "signed_8shield_tok",
        is_custom: false,
        is_premium: false,
      },
    ],
    mailboxes: [{ id: 7, email: "me@example.org", is_default: true, verified: true }],
    recommendation: null,
  };
  byId("new-item").click();
  document.querySelector('[data-new-type="login"]').click();
  byId("open-alias-popover").click();
  await harness.flushAsync();
  assert.equal(byId("alias-popover").hidden, false);
  assert.equal(byId("alias-custom-preview").hidden, false);
  assert.equal(byId("alias-custom-preview").textContent, "ops-team.bodacious869@8shield.net");
  byId("alias-custom-prefix").value = "billing";
  byId("alias-custom-prefix").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("alias-custom-preview").textContent, "billing.bodacious869@8shield.net");
  byId("close-alias-popover").click();
  byId("cancel-item").click();

  // 4. Change Master Password modal mounts `#current-auth-fields` FIRST inside `[data-auth-mount-first]`
  document.querySelector('[data-view="security"]').click();
  await harness.flushAsync();
  document.querySelector('[data-pref-tab="security"]').click();
  byId("rotate-password-open").click();
  assert.equal(byId("rotate-password-modal").hidden, false);
  const rotateForm = byId("rotate-password-form");
  const topAuthSection = rotateForm.querySelector("[data-auth-mount-first]");
  const newCredentialSection = rotateForm.querySelector(".new-credential-group");
  assert.ok(topAuthSection, "Expected highlighted top current-credentials container");
  assert.equal(
    byId("current-auth-fields").parentNode,
    topAuthSection,
    "#current-auth-fields must mount inside the highlighted STEP 1 block at the top of #rotate-password-form"
  );
  assert.ok(
    rotateForm.children.indexOf(topAuthSection) < rotateForm.children.indexOf(newCredentialSection),
    "Current Master Password block must appear before New / Confirm New Master Password"
  );
  document.dispatchEvent(new DomEvent("keydown", { key: "Escape" }));
  assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));

  // 5. Screen-lock auto-lock toggle + 7-day / 30-day Master Password cadence + < 2 days countdown banner
  document.querySelector('[data-pref-tab="general"]').click();
  assert.equal(byId("pref-lock-on-screen-lock").checked, true);
  byId("pref-lock-on-screen-lock").checked = false;
  byId("pref-lock-on-screen-lock").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.preferences.lock_on_screen_lock, false);

  // Switch cadence 30d -> 7d (immediate), then 7d -> 30d (opens #reverify-password-modal for human Step-Up)
  byId("pref-master-password-cadence").value = "604800";
  byId("pref-master-password-cadence").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.masterPasswordCadenceSecs, 604800);

  byId("pref-master-password-cadence").value = "2592000";
  byId("pref-master-password-cadence").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(
    byId("reverify-password-modal").hidden,
    false,
    "Lengthening Master Password cadence 7d -> 30d must prompt for Master Password verification"
  );
  byId("current-password").value = "correct horse battery staple";
  byId("reverify-password-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("reverify-password-modal").hidden, true);
  assert.equal(harness.state.masterPasswordCadenceSecs, 2592000);

  // Simulate < 2 days left on Master Password cadence and verify homepage countdown banner + re-verify modal
  harness.state.masterPasswordWarningDue = true;
  harness.state.masterPasswordDueAtUnix = Math.floor(Date.now() / 1000) + 28 * 3600;
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("home-advisories").hidden, false);
  assert.ok(byId("home-advisories").textContent.includes("MASTER PASSWORD CHECK"));
  assert.ok(byId("home-advisories").textContent.includes("Master Password required in"));
  const verifyNowBtn = [...byId("home-advisories").querySelectorAll("button")].find((b) =>
    b.textContent.includes("Verify Master Password")
  );
  assert.ok(verifyNowBtn, "Expected Verify Master Password… action on < 2-day countdown banner");
  verifyNowBtn.click();
  assert.equal(byId("reverify-password-modal").hidden, false);
  byId("current-password").value = "correct horse battery staple";
  byId("reverify-password-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(harness.state.masterPasswordWarningDue, false);
  assert.equal(
    byId("home-advisories").textContent.includes("MASTER PASSWORD CHECK"),
    false,
    "Verifying Master Password must clear the < 2-day countdown banner"
  );

  // 6. Explicit "Lock & Require Master Password" (#require-password-lock-button) disables biometric unlock and displays #unlock-password-required-banner
  byId("require-password-lock-button").click();
  await harness.flushAsync();
  assert.ok(
    harness.calls.some((c) => c.cmd === "lock_vault" && c.args.requireMasterPassword === true),
    "#require-password-lock-button must invoke lock_vault with requireMasterPassword: true"
  );
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(
    byId("biometric-hero").hidden,
    true,
    "Biometric hero must stay hidden when Master Password is required"
  );
  assert.equal(byId("unlock-password-required-banner").hidden, false);
  assert.ok(
    byId("unlock-password-required-banner").textContent.includes("Master Password required")
  );
  assert.deepEqual(unhandledRejections, []);
});


test("transient_status_failure_preserves_dirty_editor_and_recovers", async () => {
  const byId = (id) => document.getElementById(id);
  harness.state.pauseBackgroundHeartbeat = true;
  try {
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-form").dispatchEvent(new DomEvent("submit"));
    await harness.flushAsync();
    assert.equal(byId("vault-view").hidden, false);

    // Open new Login composer and populate unsaved dirty draft fields
    byId("new-item").click();
    byId("item-type-grid").querySelector('[data-new-type="login"]').click();
    assert.equal(byId("item-form").hidden, false);
    byId("item-title").value = "Unsaved Production Draft";
    byId("item-title").dispatchEvent(new DomEvent("input"));
    byId("item-username").value = "ops@example.org";
    byId("item-username").dispatchEvent(new DomEvent("input"));
    byId("item-password").value = "UnsavedDraftSecret!2026";
    byId("item-password").dispatchEvent(new DomEvent("input"));

    // Transient daemon_status IPC error must NOT destroy the dirty draft or switch to #auth-view
    harness.state.pendingDaemonStatusHook = () => {
      throw new Error("Background daemon connection closed unexpectedly. Please try again.");
    };
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();

    assert.equal(byId("vault-view").hidden, false);
    assert.equal(byId("item-form").hidden, false);
    assert.equal(byId("item-title").value, "Unsaved Production Draft");
    assert.equal(byId("item-username").value, "ops@example.org");
    assert.equal(byId("item-password").value, "UnsavedDraftSecret!2026");
    assert.equal(byId("workspace-degraded-banner").hidden, false);
    assert.equal(byId("state-label").textContent, "Reconnecting…");
    assert.equal(byId("degraded-discard-draft").hidden, true);

    // Clicking Retry Now recovers cleanly without touching the dirty editor
    byId("degraded-retry-daemon").click();
    await harness.flushAsync();
    assert.equal(byId("workspace-degraded-banner").hidden, true);
    assert.equal(byId("state-label").textContent, "Unlocked");
    assert.equal(byId("item-form").hidden, false);
    assert.equal(byId("item-title").value, "Unsaved Production Draft");
    assert.equal(byId("item-password").value, "UnsavedDraftSecret!2026");

    byId("cancel-item").click();
    assert.equal(byId("unsaved-changes-modal").hidden, false);
    byId("unsaved-discard-confirm").click();
    await harness.flushAsync();
    assert.equal(byId("item-form").hidden, true);
  } finally {
    harness.state.pauseBackgroundHeartbeat = false;
  }
});

test("transient_workspace_refresh_failure_does_not_close_security_modal", async () => {
  const byId = (id) => document.getElementById(id);
  harness.state.pauseBackgroundHeartbeat = true;
  try {
    // Open Preferences -> Change Master Password modal
    byId("header-preferences").click();
    byId("rotate-password-open").click();
    assert.equal(byId("rotate-password-modal").hidden, false);
    assert.equal(Boolean(byId("rotate-password-form").querySelector("#current-auth-fields")), true);
    byId("current-password").value = "typed-in-progress-password";

    // Simulate background vault_generation bump where list_items fails transiently
    harness.state.vaultGeneration += 1;
    harness.state.pendingListItemsHook = () => {
      throw new Error("temporary IPC read timeout");
    };
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();

    assert.equal(byId("rotate-password-modal").hidden, false);
    assert.equal(Boolean(byId("rotate-password-form").querySelector("#current-auth-fields")), true);
    assert.equal(byId("current-password").value, "typed-in-progress-password");
    assert.equal(byId("workspace-degraded-banner").hidden, false);

    // Recovery clears degraded banner while keeping the modal open
    byId("degraded-retry-daemon").click();
    await harness.flushAsync();
    assert.equal(byId("workspace-degraded-banner").hidden, true);
    assert.equal(byId("rotate-password-modal").hidden, false);

    byId("rotate-password-modal").querySelector("[data-close-modal]").click();
    assert.equal(byId("rotate-password-modal").hidden, true);
    assert.equal(byId("current-auth-fields").parentNode, byId("auth-fields-parking"));
  } finally {
    harness.state.pauseBackgroundHeartbeat = false;
  }
});

test("confirmed_lock_during_degraded_state_still_scrubs_everything", async () => {
  const byId = (id) => document.getElementById(id);

  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  byId("new-item").click();
  byId("item-type-grid").querySelector('[data-new-type="login"]').click();
  byId("item-title").value = "Draft Before Confirmed Lock";
  byId("item-title").dispatchEvent(new DomEvent("input"));
  byId("item-password").value = "SecretToScrubOnConfirmedLock!";
  byId("item-password").dispatchEvent(new DomEvent("input"));

  // Enter degraded state first
  harness.state.pauseBackgroundHeartbeat = true;
  try {
    harness.state.pendingDaemonStatusHook = () => {
      throw new Error("IPC socket busy");
    };
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();
    assert.equal(byId("workspace-degraded-banner").hidden, false);
    assert.equal(byId("item-password").value, "SecretToScrubOnConfirmedLock!");

    // Daemon now reports confirmed ColdLocked state -> must immediately scrub all secrets and drafts
    harness.state.sessionState = "cold_locked";
    byId("degraded-retry-daemon").click();
    await harness.flushAsync();
  } finally {
    harness.state.pauseBackgroundHeartbeat = false;
  }

  assert.equal(byId("workspace-degraded-banner").hidden, true);
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("item-form").hidden, true);
  assert.equal(byId("item-title").value, "");
  assert.equal(byId("item-password").value, "");
  assert.equal(byId("state-label").textContent, "Locked");
});

test("prolonged_outage_requires_explicit_draft_discard", async () => {
  const byId = (id) => document.getElementById(id);
  harness.state.pauseBackgroundHeartbeat = true;
  try {
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-form").dispatchEvent(new DomEvent("submit"));
    await harness.flushAsync();

    // Select an item and reveal its secret in read-only Inspector first, then check prolonged outage hiding
    const firstRow = byId("item-list").querySelector(".item-row");
    assert.ok(firstRow);
    firstRow.click();
    await harness.flushAsync();
    const eyeBtn = byId("inspector-fields").querySelector(".field-eye");
    assert.ok(eyeBtn);
    eyeBtn.click();
    await harness.flushAsync();
    assert.ok(
      byId("inspector-fields").textContent.includes("revealed"),
      "Expected revealed secret in Inspector before prolonged outage"
    );

    // Trigger 3 consecutive transient daemon_status failures: read-only revealed secret hides on #3!
    for (let attempt = 0; attempt < 3; attempt += 1) {
      harness.state.pendingDaemonStatusHook = () => {
        throw new Error("prolonged daemon socket timeout");
      };
      window.dispatchEvent(new DomEvent("focus"));
      await harness.flushAsync();
    }
    assert.equal(
      byId("inspector-fields").textContent.includes("revealed"),
      false,
      "Prolonged outage (>= 3 failures) must hide revealed read-only Inspector secrets"
    );
    assert.equal(byId("degraded-discard-draft").hidden, false);

    // Recover, open a dirty draft, then trigger 3 consecutive failures: draft MUST remain until explicit discard!
    byId("degraded-retry-daemon").click();
    await harness.flushAsync();
    assert.equal(byId("workspace-degraded-banner").hidden, true);

    byId("new-item").click();
    byId("item-type-grid").querySelector('[data-new-type="login"]').click();
    byId("item-title").value = "Draft Preserved Across Prolonged Outage";
    byId("item-title").dispatchEvent(new DomEvent("input"));
    byId("item-password").value = "DraftPasswordStillHere!";
    byId("item-password").dispatchEvent(new DomEvent("input"));

    for (let attempt = 0; attempt < 3; attempt += 1) {
      harness.state.pendingDaemonStatusHook = () => {
        throw new Error("prolonged daemon socket timeout");
      };
      window.dispatchEvent(new DomEvent("focus"));
      await harness.flushAsync();
    }

    // Even after 3 failures, draft is NOT auto-discarded; explicit button is required
    assert.equal(byId("item-form").hidden, false);
    assert.equal(byId("item-title").value, "Draft Preserved Across Prolonged Outage");
    assert.equal(byId("item-password").value, "DraftPasswordStillHere!");
    assert.equal(byId("degraded-discard-draft").hidden, false);
    assert.ok(byId("degraded-discard-draft").textContent.includes("Discard Unsaved Draft"));

    // Explicit user click discards draft and exits to service recovery screen
    byId("degraded-discard-draft").click();
    await harness.flushAsync();
    assert.equal(byId("item-form").hidden, true);
    assert.equal(byId("item-title").value, "");
    assert.equal(byId("item-password").value, "");
    assert.equal(byId("daemon-error").hidden, false);

    // Retry brings auth screen back cleanly
    harness.state.sessionState = "cold_locked";
    byId("retry-daemon").click();
    await harness.flushAsync();
    assert.equal(byId("daemon-error").hidden, true);
  } finally {
    harness.state.pauseBackgroundHeartbeat = false;
  }
});

test("stale_retry_response_cannot_repopulate_locked_workspace", async () => {
  const byId = (id) => document.getElementById(id);

  byId("unlock-password").value = "correct horse battery staple";
  byId("unlock-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("vault-view").hidden, false);

  let resolveStaleListItems;
  harness.state.pendingListItemsHook = () =>
    new Promise((resolve) => {
      resolveStaleListItems = resolve;
    });
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(typeof resolveStaleListItems, "function");

  // Lock the vault while `list_items` is still in flight
  byId("lock-button").click();
  await harness.flushAsync();
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("item-list").children.length, 0);

  // Resolve the stale in-flight list_items response after lock -> must be dropped by workspaceEpoch
  resolveStaleListItems({
    items: [
      {
        ...harness.state.items[0],
        title: "Stale Post-Lock Item Should Never Render",
      },
    ],
  });
  await harness.flushAsync();
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("item-list").children.length, 0);
  assert.equal(byId("item-list").textContent.includes("Stale Post-Lock Item"), false);
});

test("online_breach_ui_discloses_prefix_email_and_metadata_behavior", async () => {
  const byId = (id) => document.getElementById(id);

  byId("unlock-password").value = "correct horse battery staple";
  byId("unlock-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();

  // 1. Verify Lookout view inline privacy disclosure across configured offline dump and online k-Anonymity modes
  document.querySelector('[data-view="lookout"]').click();
  await harness.flushAsync();
  const initialLookoutNote = byId("lookout-breach-privacy-note").textContent;
  assert.ok(initialLookoutNote.includes("Local Lookout scans make zero network requests"));

  // 2. Verify Integrations breach privacy disclosure updates dynamically across modes (and updates Lookout disclosure too)
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  byId("header-preferences").click();
  await harness.flushAsync();
  byId("pref-hibp-password-source").value = "online";
  byId("pref-hibp-password-source").dispatchEvent(new DomEvent("change"));
  byId("pref-hibp-account-mode").value = "PublicDefault";
  byId("pref-hibp-account-mode").dispatchEvent(new DomEvent("change"));
  assert.ok(byId("pref-hibp-privacy-disclosure").textContent.includes("Passwords are never sent"));
  assert.ok(byId("pref-hibp-privacy-disclosure").textContent.includes("5-hex SHA-1 prefixes"));
  assert.ok(byId("pref-hibp-privacy-disclosure").textContent.includes("timing"));

  byId("pref-hibp-account-mode").value = "Byok";
  byId("pref-hibp-account-mode").dispatchEvent(new DomEvent("change"));
  assert.ok(byId("pref-hibp-privacy-disclosure").textContent.includes("5-hex SHA-1 prefixes"));
  assert.ok(byId("pref-hibp-privacy-disclosure").textContent.includes("full email addresses"));

  byId("pref-hibp-password-source").value = "raw_dump";
  byId("pref-hibp-password-source").dispatchEvent(new DomEvent("change"));
  byId("pref-hibp-account-mode").value = "Disabled";
  byId("pref-hibp-account-mode").dispatchEvent(new DomEvent("change"));
  assert.ok(byId("pref-hibp-privacy-disclosure").textContent.includes("Zero-network mode active"));

  // 3. Verify Velocity Guard 7/10 amber slowdown warning banner + pending rotated CYQ1 kit recovery
  harness.state.recentSecretTargetsInWindow = 7;
  harness.state.pendingRecoveryKitRotation = true;
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("velocity-warning-banner").hidden, false);
  assert.ok(byId("velocity-warning-text").textContent.includes("7 of 10 in 10s"));

  assert.equal(byId("home-advisories").hidden, false);
  assert.ok(byId("home-advisories").textContent.includes("RECOVERY KIT CONFIRMATION"));
  const confirmKitBtn = [...byId("home-advisories").querySelectorAll("button")].find((b) =>
    b.textContent.includes("Verify & View New CYQ1 Kit")
  );
  assert.ok(confirmKitBtn);
  confirmKitBtn.click();
  assert.equal(byId("recovery-view-modal").hidden, false);
  byId("current-password").value = "correct horse battery staple";
  byId("recovery-view-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "retrieve_pending_recovery_kit"));
  assert.equal(byId("recovery-qr-preview-modal").hidden, false);
  byId("finish-recovery-preview").click();
  await harness.flushAsync();
  assert.ok(harness.calls.some((c) => c.cmd === "finalize_recovery_kit_rotation"));
  assert.equal(harness.state.pendingRecoveryKitRotation, false);

  harness.state.recentSecretTargetsInWindow = 0;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("velocity-warning-banner").hidden, true);
  assert.deepEqual(unhandledRejections, []);
});


test("contextual_new_item_split_button_badge_free_picker_and_activity_cue_preferences", async () => {
  const byId = (id) => document.getElementById(id);

  // Ensure unlocked state in All Items scope
  if (byId("auth-view").hidden === false) {
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-form").dispatchEvent(new DomEvent("submit"));
    await harness.flushAsync();
  }
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();

  // 1. In All Items, primary split button reads "New Item" and opens #item-type-picker without "1" badge on Login
  assert.equal(byId("new-item-label").textContent, "New Item");
  const loginPickerCard = byId("item-type-grid").querySelector('[data-new-type="login"]');
  assert.ok(loginPickerCard);
  assert.equal(
    byId("item-type-grid").querySelectorAll("kbd").length,
    0,
    "item-type-grid cards must not render count-like numeric <kbd> badges"
  );
  assert.equal(loginPickerCard.textContent.includes("1"), false);

  byId("new-item").click();
  assert.equal(byId("item-type-picker").hidden, false);
  byId("item-type-picker").querySelector("[data-close-modal]").click();
  assert.equal(byId("item-type-picker").hidden, true);

  // 2. Selecting Secure Notes in the sidebar switches primary button to "New Secure Note"
  //    and clicking it opens the Secure Note composer directly without opening #item-type-picker!
  const secureNotesNav = byId("category-nav").querySelector('[data-category="secure_note"]');
  assert.ok(secureNotesNav, "Expected Secure Notes category button in sidebar");
  secureNotesNav.click();
  await harness.flushAsync();
  assert.equal(byId("new-item-label").textContent, "New Secure Note");

  byId("new-item").click();
  assert.equal(byId("item-type-picker").hidden, true);
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-type").value, "secure_note");
  assert.equal(byId("composer-title").textContent, "New Secure Note");
  byId("cancel-item").click();
  assert.equal(byId("item-form").hidden, true);

  // 3. While still viewing Secure Notes, clicking the split dropdown chevron allows creating another item type (e.g. Login)
  assert.equal(byId("new-item-menu").hidden, true);
  byId("new-item-menu-toggle").click();
  assert.equal(byId("new-item-menu").hidden, false);
  assert.equal(byId("new-item-menu-toggle").getAttribute("aria-expanded"), "true");

  byId("new-item-menu").querySelector('[data-new-menu-type="login"]').click();
  assert.equal(byId("new-item-menu").hidden, true);
  assert.equal(byId("new-item-menu-toggle").getAttribute("aria-expanded"), "false");
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-type").value, "login");
  assert.equal(byId("composer-title").textContent, "New Login");
  byId("cancel-item").click();

  // Returning to All Items restores "New Item" modal behavior
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  assert.equal(byId("new-item-label").textContent, "New Item");

  // 4. Preferences -> General: Amber display and OS system chime are both ON by default and user-configurable
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  byId("header-preferences").click();
  await harness.flushAsync();
  assert.equal(byId("pref-amber-activity-cue").checked, true);
  assert.equal(byId("pref-sound-activity-cue").checked, true);
  assert.equal(byId("pref-activity-chime").disabled, false);
  assert.deepEqual(
    [...byId("pref-activity-chime").querySelectorAll("option")].map((o) => o.value),
    ["Tink", "Pop", "Glass"]
  );

  // Select "Glass" chime and preview it
  byId("pref-activity-chime").value = "Glass";
  byId("pref-activity-chime").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.preferences.secret_access_chime, "Glass");

  const previewsBefore = harness.calls.filter((c) => c.cmd === "preview_system_chime").length;
  byId("preview-activity-chime").click();
  await harness.flushAsync();
  const previewCalls = harness.calls.filter((c) => c.cmd === "preview_system_chime");
  assert.equal(previewCalls.length, previewsBefore + 1);
  assert.equal(previewCalls.at(-1).args.chimeId, "Glass");

  // Unchecking sound cue disables chime select + preview button and persists false; unchecking amber cue persists false
  byId("pref-sound-activity-cue").checked = false;
  byId("pref-sound-activity-cue").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(byId("pref-activity-chime").disabled, true);
  assert.equal(byId("preview-activity-chime").disabled, true);
  assert.equal(harness.state.preferences.secret_access_sound_cue, false);

  byId("pref-amber-activity-cue").checked = false;
  byId("pref-amber-activity-cue").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.equal(harness.state.preferences.secret_access_amber_cue, false);

  // Re-enable both back to defaults
  byId("pref-amber-activity-cue").checked = true;
  byId("pref-sound-activity-cue").checked = true;
  byId("save-preferences").click();
  await harness.flushAsync();
  assert.equal(harness.state.preferences.secret_access_amber_cue, true);
  assert.equal(harness.state.preferences.secret_access_sound_cue, true);
  assert.deepEqual(unhandledRejections, []);
});


test("list_menu_and_inspector_copy_offline_brand_icons_multi_algo_ssh_stacked_custom_fields_alias_studio_and_zero_flash_mini_window", async () => {
  const byId = (id) => document.getElementById(id);

  if (byId("auth-view").hidden === false) {
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-form").dispatchEvent(new DomEvent("submit"));
    await harness.flushAsync();
  }
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  assert.equal(byId("vault-view").hidden, false);
  assert.equal(byId("header-workspace-tools").hidden, false);

  // 1. Offline Zero-Knowledge Website Brand & Monogram Icons in #item-list and #inspector-icon
  const githubRow = document.querySelector(`[data-item-id="${harness.state.items[0].id}"]`);
  assert.ok(githubRow, "Expected GitHub row in #item-list");
  const rowAvatar = githubRow.querySelector(".item-avatar");
  assert.ok(rowAvatar.classList.contains("brand-avatar"), "GitHub login row must render offline brand avatar");
  assert.equal(rowAvatar.dataset.brandHost, "github.com");
  assert.equal(rowAvatar.querySelector("use")?.getAttribute("href"), "#brand-github-symbol");

  // 2. Button-Free Item Listing Rows: zero inline copy buttons or overflow menus on `.item-row`
  assert.equal(githubRow.querySelectorAll(".row-copy-actions").length, 0);
  assert.equal(githubRow.querySelectorAll("button").length, 0, "Listing rows must remain 100% free of copy/menu buttons");
  assert.equal(byId("list-item-menu"), null, "#list-item-menu must not exist in DOM");

  // 3. Inspector `⋯` menu (#inspector-more-menu) exposes Copy Password, Copy Username, Copy 2FA Code
  githubRow.click();
  await harness.flushAsync();
  assert.equal(byId("inspector-icon").dataset.brandHost, "github.com");
  byId("inspector-more-button").click();
  assert.equal(byId("inspector-more-menu").hidden, false);
  assert.equal(byId("menu-copy-primary").hidden, false);
  assert.equal(byId("menu-copy-primary").textContent, "Copy Password");
  assert.equal(byId("menu-copy-secondary").hidden, false);
  assert.equal(byId("menu-copy-secondary").textContent, "Copy Username");
  assert.equal(byId("menu-copy-totp").hidden, false);

  const secretCopiesBeforeInsp = harness.calls.filter((c) => c.cmd === "copy_item_secret").length;
  byId("menu-copy-primary").click();
  await harness.flushAsync();
  assert.equal(byId("inspector-more-menu").hidden, true);
  assert.equal(harness.calls.filter((c) => c.cmd === "copy_item_secret").length, secretCopiesBeforeInsp + 1);

  const totpBeforeInspMenu = harness.calls.filter((c) => c.cmd === "generate_totp").length;
  byId("inspector-more-button").click();
  byId("menu-copy-totp").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "generate_totp").length, totpBeforeInspMenu + 1);

  // 4. Inset-Grouped Composer: Live Website Brand Avatar, Alias Studio (`Forwards to`, local prefix fallback, prefix validation), and Stacked Custom Fields
  harness.state.integrationCapabilities = {
    ...(harness.state.integrationCapabilities || {}),
    email_alias_mode: "Byok",
    can_generate_aliases: true,
    has_simplelogin_key: true,
    supported_alias_modes: ["Disabled", "Byok"],
    supported_account_modes: ["Disabled", "PublicDefault", "Byok"],
  };
  harness.state.aliasOptionsMock = {
    can_create: true,
    prefix_suggestion: "", // Simulate privacy-redacted hostname mode
    suffixes: [
      {
        suffix: ".coyote42@simplelogin.com",
        signed_suffix: "signed_sl_tok",
        is_custom: false,
        is_premium: true,
      },
    ],
    mailboxes: [{ id: 11, email: "vault-owner@proton.me", is_default: true, verified: true }],
    recommendation: null,
  };

  byId("new-item-menu-toggle").click();
  byId("new-item-menu").querySelector('[data-new-menu-type="login"]').click();
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("composer-credentials-card").hidden, false);
  assert.equal(byId("save-item-label").textContent, "Create Login");

  // Typing URL morphs composer avatar live between Google SVG and custom domain monogram
  byId("item-url").value = "accounts.google.com";
  byId("item-url").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("item-type-avatar").dataset.brandHost, "accounts.google.com");
  assert.equal(byId("item-type-avatar").querySelector("use")?.getAttribute("href"), "#brand-google-symbol");

  byId("item-url").value = "portal.acme-cloud.io/signin";
  byId("item-url").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("item-type-avatar").dataset.brandHost, "portal.acme-cloud.io");
  assert.equal(byId("item-type-avatar").querySelector(".domain-monogram")?.textContent, "AC");

  // Alias Studio auto-derives local prefix ("acme-cloud"), shows `Forwards to` even with 1 mailbox, validates empty prefix, and confirms
  byId("open-alias-popover").click();
  await harness.flushAsync();
  assert.equal(byId("alias-popover").hidden, false);
  assert.equal(byId("alias-custom-prefix").value, "acme-cloud");
  assert.equal(byId("alias-custom-preview").textContent, "acme-cloud.coyote42@simplelogin.com");
  assert.equal(byId("alias-mailbox-row").hidden, false, "Forwards to card must display for 1+ verified mailboxes");
  assert.equal(byId("alias-custom-mailbox").options[0]?.textContent, "vault-owner@proton.me");

  byId("alias-custom-prefix").value = "";
  byId("alias-custom-prefix").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("alias-prefix-error").hidden, false);
  byId("alias-custom-prefix").value = "acme.ops";
  byId("alias-custom-prefix").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("alias-prefix-error").hidden, true);
  assert.equal(byId("alias-custom-preview").textContent, "acme.ops.coyote42@simplelogin.com");
  byId("create-custom-alias-btn").click();
  await harness.flushAsync();
  assert.equal(byId("alias-popover").hidden, true);
  assert.equal(byId("item-username").value, "acme.ops@alias.example.org");

  // Stacked two-tier Custom Fields + `+ Secret` quick-type trigger + inline generator wand
  document.querySelector('[data-add-custom-kind="hidden"]').click();
  assert.equal(byId("custom-field-list").children.length, 1);
  const customRow = byId("custom-field-list").children[0];
  assert.ok(customRow.querySelector(".custom-field-top"), "Expected two-tier .custom-field-top");
  assert.ok(customRow.querySelector(".custom-field-bottom"), "Expected two-tier .custom-field-bottom");
  assert.equal(customRow.querySelector("[data-custom-kind]").value, "hidden");
  const customValueInput = customRow.querySelector("[data-custom-value]");
  assert.equal(customValueInput.type, "password");
  const customWandBtn = customRow.querySelector(".custom-field-bottom .accent-soft-btn");
  assert.ok(customWandBtn && !customWandBtn.hidden, "Hidden custom field must expose inline generator wand");
  customWandBtn.click();
  assert.equal(byId("generator-modal").hidden, false);
  byId("fill-generated-secret").click();
  await harness.flushAsync();
  assert.ok(customValueInput.value.length >= 16);

  // Payment Card hides #composer-credentials-card cleanly
  byId("item-type").value = "payment_card";
  byId("item-type").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("composer-credentials-card").hidden, true);

  // 5. Multi-Algorithm SSH Key Studio (`ed25519`, `ecdsa_p256`, `ecdsa_p384`)
  byId("item-type").value = "ssh_key";
  byId("item-type").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("composer-credentials-card").hidden, false);
  assert.equal(byId("item-password-label").textContent, "Key passphrase (optional)");
  assert.equal(byId("ssh-algorithm").value, "ed25519");
  assert.equal(byId("generate-ssh-key-label").textContent, "Generate Ed25519 Keypair");

  byId("ssh-algorithm").value = "ecdsa_p256";
  byId("ssh-algorithm").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("generate-ssh-key-label").textContent, "Generate ECDSA P-256 Keypair");
  byId("item-title").value = "Cloud Bastion P256";
  byId("generate-ssh-key").click();
  await harness.flushAsync();
  assert.equal(byId("ssh-key-type").value, "ecdsa-sha2-nistp256");
  assert.ok(byId("ssh-public-key").value.startsWith("ecdsa-sha2-nistp256 "));
  assert.equal(
    harness.calls.filter((c) => c.cmd === "generate_ssh_key").at(-1).args.algorithm,
    "ecdsa_p256"
  );

  byId("ssh-algorithm").value = "ecdsa_p384";
  byId("ssh-algorithm").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("generate-ssh-key-label").textContent, "Generate ECDSA P-384 Keypair");
  byId("generate-ssh-key").click();
  await harness.flushAsync();
  assert.equal(byId("ssh-key-type").value, "ecdsa-sha2-nistp384");
  assert.ok(byId("ssh-public-key").value.startsWith("ecdsa-sha2-nistp384 "));
  assert.equal(
    harness.calls.filter((c) => c.cmd === "generate_ssh_key").at(-1).args.algorithm,
    "ecdsa_p384"
  );
  byId("composer-close-btn").click();
  assert.equal(byId("unsaved-changes-modal").hidden, false);
  byId("unsaved-discard-confirm").click();
  await harness.flushAsync();
  assert.equal(byId("item-form").hidden, true);

  // 6. Zero-Flash Auxiliary `mini-item` Window Boot: `#auth-view` NEVER shows while waiting on async IPC,
  //    and `reveal_auxiliary_window` fires strictly after `get_item` hydrates the mini-item card!
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const timersBeforeAux = new Set(activeTimers);
  const auxDoc = parseHtmlDocument(rawHtml);
  const auxHarness = createTauriHarness(auxDoc);
  auxHarness.state.sessionState = "unlocked";
  let resolveDelayedAuxStatus;
  const defaultStatusPromise = auxHarness.invoke("daemon_status");
  auxHarness.calls.length = 0;
  auxHarness.state.pendingDaemonStatusHook = () =>
    new Promise((resolve) => {
      resolveDelayedAuxStatus = resolve;
    });

  const auxWindow = {
    ...windowStub,
    location: {
      search: `?window=mini-item&item=${auxHarness.state.items[0].id}`,
    },
    __TAURI__: {
      core: { invoke: (cmd, args) => auxHarness.invoke(cmd, args) },
      event: {
        listen: (name, cb) => {
          auxHarness.tauriEvents.set(name, cb);
          return Promise.resolve(() => auxHarness.tauriEvents.delete(name));
        },
      },
    },
    addEventListener(type, cb, opts) {
      auxDoc.addEventListener(`window:${type}`, cb, opts);
    },
    dispatchEvent(event) {
      return auxDoc.dispatchEvent(new DomEvent(`window:${event.type}`));
    },
  };

  try {
    globalThis.window = auxWindow;
    globalThis.document = auxDoc;
    await import(`${APP_JS_URL}?aux_mini_boot=1`);

    // While daemon_status is still pending in the background:
    assert.equal(auxDoc.documentElement.dataset.windowRole, "mini-item");
    assert.equal(auxDoc.documentElement.dataset.auxReady, "false");
    assert.equal(
      auxDoc.getElementById("auth-view").hidden,
      true,
      "Auxiliary mini-item window must keep #auth-view hidden while awaiting daemon_status"
    );
    assert.equal(
      auxHarness.calls.some((c) => c.cmd === "reveal_auxiliary_window"),
      false,
      "reveal_auxiliary_window must NOT fire before item detail hydration completes"
    );

    // Resolve daemon_status -> app fetches items + target item -> reveals window ready!
    const resolvedStatus = await defaultStatusPromise;
    resolveDelayedAuxStatus(resolvedStatus);
    await auxHarness.flushAsync();

    assert.equal(auxDoc.getElementById("auth-view").hidden, true);
    assert.equal(auxDoc.getElementById("quick-access-modal").hidden, false);
    assert.equal(auxDoc.getElementById("quick-access-detail").hidden, false);
    assert.equal(auxDoc.getElementById("quick-detail-title").textContent, "GitHub");
    assert.equal(auxDoc.getElementById("quick-detail-icon").dataset.brandHost, "github.com");
    assert.equal(auxDoc.documentElement.dataset.auxReady, "true");

    const getItemIdx = auxHarness.calls.findIndex((c) => c.cmd === "get_item");
    const revealIdx = auxHarness.calls.findIndex((c) => c.cmd === "reveal_auxiliary_window");
    assert.ok(getItemIdx >= 0 && revealIdx > getItemIdx, "reveal_auxiliary_window must occur strictly after get_item");
  } finally {
    for (const timer of [...activeTimers]) {
      if (!timersBeforeAux.has(timer)) {
        realClearTimeout(timer);
        realClearInterval(timer);
        activeTimers.delete(timer);
      }
    }
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
  }

  assert.deepEqual(unhandledRejections, []);
});


test("https_default_prefix_all_site_icons_regenerate_sl_blur_autosave_advanced_aliases_unsaved_guard_cryo_lock_folder_menu_and_50k_virtualized_perf", async () => {
  const byId = (id) => document.getElementById(id);

  if (byId("auth-view").hidden === false) {
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-form").dispatchEvent(new DomEvent("submit"));
    await harness.flushAsync();
  }
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();

  // 1. Dual-icon Lock Capsule: Padlock (#lock-symbol) + Cryo-Lock (#cryo-lock-symbol)
  assert.equal(
    byId("lock-button").querySelector("use")?.getAttribute("href"),
    "#lock-symbol",
    "#lock-button must keep its padlock SVG icon rather than overwriting with plain 'Lock' text"
  );
  assert.equal(
    byId("require-password-lock-button").querySelector("use")?.getAttribute("href"),
    "#cryo-lock-symbol",
    "#require-password-lock-button must render #cryo-lock-symbol"
  );
  assert.ok(byId("require-password-lock-button").title.includes("Deep Lock"));

  // 2. Default https:// prefix on Login websites + paste dedup + blur auto-prefix + untouched bare scheme -> null
  const expectedScheme = ["https", "://"].join("");
  byId("new-item-menu-toggle").click();
  byId("new-item-menu").querySelector('[data-new-menu-type="login"]').click();
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-url").value, expectedScheme, "New Login must pre-fill website URL with https://");

  // Untouched new form closes immediately without nagging #unsaved-changes-modal
  byId("cancel-item").click();
  assert.equal(byId("unsaved-changes-modal").hidden, true);
  assert.equal(byId("item-form").hidden, true);

  // Re-open Login composer: paste duplicate scheme, test blur normalization, and test bare-scheme nulling on save
  byId("new-item-menu-toggle").click();
  byId("new-item-menu").querySelector('[data-new-menu-type="login"]').click();
  byId("item-url").value = `${expectedScheme}${expectedScheme}sub.example.org/login`;
  byId("item-url").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("item-url").value, `${expectedScheme}sub.example.org/login`);

  byId("item-url").value = "intranet.corp.local";
  byId("item-url").dispatchEvent(new DomEvent("blur"));
  assert.equal(byId("item-url").value, `${expectedScheme}intranet.corp.local`);

  // Reset URL back to bare `https://` and save -> `add_item` receives `url: null`!
  byId("item-url").value = expectedScheme;
  byId("item-title").value = "Spotify Family";
  byId("item-username").value = "family@example.org";
  byId("item-password").value = "StrongPass!2026";
  byId("item-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  const lastAdd = harness.calls.filter((c) => c.cmd === "add_item").at(-1);
  assert.equal(lastAdd.args.url, null, "Untouched bare https:// must normalize to null on save");

  // 3. Universal Site/Brand Icons (URL-less brand title, URL-less monogram, IPv4, localhost) + Regenerate Icon
  // Newly saved URL-less "Spotify Family" login automatically renders #brand-spotify-symbol!
  assert.equal(byId("inspector-content").hidden, false);
  assert.equal(
    byId("inspector-icon").querySelector("use")?.getAttribute("href"),
    "#brand-spotify-symbol",
    "URL-less login titled 'Spotify Family' must resolve Spotify vector brand icon"
  );

  // Add IPv4 and URL-less generic logins and verify every single one renders a brand-avatar monogram
  harness.state.items.push(
    {
      id: "45454545-4545-4545-8545-454545454501",
      revision: 1,
      title: "Home Router",
      username: "admin",
      item_type: "login",
      subtitle: "admin",
      has_password: true,
      has_totp: false,
      password_history_count: 0,
      url: `${expectedScheme}192.168.1.1:8443`,
      notes: null,
      updated_at_unix: 1700001500,
      folder_id: null,
      favorite: false,
      personal_folder_id: null,
      tags: [],
      trashed_at_unix: null,
      attachment_count: 0,
      linked_item_ids: [],
      custom_fields: [],
      details: null,
    },
    {
      id: "45454545-4545-4545-8545-454545454502",
      revision: 1,
      title: "Payroll Portal",
      username: "emp42",
      item_type: "login",
      subtitle: "emp42",
      has_password: true,
      has_totp: false,
      password_history_count: 0,
      url: null,
      notes: null,
      updated_at_unix: 1700001501,
      folder_id: null,
      favorite: false,
      personal_folder_id: null,
      tags: [],
      trashed_at_unix: null,
      attachment_count: 0,
      linked_item_ids: [],
      custom_fields: [],
      details: null,
    }
  );
  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();

  const routerRowAvatar = document.querySelector('[data-item-id="45454545-4545-4545-8545-454545454501"] .item-avatar');
  assert.ok(routerRowAvatar.classList.contains("brand-avatar"));
  assert.equal(routerRowAvatar.querySelector(".domain-monogram")?.textContent, "HR");

  const payrollRow = document.querySelector('[data-item-id="45454545-4545-4545-8545-454545454502"]');
  assert.ok(payrollRow.querySelector(".item-avatar").classList.contains("brand-avatar"));
  assert.equal(payrollRow.querySelector(".domain-monogram")?.textContent, "PP");

  // Click Payroll Portal and test Regenerate Icon (#inspector-regenerate-icon AND #menu-regenerate-icon)
  payrollRow.click();
  await harness.flushAsync();
  assert.equal(byId("inspector-icon").dataset.iconSeed, "0");
  byId("inspector-regenerate-icon").click();
  await harness.flushAsync();
  assert.equal(harness.state.preferences.item_icon_seeds["45454545-4545-4545-8545-454545454502"], 1);
  assert.equal(byId("inspector-icon").dataset.iconSeed, "1");
  assert.equal(
    document.querySelector('[data-item-id="45454545-4545-4545-8545-454545454502"] .item-avatar')?.dataset.iconSeed,
    "1"
  );

  byId("inspector-more-button").click();
  byId("menu-regenerate-icon").click();
  await harness.flushAsync();
  assert.equal(harness.state.preferences.item_icon_seeds["45454545-4545-4545-8545-454545454502"], 2);
  assert.equal(byId("inspector-icon").dataset.iconSeed, "2");

  // 4. Unsaved Form Changes Warning (#unsaved-changes-modal): Keep Editing vs Discard Changes
  byId("edit-item").click();
  assert.equal(byId("item-form").hidden, false);
  byId("item-title").value = "Payroll Portal Unsaved Edit";
  byId("item-title").dispatchEvent(new DomEvent("input"));

  // Attempting to select another item opens #unsaved-changes-modal instead of losing edits
  document.querySelector('[data-item-id="45454545-4545-4545-8545-454545454501"]').click();
  assert.equal(byId("unsaved-changes-modal").hidden, false);
  assert.equal(byId("item-form").hidden, false);

  // Clicking Keep Editing closes modal and keeps the dirty draft intact
  byId("unsaved-keep-editing").click();
  assert.equal(byId("unsaved-changes-modal").hidden, true);
  assert.equal(byId("item-form").hidden, false);
  assert.equal(byId("item-title").value, "Payroll Portal Unsaved Edit");

  // Attempting again and clicking Discard Changes navigates to Home Router cleanly
  document.querySelector('[data-item-id="45454545-4545-4545-8545-454545454501"]').click();
  assert.equal(byId("unsaved-changes-modal").hidden, false);
  byId("unsaved-discard-confirm").click();
  await harness.flushAsync();
  assert.equal(byId("item-form").hidden, true);
  assert.equal(byId("inspector-title").textContent, "Home Router");

  // 5. SimpleLogin API Key Auto-Save & Auto-Load on Blur + Advanced Alias Creation Options
  harness.state.integrationCapabilities = {
    password_breach_mode: "PublicDefault",
    account_breach_mode: "PublicDefault",
    email_alias_mode: "Disabled",
    can_generate_aliases: false,
    has_simplelogin_key: false,
    has_hibp_key: false,
    local_raw_dump_configured: false,
    supported_alias_modes: ["Disabled", "Byok"],
    supported_account_modes: ["Disabled", "PublicDefault", "Byok"],
    simplelogin_base_url: null,
    simplelogin_default_mailbox_ids: [],
    simplelogin_share_hostname: false,
    hibp_rpm_limit: 10,
    hibp_raw_dump_path: null,
  };
  harness.state.aliasOptionsMock = {
    can_create: true,
    prefix_suggestion: "router",
    suffixes: [
      {
        suffix: "@my-domain.dev",
        signed_suffix: "signed_custom_dom",
        is_custom: true,
        is_premium: true,
      },
      {
        suffix: ".fox@simplelogin.com",
        signed_suffix: "signed_public_dom",
        is_custom: false,
        is_premium: false,
      },
    ],
    mailboxes: [
      { id: 101, email: "primary@proton.me", is_default: true, verified: true },
      { id: 202, email: "ops@proton.me", is_default: false, verified: true },
    ],
    recommendation: null,
  };

  harness.state.vaultGeneration += 1;
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  byId("header-preferences").click();
  await harness.flushAsync();
  document.querySelector('[data-pref-tab="integrations"]').click();
  byId("pref-sl-mode").value = "Byok";
  byId("pref-sl-mode").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("pref-sl-mailbox-row").hidden, true);

  // Enter API key and simply move away (`blur`) — NO click on refresh icon or Save button!
  const slUpdatesBeforeBlur = harness.calls.filter((c) => c.cmd === "update_integration_settings").length;
  byId("pref-sl-api-key").value = "sl-blur-autosave-key";
  byId("pref-sl-api-key").dispatchEvent(new DomEvent("input"));
  byId("pref-sl-api-key").dispatchEvent(new DomEvent("blur"));
  await harness.flushAsync();

  assert.ok(
    harness.calls.filter((c) => c.cmd === "update_integration_settings").length > slUpdatesBeforeBlur,
    "Blurring #pref-sl-api-key must auto-encrypt and save SimpleLogin settings"
  );
  assert.equal(byId("pref-sl-mailbox-row").hidden, false, "Blurring #pref-sl-api-key must auto-load destination mailboxes");
  assert.equal(byId("pref-sl-default-mailbox").options.length, 2);
  assert.deepEqual(harness.state.integrationCapabilities.simplelogin_default_mailbox_ids, [101]);

  // Changing default mailbox dropdown also auto-saves immediately without clicking Save
  byId("pref-sl-default-mailbox").value = "202";
  byId("pref-sl-default-mailbox").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  assert.deepEqual(harness.state.integrationCapabilities.simplelogin_default_mailbox_ids, [202]);

  // Open Login Composer Alias Studio and exercise Advanced Alias Options
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  await harness.flushAsync();
  byId("new-item-menu-toggle").click();
  byId("new-item-menu").querySelector('[data-new-menu-type="login"]').click();
  byId("item-title").value = "Cloudflare DNS";
  byId("open-alias-popover").click();
  await harness.flushAsync();

  assert.equal(byId("alias-domain-filter-row").hidden, false);
  assert.equal(byId("alias-multi-mailbox-section").hidden, false);
  assert.equal(byId("alias-custom-note").value, "Cloudflare DNS");

  // Filter to Public domains only, select both forwarding mailboxes, set From: sender name & custom note
  document.querySelector('[data-alias-domain-filter="public"]').click();
  assert.equal(byId("alias-custom-suffix").options.length, 1);
  assert.equal(byId("alias-custom-suffix").value, "signed_public_dom");

  for (const box of byId("alias-mailbox-checklist").querySelectorAll("input[type=checkbox]")) {
    box.checked = true;
    box.dispatchEvent(new DomEvent("change"));
  }
  byId("alias-sender-name").value = "Alice Security";
  byId("alias-sender-name").dispatchEvent(new DomEvent("input"));
  byId("alias-custom-note").value = "Dedicated DNS alias";
  byId("alias-custom-note").dispatchEvent(new DomEvent("input"));
  byId("alias-custom-prefix").value = "cf-dns";
  byId("create-custom-alias-btn").click();
  await harness.flushAsync();

  const lastCustomAlias = harness.calls.filter((c) => c.cmd === "create_custom_alias").at(-1);
  assert.equal(lastCustomAlias.args.aliasPrefix, "cf-dns");
  assert.equal(lastCustomAlias.args.signedSuffix, "signed_public_dom");
  assert.deepEqual(lastCustomAlias.args.mailboxIds, [101, 202]);
  assert.equal(lastCustomAlias.args.name, "Alice Security");
  assert.equal(lastCustomAlias.args.note, "Dedicated DNS alias");
  byId("cancel-item").click();
  byId("unsaved-discard-confirm").click();
  await harness.flushAsync();

  // 6. Subtle Personal Folder UX: zero inline Rename/Delete bars; context menu + non-destructive delete modal
  const folderRow = byId("personal-folder-nav").querySelector(".nav-folder-row");
  assert.ok(folderRow, "Expected Personal Folder row in sidebar");
  folderRow.querySelector(".nav-folder-select").click();
  await harness.flushAsync();
  assert.equal(
    byId("personal-folder-nav").querySelectorAll(".nav-folder-actions").length,
    0,
    "Clicking a Personal Folder must never inject inline Rename/Delete buttons"
  );

  // Open subtle context menu via right-click (`contextmenu`) or `.folder-more-btn`
  const folderCountBefore = harness.state.personalFolders.length;
  const targetFolderRow = byId("personal-folder-nav").querySelectorAll(".nav-folder-row").at(-1);
  const targetFolderId = targetFolderRow.dataset.personalFolderId;
  targetFolderRow.querySelector(".folder-more-btn").click();
  assert.equal(byId("folder-context-menu").hidden, false);
  const deleteFolderMenuItem = [...byId("folder-context-menu").querySelectorAll('button[role="menuitem"]')].find(
    (b) => b.textContent.includes("Delete Folder")
  );
  assert.ok(deleteFolderMenuItem);
  deleteFolderMenuItem.click();
  assert.equal(byId("folder-context-menu").hidden, true);
  assert.equal(byId("delete-personal-folder-modal").hidden, false);
  assert.equal(byId("delete-personal-folder-id").value, targetFolderId);
  byId("delete-personal-folder-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("delete-personal-folder-modal").hidden, true);
  assert.equal(harness.state.personalFolders.length, folderCountBefore - 1);

  // 7. 50,000-Item Virtualized List, Cached Collator Sort & Fast Search Benchmark
  document.querySelector('[data-view="vault"][data-scope="all"]').click();
  byId("sort-items").value = "title_asc";
  byId("sort-items").dispatchEvent(new DomEvent("change"));
  await harness.flushAsync();
  const savedSmallItems = harness.state.items;
  const largeVaultItems = new Array(50000);
  const sampleDomains = ["github.com", "stripe.com", "cloudflare.com", "proton.me", "acme-corp.io", "ops-internal.net"];
  const sampleTags = [["work"], ["ops", "prod"], ["finance"], ["personal"], []];
  for (let i = 0; i < 50000; i += 1) {
    const hex = String(i + 1).padStart(12, "0");
    largeVaultItems[i] = {
      id: `50505050-5050-4050-8050-${hex}`,
      revision: 1,
      title: `Scale Credential ${String(i).padStart(5, "0")}`,
      username: `member${i}@example.org`,
      item_type: i % 10 === 0 ? "secure_note" : "login",
      subtitle: `member${i}@example.org`,
      has_password: true,
      has_totp: i % 4 === 0,
      password_history_count: 0,
      url: sampleDomains[i % sampleDomains.length],
      notes: null,
      updated_at_unix: 1700100000 + i,
      folder_id: null,
      favorite: i % 25 === 0,
      personal_folder_id: null,
      tags: sampleTags[i % sampleTags.length],
      trashed_at_unix: null,
      attachment_count: 0,
      attachment_bytes: 0,
      total_size_bytes: 512,
      custom_field_labels: [],
      linked_item_ids: [],
      custom_fields: [],
      details: null,
    };
  }
  harness.state.items = largeVaultItems;
  try {
    const listItemsBefore50k = harness.calls.filter((c) => c.cmd === "list_items").length;
    const queryItemsBefore50k = harness.calls.filter((c) => c.cmd === "query_items").length;
    harness.state.vaultGeneration += 1;
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();

    // Verify 50k vault NEVER calls monolithic `list_items` — strictly paged `query_items` (<= 200 items/page)!
    assert.equal(
      harness.calls.filter((c) => c.cmd === "list_items").length,
      listItemsBefore50k,
      "50k vault must use paged query_items instead of transferring 50,000 items via list_items"
    );
    const initialQueryCalls = harness.calls.slice(queryItemsBefore50k).filter((c) => c.cmd === "query_items");
    assert.ok(initialQueryCalls.length >= 1, "Expected paged query_items call on 50k vault refresh");
    assert.ok(initialQueryCalls[0].args.query.limit <= 200);

    const listEl = byId("item-list");
    assert.equal(byId("all-count").textContent, "50000");
    assert.equal(listEl.classList.contains("virtualized-list"), true);
    assert.ok(
      listEl.children.length > 0 && listEl.children.length <= 90,
      `Virtualized 50k list must mount a small sliding window of DOM nodes, got ${listEl.children.length}`
    );

    // Mid-vault virtualized scroll to item ~25,000 fetches 200-item page and mounts <= 90 DOM nodes
    listEl.clientHeight = 720;
    listEl.scrollTop = 25000 * 60;
    const tScrollStart = performance.now();
    listEl.dispatchEvent(new DomEvent("scroll"));
    await harness.flushAsync();
    const scrollElapsedMs = performance.now() - tScrollStart;
    assert.ok(scrollElapsedMs < 80, `50k virtual scroll took ${scrollElapsedMs.toFixed(1)} ms`);
    assert.ok(listEl.children.length <= 90);
    assert.ok(
      [...listEl.children].some((row) => row.textContent.includes("Scale Credential 25000")),
      "Virtual window at scrollTop = 25000*60 must include Scale Credential 25000"
    );

    // Selecting an item at 50k is O(1): zero list_items or query_items re-fetch and zero full-list DOM rebuild
    const listItemsBeforeSelect = harness.calls.filter((c) => c.cmd === "list_items").length;
    const queryItemsBeforeSelect = harness.calls.filter((c) => c.cmd === "query_items").length;
    const targetRow = [...listEl.children].find((row) => row.textContent.includes("Scale Credential 25000"));
    const tSelectStart = performance.now();
    targetRow.click();
    await harness.flushAsync();
    const selectElapsedMs = performance.now() - tSelectStart;
    assert.ok(selectElapsedMs < 80, `50k selectItem took ${selectElapsedMs.toFixed(1)} ms`);
    assert.equal(harness.calls.filter((c) => c.cmd === "list_items").length, listItemsBeforeSelect);
    assert.equal(harness.calls.filter((c) => c.cmd === "query_items").length, queryItemsBeforeSelect);
    assert.equal(byId("inspector-title").textContent, "Scale Credential 25000");

    // ArrowDown keyboard navigation advances smoothly to Scale Credential 25001 in paged mode
    document.dispatchEvent(new DomEvent("keydown", { key: "ArrowDown" }));
    await harness.flushAsync();
    assert.equal(byId("inspector-title").textContent, "Scale Credential 25001");

    // Multi-term search across 50,000 items executes rapidly and accurately via query_items
    const tSearchStart = performance.now();
    byId("item-search").value = "42424 acme-corp.io";
    byId("item-search").dispatchEvent(new DomEvent("input"));
    await harness.flushAsync();
    const searchElapsedMs = performance.now() - tSearchStart;
    assert.ok(searchElapsedMs < 200, `50k multi-term search took ${searchElapsedMs.toFixed(1)} ms`);
    assert.equal(listEl.children.length, 1);
    assert.ok(listEl.children[0].textContent.includes("Scale Credential 42424"));

    // Quick Access (`Mod+K`) searches 50k vault via paged `query_items` (`limit: 30`)
    document.dispatchEvent(new DomEvent("keydown", { key: "k", metaKey: true }));
    await harness.flushAsync();
    assert.equal(byId("quick-access-modal").hidden, false);
    byId("quick-access-search").value = "42424";
    byId("quick-access-search").dispatchEvent(new DomEvent("input"));
    await harness.flushAsync();
    assert.ok(byId("quick-access-results").textContent.includes("Scale Credential 42424"));
    byId("quick-access-close").click();
    await harness.flushAsync();

    byId("clear-search").click();
    await harness.flushAsync();

    // Files view #file-parent dropdown stays bounded to <= 202 options even with 50,000 active items!
    document.querySelector('[data-category="files"]').click();
    await harness.flushAsync();
    assert.equal(byId("files-view").hidden, false);
    assert.equal(byId("file-parent-filter").hidden, false);
    assert.ok(
      byId("file-parent").options.length <= 203,
      `#file-parent select must cap options at ~200 on 50k vaults, got ${byId("file-parent").options.length}`
    );
    const queryCallsBeforeParentFilter = harness.calls.filter((c) => c.cmd === "query_items").length;
    for (const partial of ["4", "42", "424", "4242", "42424"]) {
      byId("file-parent-filter").value = partial;
      byId("file-parent-filter").dispatchEvent(new DomEvent("input"));
    }
    await new Promise((resolve) => realSetTimeout(resolve, 145));
    await harness.flushAsync();
    assert.equal(byId("file-parent").options.length, 2);
    assert.equal(
      harness.calls.filter((c) => c.cmd === "query_items").length - queryCallsBeforeParentFilter,
      1,
      "120 ms #file-parent-filter debounce must coalesce rapid keystrokes into one query_items call"
    );
    assert.equal(
      harness.calls.filter((c) => c.cmd === "list_items").length,
      listItemsBefore50k,
      "Zero list_items calls allowed throughout entire 50k workflow"
    );

    // Lookout in pagedVaultMode caches missing/deleted item IDs negatively (`missingSummaryIds`)
    // so deleted findings are excluded and never trigger an infinite `get_item_summaries` loop.
    const uncached50kItem = harness.state.items[15000];
    const deletedGhostId = "deadbeef-dead-4eef-8eef-deadbeef9999";
    harness.state.breachAuditStatus = {
      running: false,
      phase: "completed",
      completed_steps: 2,
      total_steps: 2,
      checked_at_unix: 1700003000,
      compromised_passwords: 2,
      breached_sites: 0,
      breached_accounts: 0,
      error_message: null,
      findings: [
        {
          item_id: uncached50kItem.id,
          pwned_password_count: 12,
          site_breach_names: [],
          account_breach_names: [],
          checked_at_unix: 1700003000,
        },
        {
          item_id: deletedGhostId,
          pwned_password_count: 99,
          site_breach_names: [],
          account_breach_names: [],
          checked_at_unix: 1700003000,
        },
      ],
    };
    document.querySelector('[data-view="lookout"]').click();
    await harness.flushAsync();
    const summariesBeforeLookout = harness.calls.filter((c) => c.cmd === "get_item_summaries").length;
    byId("run-lookout").click();
    if (!byId("lookout-use-password").closest("[hidden]")) {
      byId("lookout-use-password").click();
    }
    byId("current-password").value = "correct horse battery staple";
    byId("step-up-lookout-form").querySelector("button[type=submit]").click();
    await harness.flushAsync();
    await harness.flushAsync();
    const summariesCallsInLookout =
      harness.calls.filter((c) => c.cmd === "get_item_summaries").length - summariesBeforeLookout;
    assert.ok(
      summariesCallsInLookout >= 1 && summariesCallsInLookout <= 2,
      `Deleted item ID in paged Lookout must converge in <= 2 get_item_summaries batches, got ${summariesCallsInLookout}`
    );
    const settledSummaryCalls = harness.calls.filter((c) => c.cmd === "get_item_summaries").length;
    document.querySelector('[data-view="lookout"]').click();
    await harness.flushAsync();
    await harness.flushAsync();
    assert.equal(
      harness.calls.filter((c) => c.cmd === "get_item_summaries").length,
      settledSummaryCalls,
      "Re-rendering paged Lookout must issue 0 additional get_item_summaries calls for negatively cached deleted IDs"
    );
    assert.ok(byId("lookout-results").textContent.includes(uncached50kItem.title));
    assert.equal(byId("lookout-results").textContent.includes(deletedGhostId), false);

    // Selecting a trashed item in Trash and switching back to All Items immediately scrubs the Inspector!
    const trashProbe = harness.state.items[10];
    trashProbe.trashed_at_unix = 1700009999;
    document.querySelector('[data-view="vault"][data-scope="trash"]').click();
    await harness.flushAsync();
    const trashedRow = [...listEl.children].find((row) => row.textContent.includes(trashProbe.title));
    assert.ok(trashedRow, "Expected trashed probe row inside Trash view");
    trashedRow.click();
    await harness.flushAsync();
    assert.equal(byId("inspector-content").hidden, false);
    assert.equal(byId("inspector-title").textContent, trashProbe.title);

    document.querySelector('[data-view="vault"][data-scope="all"]').click();
    assert.equal(
      byId("inspector-content").hidden,
      true,
      "Crossing from Trash back to All Items must synchronously scrub the read-only Inspector"
    );
    assert.equal(byId("empty-detail").hidden, false);
    await harness.flushAsync();
    assert.notEqual(byId("inspector-title").textContent, trashProbe.title);
    assert.equal(byId("inspector-trash-banner").hidden, true);
    trashProbe.trashed_at_unix = null;
  } finally {
    harness.state.breachAuditStatus = null;
    harness.state.items = savedSmallItems;
    document.querySelector('[data-view="vault"][data-scope="all"]').click();
    harness.state.vaultGeneration += 1;
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();
  }

  assert.deepEqual(unhandledRejections, []);
});

test("lookout_and_files_ui_paginate_large_result_sets_without_summary_cache_thrash", async () => {
  const byId = (id) => document.getElementById(id);
  const savedItems = harness.state.items;
  const savedFiles = harness.state.files;
  try {
    const bigItems = [];
    for (let i = 1; i <= 4200; i += 1) {
      const hex = String(i).padStart(12, "0");
      bigItems.push({
        id: `44444444-4444-4444-8444-${hex}`,
        revision: 1,
        title: `Paged Audit Login #${String(i).padStart(4, "0")}`,
        username: `user${i}@example.com`,
        item_type: "login",
        subtitle: `user${i}@example.com`,
        has_password: true,
        has_totp: false,
        password_history_count: 0,
        url: `https://app${i}.example.com`,
        notes: null,
        updated_at_unix: 1700000000 + i,
        folder_id: null,
        favorite: false,
        personal_folder_id: null,
        tags: [],
        trashed_at_unix: null,
        custom_fields: [],
        linked_item_ids: [],
        attachment_count: 0,
        attachment_bytes: 0,
        total_size_bytes: 512,
      });
    }
    const bigFiles = [];
    for (let i = 1; i <= 450; i += 1) {
      const hex = String(i).padStart(12, "0");
      bigFiles.push({
        id: `55555555-5555-4555-8555-${hex}`,
        revision: 1,
        filename: `encrypted-doc-${String(i).padStart(3, "0")}.pdf`,
        mime_type: "application/pdf",
        byte_len: 4096,
        notes: null,
        folder_id: null,
        parent_id: null,
        updated_at_unix: 1700001000 + i,
        trashed_at_unix: null,
      });
    }
    harness.state.items = bigItems;
    harness.state.files = bigFiles;
    harness.state.customLookoutReport = {
      health_score: 40,
      reused_passwords: 0,
      weak_passwords: 4000,
      missing_two_factor: 0,
      expiring_or_expired: 0,
      items: bigItems.slice(0, 4000).map((entry) => ({
        item_id: entry.id,
        title: entry.title,
        item_type: entry.item_type,
        issues: ["weak_password"],
      })),
    };

    // Trigger workspace refresh into `pagedVaultMode` while viewing All Items (not Files!).
    document.querySelector('[data-view="vault"][data-scope="all"]').click();
    const preRefreshFileRows = byId("file-list").children.length;
    assert.ok(preRefreshFileRows <= 2);
    harness.state.vaultGeneration += 1;
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();
    await harness.flushAsync();

    // Verify `#file-list` deferred DOM building while off-screen (`0` of the 450 new file rows
    // mounted in vault view) and paginates at 200 rows (+ 1 "Show 200 more files" row) once
    // `#files-view` is opened!
    assert.equal(byId("file-list").children.length, preRefreshFileRows);
    document.querySelector('[data-category="files"]').click();
    await harness.flushAsync();
    assert.equal(byId("file-list").children.length, 201);
    const moreFilesBtn = byId("file-list").querySelector(".files-load-more");
    assert.ok(moreFilesBtn && moreFilesBtn.textContent.includes("Show 200 more files"));
    moreFilesBtn.click();
    assert.equal(byId("file-list").children.length, 401);

    // Switch to Lookout and run the 4,000-item report in `pagedVaultMode`.
    document.querySelector('[data-view="lookout"]').click();
    await harness.flushAsync();
    const summariesStart = harness.calls.length;
    byId("run-lookout").click();
    if (!byId("lookout-use-password").closest("[hidden]")) {
      byId("lookout-use-password").click();
    }
    byId("current-password").value = "correct horse battery staple";
    byId("step-up-lookout-form").querySelector("button[type=submit]").click();
    await harness.flushAsync();
    await harness.flushAsync();

    // Assert `#lookout-results` mounts <= 151 controls (150 items + 1 "Show 150 more" button)
    // and queried `get_item_summaries` for <= 150 IDs (zero 4,000-item cache thrash!).
    const lookoutControls = byId("lookout-results").children;
    assert.ok(
      lookoutControls.length <= 151,
      `Expected <= 151 controls in #lookout-results, got ${lookoutControls.length}`
    );
    assert.equal(lookoutControls.length, 151);
    const initialSummaryCalls = harness.calls
      .slice(summariesStart)
      .filter((c) => c.cmd === "get_item_summaries");
    const initialQueriedIds = initialSummaryCalls.reduce(
      (sum, call) => sum + (call.args?.ids?.length || 0),
      0
    );
    assert.ok(
      initialQueriedIds <= 150,
      `Initial paged Lookout render must query <= 150 IDs via get_item_summaries, got ${initialQueriedIds}`
    );

    const showMoreBtn = byId("lookout-results").querySelector(".lookout-load-more");
    assert.ok(showMoreBtn && showMoreBtn.textContent.includes("Show 150 more"));
    const beforePage2 = harness.calls.length;
    showMoreBtn.click();
    await harness.flushAsync();
    await harness.flushAsync();

    assert.equal(byId("lookout-results").children.length, 301);
    const page2SummaryIds = harness.calls
      .slice(beforePage2)
      .filter((c) => c.cmd === "get_item_summaries")
      .reduce((sum, call) => sum + (call.args?.ids?.length || 0), 0);
    assert.ok(
      page2SummaryIds <= 150,
      `Clicking Show 150 more must hydrate at most 150 new IDs, got ${page2SummaryIds}`
    );
  } finally {
    harness.state.customLookoutReport = null;
    harness.state.items = savedItems;
    harness.state.files = savedFiles;
    document.querySelector('[data-view="vault"][data-scope="all"]').click();
    harness.state.vaultGeneration += 1;
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();
  }
  assert.deepEqual(unhandledRejections, []);
});

test("trusted contact emergency recovery setup, guardian waiting timer, clean-device cutover, and lock scrubbing work end to end", async () => {
  const byId = (id) => document.getElementById(id);

  // Ensure unlocked workspace and open Preferences -> Sync & Recovery
  if (harness.state.sessionState !== "unlocked") {
    harness.state.sessionState = "unlocked";
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();
  }
  document.dispatchEvent(new DomEvent("keydown", { key: ",", metaKey: true }));
  await harness.flushAsync();
  document.querySelector('[data-pref-tab="sync"]').click();
  await harness.flushAsync();

  assert.equal(byId("emergency-owner-card").hidden, false);
  assert.equal(byId("emergency-guardian-passes-card").hidden, false);
  assert.equal(byId("emergency-status-badge").textContent, "Not configured");

  // 1. Owner Setup Modal defaults to 2-of-3 contacts and 48-hour waiting period, and toggles cleanly to 1-of-1
  byId("open-emergency-setup").click();
  await harness.flushAsync();
  assert.equal(byId("emergency-setup-modal").hidden, false);
  assert.equal(byId("emergency-mode-2of3").getAttribute("aria-selected"), "true");
  assert.equal(byId("emergency-contact-slots").children.length, 3);
  assert.equal(byId("emergency-cooldown-hours").value, "48");
  const cooldownOptions = [...byId("emergency-cooldown-hours").querySelectorAll("option")].map((o) => o.value);
  assert.deepEqual(cooldownOptions, ["0", "24", "48", "72"]);

  // Toggle across 1-of-1, 3-of-5, Custom (M of N up to 8), and back to 2-of-3
  byId("emergency-mode-1of1").click();
  assert.equal(byId("emergency-mode-1of1").getAttribute("aria-selected"), "true");
  assert.equal(byId("emergency-contact-slots").children.length, 1);
  byId("emergency-mode-3of5").click();
  assert.equal(byId("emergency-mode-3of5").getAttribute("aria-selected"), "true");
  assert.equal(byId("emergency-contact-slots").children.length, 5);
  byId("emergency-mode-custom").click();
  assert.equal(byId("emergency-mode-custom").getAttribute("aria-selected"), "true");
  assert.equal(byId("emergency-custom-quorum-row").hidden, false);
  byId("emergency-custom-total").value = "6";
  byId("emergency-custom-total").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("emergency-contact-slots").children.length, 6);
  assert.equal(byId("emergency-custom-threshold").querySelectorAll("option").length, 6);
  byId("emergency-mode-2of3").click();
  assert.equal(byId("emergency-custom-quorum-row").hidden, true);
  assert.equal(byId("emergency-contact-slots").children.length, 3);

  // Load 3 distinct contact cards and verify fingerprint checkbox gating
  harness.state.loadedContactSeq = 0;
  for (let idx = 0; idx < 3; idx += 1) {
    byId(`emergency-load-contact-${idx}`).click();
    await harness.flushAsync();
    assert.ok(byId(`emergency-contact-fp-${idx}`).textContent.includes("Fingerprint:"));
  }
  // Submitting before checking fingerprint boxes must block client-side
  const configsBefore = harness.calls.filter((c) => c.cmd === "configure_emergency_recovery").length;
  byId("current-password").value = "correct horse battery staple";
  byId("emergency-setup-submit").click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "configure_emergency_recovery").length, configsBefore);
  assert.equal(byId("emergency-setup-error").hidden, false);

  for (let idx = 0; idx < 3; idx += 1) {
    byId(`emergency-contact-verified-${idx}`).checked = true;
    byId(`emergency-contact-verified-${idx}`).dispatchEvent(new DomEvent("change"));
  }
  byId("emergency-verification-question").value = "Where did we hike in 2024?";
  byId("current-password").value = "correct horse battery staple";
  byId("emergency-setup-submit").click();
  await harness.flushAsync();

  assert.equal(harness.calls.filter((c) => c.cmd === "configure_emergency_recovery").length, configsBefore + 1);
  assert.equal(byId("emergency-invites-modal").hidden, false);
  assert.equal(byId("emergency-issued-invites-list").children.length, 3);
  assert.ok(byId("emergency-status-badge").textContent.includes("Active · 2 of 3 Contacts"));
  byId("emergency-invites-done").click();
  await harness.flushAsync();

  // 2. Contact Pass Acceptance, 4-Word SAS Checkbox Gate, Live Countdown, 1-Click Cancel & Post-Timer Release
  byId("open-paste-guardian-pass").click();
  assert.equal(byId("accept-guardian-pass-modal").hidden, false);
  byId("accept-guardian-token-input").value = `CYGI1-MOCKINVITE1${"X".repeat(32)}`;
  byId("accept-guardian-submit").click();
  await harness.flushAsync();
  assert.equal(byId("guardian-pass-list").children.length, 1);

  const reviewBtn = [...byId("guardian-pass-list").querySelectorAll("button")].find((b) =>
    b.textContent.includes("Review Recovery Request")
  );
  assert.ok(reviewBtn);
  reviewBtn.click();
  assert.equal(byId("guardian-approval-modal").hidden, false);
  assert.equal(byId("guardian-approval-threshold-badge").textContent, "2 of 3 Trusted Contacts");

  byId("guardian-request-token").value = `CYER1-MOCKREQUEST${"R".repeat(40)}`;
  byId("inspect-guardian-request-btn").click();
  await harness.flushAsync();
  assert.equal(byId("guardian-inspection-panel").hidden, false);
  assert.equal(byId("guardian-sas-phrase").textContent, "amber · coyote · harbor · velvet");
  // Submit button MUST stay disabled until live-call 4-word confirmation checkbox is checked
  assert.equal(byId("guardian-action-submit").disabled, true);
  byId("guardian-sas-confirmed").checked = true;
  byId("guardian-sas-confirmed").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("guardian-action-submit").disabled, false);
  assert.ok(byId("guardian-action-submit").textContent.includes("Start 48-Hour Waiting Timer"));

  // Start the 48-hour waiting timer -> countdown active, release disabled, 1-click cancel visible
  byId("current-password").value = "correct horse battery staple";
  byId("guardian-action-submit").click();
  await harness.flushAsync();
  assert.ok(byId("guardian-timer-headline").textContent.startsWith("Ready in "));
  assert.equal(byId("guardian-action-submit").disabled, true);
  assert.equal(byId("cancel-guardian-claim-btn").hidden, false);

  // Test 1-click Cancel Suspicious Request (zero password required)
  byId("cancel-guardian-claim-btn").click();
  await harness.flushAsync();
  assert.equal(byId("cancel-guardian-claim-btn").hidden, true);
  assert.ok(byId("guardian-action-submit").textContent.includes("Start 48-Hour Waiting Timer"));

  // Restart timer, simulate 48h elapsed on the pass claim, and verify Step A (CYEL1) + Step B (CYRS1) with zero second wait
  byId("current-password").value = "correct horse battery staple";
  byId("guardian-action-submit").click();
  await harness.flushAsync();
  harness.state.guardianPasses[0].active_claim.unlocks_at_unix = Math.floor(Date.now() / 1000) - 5;
  harness.state.guardianPasses[0].active_claim.remaining_seconds = 0;
  harness.state.guardianPasses[0].active_claim.ready = true;
  byId("guardian-sas-confirmed").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("guardian-release-tabs").hidden, false);
  assert.ok(byId("guardian-action-submit").textContent.includes("Copy Locator Token (CYEL1)"));

  byId("current-password").value = "correct horse battery staple";
  byId("guardian-action-submit").click();
  await harness.flushAsync();
  assert.ok(byId("guardian-issued-token").value.startsWith("CYEL1-"));

  byId("guardian-step-share-tab").click();
  byId("guardian-challenge-token").value = `CYEC1-CHALLENGE1${"C".repeat(36)}`;
  byId("guardian-challenge-token").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("guardian-action-submit").disabled, false);
  byId("current-password").value = "correct horse battery staple";
  byId("guardian-action-submit").click();
  await harness.flushAsync();
  assert.ok(byId("guardian-issued-token").value.startsWith("CYRS1-"));

  // 3. Verify locking immediately scrubs all emergency tokens, rosters, and SAS phrases
  byId("lock-button").click();
  await harness.flushAsync();
  assert.equal(byId("guardian-issued-token").value, "");
  assert.equal(byId("guardian-request-token").value, "");
  assert.equal(byId("guardian-challenge-token").value, "");
  assert.equal(byId("guardian-sas-phrase").textContent, "");
  assert.equal(byId("guardian-pass-list").children.length, 0);
  assert.equal(byId("emergency-guardian-roster").children.length, 0);
  assert.equal(
    byId("emergency-status-summary").textContent.includes("Where did we hike in 2024?"),
    false,
    "locking must scrub the decrypted verification_question from #emergency-status-summary"
  );

  // 4. Clean-Device Recovery Wizard from #connect-vault-modal -> 3 steps -> New CYQ1 rotation finalization
  byId("unlock-connect-folder").click();
  await harness.flushAsync();
  assert.equal(byId("connect-vault-modal").hidden, false);
  byId("open-emergency-recover-wizard").click();
  await harness.flushAsync();
  assert.equal(byId("emergency-recover-modal").hidden, false);

  byId("choose-emergency-recover-dir").click();
  await harness.flushAsync();
  byId("emergency-recover-note").value = "New clean MacBook";
  byId("begin-emergency-ceremony-submit").click();
  await harness.flushAsync();
  assert.equal(byId("recover-sas-phrase").textContent, "amber · coyote · harbor · velvet");
  assert.equal(byId("emergency-recover-step2-form").hidden, false);

  // Close wizard, trigger auth-view refresh, and verify #emergency-resume-banner resumes in 1 click
  byId("emergency-recover-modal").querySelector("[data-close-modal]").click();
  window.dispatchEvent(new DomEvent("focus"));
  await harness.flushAsync();
  assert.equal(byId("emergency-resume-banner").hidden, false);
  byId("resume-emergency-ceremony-btn").click();
  await harness.flushAsync();
  assert.equal(byId("emergency-recover-modal").hidden, false);
  assert.equal(byId("recover-sas-phrase").textContent, "amber · coyote · harbor · velvet");

  // Step 2: Apply CYEL1 Locator Token -> renders 3 per-contact CYEC1 challenge cards
  byId("emergency-locator-input").value = `CYEL1-MOCKLOCATOR${"L".repeat(40)}`;
  byId("apply-emergency-locator-submit").click();
  await harness.flushAsync();
  assert.equal(byId("emergency-challenge-cards").children.length, 3);
  assert.equal(byId("emergency-recover-step3-panel").hidden, false);
  assert.equal(byId("emergency-share-progress").textContent, "0 of 2 collected");
  const copyPublicBefore = harness.calls.filter((c) => c.cmd === "copy_public_text").length;
  const copyTicketBtn = byId("emergency-challenge-cards").querySelector("button.primary");
  assert.ok(copyTicketBtn && copyTicketBtn.textContent.includes("Copy Ticket for Contact #1"));
  copyTicketBtn.click();
  await harness.flushAsync();
  assert.equal(
    harness.calls.filter((c) => c.cmd === "copy_public_text").length,
    copyPublicBefore + 1,
    "Step-2 Copy Ticket button must invoke copy_public_text while locked on clean-device recovery"
  );

  // Step 3: Submit 2 of 3 CYRS1 replies -> Set New Master Password -> Complete & finalize new CYQ1 kit
  byId("emergency-share-reply-input").value = `CYRS1-MOCKSHARE1${"S".repeat(40)}`;
  byId("submit-emergency-share-btn").click();
  await harness.flushAsync();
  assert.equal(byId("emergency-share-progress").textContent, "1 of 2 collected");
  assert.equal(byId("complete-emergency-recovery-submit").disabled, true);

  byId("emergency-share-reply-input").value = `CYRS1-MOCKSHARE2${"S".repeat(40)}`;
  byId("submit-emergency-share-btn").click();
  await harness.flushAsync();
  assert.equal(byId("emergency-share-progress").textContent, "2 of 2 ready");

  byId("emergency-new-password").value = "fresh post recovery passphrase";
  byId("emergency-new-password").dispatchEvent(new DomEvent("input"));
  byId("emergency-confirm-password").value = "fresh post recovery passphrase";
  byId("emergency-confirm-password").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("complete-emergency-recovery-submit").disabled, false);

  const finalizeBefore = harness.calls.filter((c) => c.cmd === "finalize_recovery_kit_rotation").length;
  byId("complete-emergency-recovery-submit").click();
  await harness.flushAsync();
  assert.equal(byId("recovery-qr-preview-modal").hidden, false);
  assert.equal(byId("emergency-new-password").value, "");

  byId("finish-recovery-preview").click();
  await harness.flushAsync();
  assert.equal(
    harness.calls.filter((c) => c.cmd === "finalize_recovery_kit_rotation").length,
    finalizeBefore + 1,
    "Closing the post-recovery CYQ1 preview must finalize rotation and purge the superseded sync channel"
  );
  assert.deepEqual(unhandledRejections, []);
});

test("browser extension pairing ticket copy_secret, roster rendering, background scrub, and lock scrub", async () => {
  const byId = (id) => document.getElementById(id);

  // Ensure vault is unlocked into the workspace
  if (byId("auth-view").hidden === false) {
    byId("show-password-unlock").click();
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-submit").click();
    await harness.flushAsync();
  }
  assert.equal(byId("vault-view").hidden, false);

  harness.state.browserPairings = [
    {
      pairing_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      profile_id: harness.state.profiles[0].profile_id,
      label: "Firefox MacBook",
      browser_family: "firefox",
      extension_origin: "moz-addon://security@coyotevault.com",
      created_at_unix: 1798700000,
      last_used_at_unix: 1798700050,
    },
  ];

  // Open Preferences -> Integrations and verify paired browser roster renders cleanly
  document.querySelector('[data-view="security"]').click();
  await harness.flushAsync();
  document.querySelector('[data-pref-tab="integrations"]').click();
  await harness.flushAsync();

  assert.equal(byId("browser-pairings-badge").textContent, "1 paired");
  assert.equal(byId("browser-pairings-badge").classList.contains("ready-badge"), true);
  assert.equal(byId("browser-pairings-list").hidden, false);
  assert.equal(byId("browser-pairings-list").children.length, 1);

  // Mint a 4-word pairing code and copy via concealed `copy_secret`
  byId("browser-pairing-label").value = "Brave Workstation";
  byId("browser-pairing-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("browser-pairing-ticket-box").hidden, false);
  assert.equal(byId("browser-pairing-code-value").textContent, "acorn-brisk-cobalt-ember");

  const copySecretBefore = harness.calls.filter((c) => c.cmd === "copy_secret").length;
  byId("copy-browser-pairing-code").click();
  await harness.flushAsync();
  const copySecretCalls = harness.calls.filter((c) => c.cmd === "copy_secret");
  assert.equal(copySecretCalls.length, copySecretBefore + 1);
  assert.equal(copySecretCalls.at(-1).args.secret, "acorn-brisk-cobalt-ember");

  // Menu-bar / Tray backgrounding (`coyote-window-backgrounded`) scrubs the visible 4-word pairing ticket
  harness.tauriEvents.get("coyote-window-backgrounded")?.();
  assert.equal(byId("browser-pairing-ticket-box").hidden, true);
  assert.equal(byId("browser-pairing-code-value").textContent, "");
  assert.equal(byId("browser-pairing-ticket-meta").textContent, "");

  // Re-mint a pairing ticket, then lock the vault and verify full badge/list/ticket scrub
  byId("browser-pairing-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("browser-pairing-ticket-box").hidden, false);

  byId("lock-button").click();
  await harness.flushAsync();
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("browser-pairing-ticket-box").hidden, true);
  assert.equal(byId("browser-pairing-code-value").textContent, "");
  assert.equal(byId("browser-pairings-badge").textContent, "0 paired");
  assert.equal(byId("browser-pairings-badge").classList.contains("ready-badge"), false);
  assert.equal(byId("browser-pairings-list").children.length, 0);
  assert.equal(byId("browser-pairings-list").hidden, true);
  assert.deepEqual(unhandledRejections, []);
});

test("Coyote Drop open renders all categories, TOTP, multi-line notes, custom fields, and saves to Personal Vault", async () => {
  const byId = (id) => document.getElementById(id);

  if (byId("auth-view").hidden === false) {
    byId("show-password-unlock").click();
    byId("unlock-password").value = "correct horse battery staple";
    byId("unlock-submit").click();
    await harness.flushAsync();
  }
  assert.equal(byId("vault-view").hidden, false);

  harness.state.nextOpenedCoyoteDropPayload = {
    title: "Corporate Travel Card",
    item_type: "payment_card",
    username: "",
    password: "",
    totp: "JBSWY3DPEHPK3PXP",
    url: "https://cards.example.com",
    notes: "Line one\nLine two",
    sender_note: "Use for Q1 trip",
    details: {
      kind: "payment_card",
      cardholder_name: "Alice Example",
      brand: "Visa",
      card_number: "4111111111111111",
      expiry_month: 9,
      expiry_year: 2030,
      cvv: "321",
      pin: "6543",
      billing_zip: "94107",
    },
    custom_fields: [
      { label: "Support Desk", kind: "text", value: "800-555-0199" },
      { label: "Travel PIN", kind: "hidden", value: "998877" },
      { label: "Leaked Sender Link", kind: "item_link", value: "11111111-2222-3333-4444-555555555555" },
    ],
    created_at_unix: 1700000000,
    expires_at_unix: 1700086400,
  };

  await harness.flushAsync();
  byId("open-coyote-drop-nav").click();
  await harness.flushAsync();
  assert.equal(byId("coyote-drop-open-modal").hidden, false);

  byId("drop-open-token").value = "CYDP1-CARDTOKEN";
  byId("drop-open-passphrase").value = "amber-cedar-delta-frost-orbit";
  byId("coyote-drop-open-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();

  const resultBox = byId("drop-open-result");
  assert.equal(resultBox.hidden, false);
  const renderedText = resultBox.textContent;
  assert.ok(renderedText.includes("Corporate Travel Card"));
  assert.ok(renderedText.includes("Use for Q1 trip"));
  assert.ok(renderedText.includes("Alice Example"));
  assert.ok(renderedText.includes("09 / 2030"));
  assert.ok(renderedText.includes("94107"));
  assert.ok(renderedText.includes("Line one\nLine two"));
  assert.ok(renderedText.includes("Support Desk"));
  assert.ok(renderedText.includes("Travel PIN"));
  // Concealed secrets must not be exposed in DOM text before explicit Reveal
  assert.equal(renderedText.includes("4111111111111111"), false);
  assert.equal(renderedText.includes("JBSWY3DPEHPK3PXP"), false);
  assert.equal(renderedText.includes("998877"), false);
  // Vault-local item_link entries must never render
  assert.equal(renderedText.includes("Leaked Sender Link"), false);

  // Copy 2FA Seed routes through concealed copy_secret
  const copySecretBefore = harness.calls.filter((c) => c.cmd === "copy_secret").length;
  const copyTotpBtn = resultBox.querySelectorAll("button").find((b) => b.textContent === "Copy 2FA Seed");
  assert.ok(copyTotpBtn, "Expected Copy 2FA Seed button");
  copyTotpBtn.click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "copy_secret").length, copySecretBefore + 1);
  assert.equal(harness.calls.filter((c) => c.cmd === "copy_secret").at(-1).args.secret, "JBSWY3DPEHPK3PXP");

  // Save Copy to Personal Vault invokes add_item with full category details, TOTP, notes & non-link custom fields
  const saveBtn = resultBox.querySelectorAll("button").find((b) => b.textContent === "Save Copy to Personal Vault");
  assert.ok(saveBtn, "Expected Save Copy to Personal Vault button when unlocked");
  saveBtn.click();
  await harness.flushAsync();

  const lastAdd = harness.calls.filter((c) => c.cmd === "add_item").at(-1);
  assert.ok(lastAdd, "Expected add_item invocation");
  assert.equal(lastAdd.args.itemType, "payment_card");
  assert.equal(lastAdd.args.title, "Corporate Travel Card");
  assert.equal(lastAdd.args.totp, "JBSWY3DPEHPK3PXP");
  assert.equal(lastAdd.args.notes, "Line one\nLine two");
  assert.equal(lastAdd.args.details.kind, "payment_card");
  assert.equal(lastAdd.args.details.card_number, "4111111111111111");
  assert.equal(lastAdd.args.details.cvv, "321");
  assert.equal(lastAdd.args.customFields.length, 2);
  assert.equal(byId("coyote-drop-open-modal").hidden, true);
  assert.equal(resultBox.children.length, 0);

  // Also test Secure Note multi-line concealed rendering + Reveal toggle
  harness.state.nextOpenedCoyoteDropPayload = {
    title: "Incident Runbook",
    item_type: "secure_note",
    username: "",
    password: "",
    totp: null,
    url: null,
    notes: "Step 1: Rotate\nStep 2: Verify",
    sender_note: null,
    details: null,
    custom_fields: [],
    created_at_unix: 1700000000,
    expires_at_unix: 1700086400,
  };
  byId("open-coyote-drop-nav").click();
  await harness.flushAsync();
  byId("drop-open-token").value = "CYDP1-NOTETOKEN";
  byId("coyote-drop-open-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("drop-open-result").textContent.includes("Step 1: Rotate"), false);
  const revealBtn = byId("drop-open-result").querySelectorAll("button").find((b) => b.textContent === "Reveal");
  assert.ok(revealBtn, "Expected Reveal button for Secure Note drop");
  revealBtn.click();
  assert.ok(byId("drop-open-result").textContent.includes("Step 1: Rotate\nStep 2: Verify"));

  // Prolonged daemon outage (>= 3 consecutive failures) closes and scrubs active Coyote Drop modal (SEC-DROP-BG-01)
  for (let attempt = 0; attempt < 3; attempt += 1) {
    harness.state.pendingDaemonStatusHook = () => {
      throw new Error("prolonged daemon socket timeout during coyote drop");
    };
    window.dispatchEvent(new DomEvent("focus"));
    await harness.flushAsync();
  }
  assert.equal(byId("coyote-drop-open-modal").hidden, true, "Outage must close active Coyote Drop modal");
  assert.equal(byId("drop-open-result").hidden, true, "Outage must hide Coyote Drop result");
  assert.equal(byId("drop-open-result").children.length, 0, "Outage must scrub decrypted Coyote Drop DOM");
  assert.equal(byId("drop-open-token").value, "", "Outage must scrub Coyote Drop token input");
  byId("degraded-retry-daemon").click();
  await harness.flushAsync();
  assert.equal(byId("workspace-degraded-banner").hidden, true);

  // Empty optional detail secrets normalize to null (not "") when saving a Payment Card drop (BUG-DESKTOP-DROP-02)
  harness.state.nextOpenedCoyoteDropPayload = {
    title: "Card Without CVV Or PIN",
    item_type: "payment_card",
    username: "",
    password: "",
    totp: null,
    url: null,
    notes: null,
    sender_note: null,
    details: {
      kind: "payment_card",
      cardholder_name: "Bob Example",
      brand: "Mastercard",
      card_number: "",
      expiry_month: 12,
      expiry_year: 2029,
      cvv: "",
      pin: null,
      billing_zip: "",
    },
    custom_fields: [],
    created_at_unix: 1700000000,
    expires_at_unix: 1700086400,
  };
  byId("open-coyote-drop-nav").click();
  await harness.flushAsync();
  byId("drop-open-token").value = "CYDP1-CARDEMPTYSECRETS";
  byId("coyote-drop-open-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  const saveEmptyCardBtn = byId("drop-open-result").querySelectorAll("button").find((b) => b.textContent === "Save Copy to Personal Vault");
  assert.ok(saveEmptyCardBtn, "Expected Save Copy to Personal Vault button");
  saveEmptyCardBtn.click();
  await harness.flushAsync();
  const lastEmptyCardAdd = harness.calls.filter((c) => c.cmd === "add_item").at(-1);
  assert.equal(lastEmptyCardAdd.args.details.kind, "payment_card");
  assert.equal(lastEmptyCardAdd.args.details.card_number, null);
  assert.equal(lastEmptyCardAdd.args.details.cvv, null);
  assert.equal(lastEmptyCardAdd.args.details.pin, null);
  assert.equal(lastEmptyCardAdd.args.details.expiry_month, 12);
  assert.equal(lastEmptyCardAdd.args.details.expiry_year, 2029);

  // Changing mode or TTL in #coyote-drop-create-modal clears stale sealed drop output (UX-DROP-STALE-01)
  byId("menu-share-drop").click();
  await harness.flushAsync();
  assert.equal(byId("coyote-drop-create-modal").hidden, false);
  byId("coyote-drop-create-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("drop-create-result").hidden, false);
  assert.equal(byId("drop-create-token-output").value, "CYDP1-MOCKTOKEN");
  assert.equal(byId("drop-create-passphrase-output").value, "amber-cedar-delta-frost-orbit");
  byId("drop-create-ttl").value = "seven_days";
  byId("drop-create-ttl").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("drop-create-result").hidden, true, "TTL change must hide stale sealed drop output");
  assert.equal(byId("drop-create-token-output").value, "", "TTL change must clear stale CYDP1 token");
  assert.equal(byId("drop-create-passphrase-output").value, "", "TTL change must clear stale passphrase");

  byId("coyote-drop-create-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("drop-create-result").hidden, false);
  byId("drop-create-mode").value = "pqc";
  byId("drop-create-mode").dispatchEvent(new DomEvent("change"));
  assert.equal(byId("drop-create-contact-row").hidden, false);
  assert.equal(byId("drop-create-result").hidden, true, "Mode change must hide stale sealed drop output");
  assert.equal(byId("drop-create-token-output").value, "", "Mode change must clear stale CYDP1 token");
  assert.equal(byId("drop-create-passphrase-output").value, "", "Mode change must clear stale passphrase");

  byId("drop-create-mode").value = "passphrase";
  byId("drop-create-mode").dispatchEvent(new DomEvent("change"));
  byId("coyote-drop-create-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("drop-create-result").hidden, false);
  byId("drop-create-note").value = "Updated note for recipient";
  byId("drop-create-note").dispatchEvent(new DomEvent("input"));
  assert.equal(byId("drop-create-result").hidden, true, "Sender note edit must hide stale sealed drop output");
  assert.equal(byId("drop-create-token-output").value, "", "Sender note edit must clear stale CYDP1 token");

  // Lock vault -> open passphrase Coyote Drop from #auth-view (#auth-open-coyote-drop), copy secret, and scrub on visibilitychange hidden
  byId("lock-button").click();
  await harness.flushAsync();
  assert.equal(byId("auth-view").hidden, false);
  assert.equal(byId("auth-open-coyote-drop").hidden, false);

  harness.state.nextOpenedCoyoteDropPayload = {
    title: "Locked Screen Passphrase Login",
    item_type: "login",
    username: "locked-user",
    password: "locked-drop-secret-pw",
    totp: null,
    url: null,
    notes: null,
    sender_note: null,
    details: null,
    custom_fields: [],
    created_at_unix: 1700000000,
    expires_at_unix: 1700086400,
  };
  byId("auth-open-coyote-drop").click();
  await harness.flushAsync();
  assert.equal(byId("coyote-drop-open-modal").hidden, false);
  byId("drop-open-token").value = "CYDP1-LOCKEDTOKEN";
  byId("drop-open-passphrase").value = "amber-cedar-delta-frost-orbit";
  byId("coyote-drop-open-form").dispatchEvent(new DomEvent("submit"));
  await harness.flushAsync();
  assert.equal(byId("drop-open-result").hidden, false);
  assert.ok(byId("drop-open-result").textContent.includes("Locked Screen Passphrase Login"));
  assert.equal(
    byId("drop-open-result").querySelectorAll("button").some((b) => b.textContent === "Save Copy to Personal Vault"),
    false,
    "Save Copy to Personal Vault must remain hidden while locked"
  );
  const copyLockedSecretBefore = harness.calls.filter((c) => c.cmd === "copy_secret").length;
  const copyLockedPwBtn = byId("drop-open-result").querySelectorAll("button").find((b) => b.textContent === "Copy Password");
  assert.ok(copyLockedPwBtn, "Expected Copy Password button in locked Coyote Drop modal");
  copyLockedPwBtn.click();
  await harness.flushAsync();
  assert.equal(harness.calls.filter((c) => c.cmd === "copy_secret").length, copyLockedSecretBefore + 1);
  const lastLockedCopy = harness.calls.filter((c) => c.cmd === "copy_secret").at(-1);
  assert.equal(lastLockedCopy.args.secret, "locked-drop-secret-pw");
  assert.equal(lastLockedCopy.args.allowLockedDrop, true);
  assert.equal(byId("clipboard-timer-pill").hidden, false, "Locked-screen drop copy must show clipboard countdown pill");
  byId("clear-clipboard-now").click();
  await harness.flushAsync();
  assert.equal(byId("clipboard-timer-pill").hidden, true, "Clicking Clear now must hide locked-screen clipboard countdown pill");

  document.hidden = true;
  document.dispatchEvent(new DomEvent("visibilitychange"));
  assert.equal(byId("coyote-drop-open-modal").hidden, true, "Hiding window must close active Coyote Drop modal");
  assert.equal(byId("drop-open-result").hidden, true, "Hiding window must hide Coyote Drop result");
  assert.equal(byId("drop-open-result").children.length, 0, "Hiding window must scrub Coyote Drop DOM");
  assert.equal(byId("drop-open-token").value, "", "Hiding window must scrub Coyote Drop token");
  document.hidden = false;
  assert.deepEqual(unhandledRejections, []);
});
