// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Coyote Vault Content Script (Chrome & Firefox Manifest V3, top-level frame only).
 *
 * Security invariants:
 * - Zero page-load auto-fill: credentials are decrypted and populated ONLY on explicit,
 *   browser-trusted (`event.isTrusted === true`) user interaction.
 * - Renders inline field badges, autofill popovers, and save-login prompts inside a `closed`
 *   Shadow Root (`attachShadow({ mode: "closed" })`) built exclusively via `createElement` +
 *   `textContent` so host page scripts cannot inspect or synthesize clicks against Coyote UI.
 * - Walks ancestors (including across open Web Component Shadow Roots) up to
 *   `document.documentElement` to compute cumulative opacity, hidden/inert states, `<label>` text,
 *   and viewport-relative overflow clipping before passing `<= 48 KiB` UTF-8 JSON descriptors
 *   to Rust WASM (`vault-browser-wasm`).
 */

(() => {
  if (globalThis.__coyoteVaultContentActive) {
    return;
  }
  const api = globalThis.browser || globalThis.chrome;
  if (
    window.top !== window ||
    !api?.runtime?.sendMessage ||
    !(document.documentElement instanceof HTMLElement)
  ) {
    return;
  }
  globalThis.__coyoteVaultContentActive = true;

  const MAX_DESCRIPTOR_UTF8_BYTES = 48 * 1024;
  const MAX_SHADOW_WALK_DEPTH = 6;
  const MAX_DOM_SCAN_ELEMENTS = 2500;
  const NON_TEXT_INPUT_TYPES = new Set([
    "hidden",
    "file",
    "checkbox",
    "radio",
    "submit",
    "button",
    "image",
    "reset",
    "range",
    "color",
    "date",
    "time",
    "month",
    "week",
    "datetime-local",
  ]);
  const utf8Encoder = new TextEncoder();

  let latestClassification = null;
  let latestClassifiedNodes = [];
  let activeAnchorInput = null;
  let popoverOpen = false;
  let popoverRenderSeq = 0;
  let classifySeq = 0;
  let popoverItems = [];
  let highlightedItemIndex = -1;
  let classifyDebounceTimer = null;
  let pendingSavePromptTimer = null;
  let mutationCheckScheduled = false;

  const hostEl = document.createElement("div");
  hostEl.setAttribute("data-coyote-vault-overlay", "1");
  hostEl.style.all = "initial";
  hostEl.style.position = "fixed";
  hostEl.style.top = "0";
  hostEl.style.left = "0";
  hostEl.style.width = "0";
  hostEl.style.height = "0";
  hostEl.style.zIndex = "2147483647";
  const shadow = hostEl.attachShadow({ mode: "closed" });

  const styleEl = document.createElement("style");
  styleEl.textContent = `
    :host { all: initial; }
    [hidden] { display: none !important; }
    .coyote-badge {
      position: fixed;
      width: 24px;
      height: 24px;
      border-radius: 6px;
      border: 1px solid rgba(212, 175, 55, 0.45);
      background: #0d1321;
      color: #e6c15a;
      font: 700 12px/1 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.35);
      padding: 0;
      user-select: none;
    }
    .coyote-badge:hover {
      background: #162038;
      border-color: #e6c15a;
    }
    .coyote-popover {
      position: fixed;
      width: 320px;
      max-height: 360px;
      overflow-y: auto;
      border-radius: 12px;
      border: 1px solid rgba(212, 175, 55, 0.32);
      background: #0b101d;
      color: #f1f5f9;
      font: 400 13px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      box-shadow: 0 16px 40px rgba(0, 0, 0, 0.55);
      padding: 10px;
    }
    .coyote-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-bottom: 8px;
      margin-bottom: 8px;
      border-bottom: 1px solid rgba(148, 163, 184, 0.16);
    }
    .coyote-brand {
      font-weight: 600;
      font-size: 12px;
      letter-spacing: 0.04em;
      color: #e6c15a;
    }
    .coyote-close {
      background: transparent;
      border: none;
      color: #94a3b8;
      cursor: pointer;
      font-size: 15px;
      padding: 2px 6px;
    }
    .coyote-error {
      background: rgba(127, 29, 29, 0.42);
      border: 1px solid rgba(248, 113, 113, 0.5);
      border-radius: 8px;
      color: #fecaca;
      font-size: 12px;
      padding: 7px 9px;
      margin: 0 0 8px;
    }
    .coyote-item-btn, .coyote-action-btn {
      width: 100%;
      text-align: left;
      background: rgba(30, 41, 59, 0.55);
      border: 1px solid rgba(148, 163, 184, 0.16);
      border-radius: 8px;
      color: #f8fafc;
      padding: 8px 10px;
      margin-bottom: 6px;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .coyote-item-btn:hover:not(:disabled),
    .coyote-action-btn:hover:not(:disabled),
    .coyote-btn-focused {
      background: rgba(51, 65, 85, 0.85);
      border-color: #e6c15a;
      outline: 1px solid rgba(230, 193, 90, 0.55);
    }
    .coyote-item-btn:disabled, .coyote-action-btn:disabled {
      opacity: 0.55;
      cursor: wait;
    }
    .coyote-item-title { font-weight: 600; font-size: 13px; color: #f8fafc; }
    .coyote-item-sub { font-size: 11px; color: #94a3b8; }
    .coyote-muted { font-size: 12px; color: #94a3b8; padding: 6px 2px; margin: 0; }
    .coyote-save-toast {
      position: fixed;
      top: 16px;
      right: 16px;
      width: 316px;
      border-radius: 12px;
      border: 1px solid rgba(230, 193, 90, 0.42);
      background: #0b101d;
      color: #f8fafc;
      font: 400 13px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
      padding: 12px;
    }
    .coyote-toast-actions {
      display: flex;
      gap: 8px;
      margin-top: 10px;
    }
    .coyote-primary {
      flex: 1;
      background: #d4af37;
      color: #0b101d;
      border: none;
      border-radius: 7px;
      font-weight: 600;
      padding: 7px 10px;
      cursor: pointer;
    }
    .coyote-secondary {
      background: rgba(30, 41, 59, 0.8);
      color: #cbd5e1;
      border: 1px solid rgba(148, 163, 184, 0.24);
      border-radius: 7px;
      padding: 7px 10px;
      cursor: pointer;
    }
  `;
  const badgeBtn = document.createElement("button");
  badgeBtn.type = "button";
  badgeBtn.className = "coyote-badge";
  badgeBtn.title = "Coyote Vault Autofill";
  badgeBtn.textContent = "C";
  badgeBtn.hidden = true;

  const popoverEl = document.createElement("div");
  popoverEl.className = "coyote-popover";
  popoverEl.hidden = true;

  const saveToastEl = document.createElement("div");
  saveToastEl.className = "coyote-save-toast";
  saveToastEl.hidden = true;

  shadow.append(styleEl, badgeBtn, popoverEl, saveToastEl);

  /**
   * Re-mounts `hostEl` onto the current document root if a SPA router (e.g., Turbo Drive or HTMX)
   * swapped `document.body` and detached the overlay container.
   * @returns {void}
   */
  function ensureOverlayMounted() {
    if (!hostEl.isConnected) {
      (document.body || document.documentElement)?.appendChild(hostEl);
    }
  }

  ensureOverlayMounted();

  /**
   * Clamps a viewport coordinate or pixel dimension into a safe finite `i32` range
   * (`[-100_000_000, 100_000_000]`) so extreme CSS transforms never fail Rust `i32` JSON parsing
   * while preserving `BlockedHoneypot` detection (`< -4096`).
   * @param {number} val - Raw numeric coordinate or dimension.
   * @returns {number} Clamped finite integer within `[-100_000_000, 100_000_000]`.
   */
  function clampI32(val) {
    return !Number.isFinite(val)
      ? 0
      : Math.max(-100_000_000, Math.min(100_000_000, Math.round(val)));
  }

  /**
   * Removes all child nodes from an element safely.
   * @param {HTMLElement} el - Target element.
   * @returns {void}
   */
  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  /**
   * Sends a message to the extension background worker using Promise or callback WebExtension APIs.
   * @param {object} payload - Message payload.
   * @returns {Promise<object>} Background response.
   */
  function sendBackgroundMessage(payload) {
    if (globalThis.browser?.runtime?.sendMessage) {
      try {
        return Promise.resolve(globalThis.browser.runtime.sendMessage(payload))
          .then((resp) => resp || {})
          .catch(() => ({}));
      } catch (_err) {
        return Promise.resolve({});
      }
    }
    return new Promise((resolve) => {
      try {
        const maybe = api.runtime.sendMessage(payload, (resp) => {
          void globalThis.chrome?.runtime?.lastError;
          resolve(resp || {});
        });
        if (maybe && typeof maybe.then === "function") {
          maybe.then((resp) => resolve(resp || {})).catch(() => resolve({}));
        }
      } catch (_err) {
        resolve({});
      }
    });
  }

  /**
   * Extracts the underlying `<input>` from an event, traversing open Shadow DOM via `composedPath()`.
   * @param {Event} ev - DOM event.
   * @returns {HTMLInputElement | null} Target `<input>` or `null`.
   */
  function resolveEventInput(ev) {
    const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
    const candidate = path.length > 0 ? path[0] : ev.target;
    return candidate instanceof HTMLInputElement ? candidate : null;
  }

  /**
   * Resolves the currently focused `<input>`, descending into open `shadowRoot.activeElement` chains.
   * @returns {HTMLInputElement | null} Deeply focused `<input>` or `null`.
   */
  function resolveDeepActiveInput() {
    let cursor = document.activeElement;
    let depth = 0;
    while (cursor && cursor.shadowRoot && cursor.shadowRoot.activeElement && depth < MAX_SHADOW_WALK_DEPTH) {
      cursor = cursor.shadowRoot.activeElement;
      depth += 1;
    }
    return cursor instanceof HTMLInputElement ? cursor : null;
  }

  /**
   * Collects non-hidden `<input>` elements across `document` and open Web Component `shadowRoot`
   * trees up to `MAX_SHADOW_WALK_DEPTH`.
   * @param {Document | ShadowRoot} root - Root node to scan.
   * @param {number} depth - Current shadow depth.
   * @param {Array<HTMLInputElement>} out - Collected non-hidden inputs.
   * @param {{ scanned: number }} budget - Shared element scan budget.
   * @returns {void}
   */
  function scanInputsAcrossOpenShadows(root, depth, out, budget) {
    if (!root || depth > MAX_SHADOW_WALK_DEPTH || budget.scanned >= MAX_DOM_SCAN_ELEMENTS) {
      return;
    }
    const elements = root.querySelectorAll("*");
    for (let i = 0; i < elements.length; i += 1) {
      budget.scanned += 1;
      if (budget.scanned > MAX_DOM_SCAN_ELEMENTS) break;
      const el = elements[i];
      if (el === hostEl) continue;
      if (el instanceof HTMLInputElement) {
        const attrType = (el.getAttribute("type") || "").trim().toLowerCase();
        const propType = (el.type || "text").trim().toLowerCase();
        if (!NON_TEXT_INPUT_TYPES.has(attrType) && !NON_TEXT_INPUT_TYPES.has(propType)) {
          out.push(el);
        }
      } else if (el.shadowRoot) {
        scanInputsAcrossOpenShadows(el.shadowRoot, depth + 1, out, budget);
      }
    }
  }

  /**
   * Resolves the parent element or enclosing Shadow DOM host for ancestor visibility traversal.
   * @param {Element} el - Current DOM element.
   * @returns {Element | null} Parent element or ShadowRoot host.
   */
  function nextAncestorOrShadowHost(el) {
    if (el.parentElement) {
      return el.parentElement;
    }
    const rootNode = typeof el.getRootNode === "function" ? el.getRootNode() : null;
    if (rootNode && rootNode instanceof ShadowRoot && rootNode.host instanceof Element) {
      return rootNode.host;
    }
    return null;
  }

  /**
   * Extracts human-readable `<label>` or `aria-labelledby` text associated with `input`.
   * @param {HTMLInputElement} input - Target input element.
   * @returns {string} Normalized label string (`<= 128` chars).
   */
  function extractInputLabelText(input) {
    const parts = [];
    if (input.labels && input.labels.length > 0) {
      for (let i = 0; i < input.labels.length; i += 1) {
        const txt = (input.labels[i].textContent || "").replace(/\s+/g, " ").trim();
        if (txt) parts.push(txt);
      }
    }
    if (parts.length === 0) {
      const labelledBy = (input.getAttribute("aria-labelledby") || "").trim();
      if (labelledBy) {
        const root = typeof input.getRootNode === "function" ? input.getRootNode() : document;
        for (const idTok of labelledBy.split(/\s+/)) {
          if (!idTok) continue;
          const refEl =
            typeof root?.getElementById === "function"
              ? root.getElementById(idTok)
              : document.getElementById(idTok);
          const txt = (refEl?.textContent || "").replace(/\s+/g, " ").trim();
          if (txt) parts.push(txt);
        }
      }
    }
    return parts.join(" ").slice(0, 128);
  }

  /**
   * Walks `input` and every ancestor (crossing open ShadowRoot boundaries) up to
   * `document.documentElement` checking cumulative opacity, `display: none`,
   * `visibility: hidden|collapse`, `[hidden]`, `[inert]`, `[aria-hidden="true"]`, and
   * `overflow !== "visible"` ancestor clipping (`< 24x10 px`), returning viewport-relative coordinates.
   * @param {HTMLInputElement} input - Candidate input element.
   * @returns {{ visible: boolean, opacityMilli: number, widthPx: number, heightPx: number, leftPx: number, topPx: number }} Visibility metrics.
   */
  function inspectInputVisibility(input) {
    if (!input.isConnected) {
      return {
        visible: false,
        opacityMilli: 0,
        widthPx: 0,
        heightPx: 0,
        leftPx: 0,
        topPx: 0,
      };
    }
    const rect = input.getBoundingClientRect();
    let visLeft = rect.left;
    let visTop = rect.top;
    let visRight = rect.right;
    let visBottom = rect.bottom;
    let cumulativeOpacity = 1;
    let visible = rect.width > 0 && rect.height > 0;

    let cursor = input;
    while (cursor && cursor instanceof Element) {
      if (
        cursor.hidden ||
        cursor.hasAttribute("hidden") ||
        cursor.hasAttribute("inert") ||
        cursor.inert === true ||
        cursor.getAttribute("aria-hidden") === "true"
      ) {
        visible = false;
        break;
      }
      const style = window.getComputedStyle(cursor);
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        style.visibility === "collapse"
      ) {
        visible = false;
        break;
      }
      const opParsed = Number.parseFloat(style.opacity || "1");
      if (Number.isFinite(opParsed)) {
        cumulativeOpacity *= Math.max(0, Math.min(1, opParsed));
      }
      if (cursor !== input) {
        const clipsX = style.overflowX && style.overflowX !== "visible";
        const clipsY = style.overflowY && style.overflowY !== "visible";
        const clipsAll = style.overflow && style.overflow !== "visible";
        if (clipsAll || clipsX || clipsY) {
          const ancRect = cursor.getBoundingClientRect();
          if (clipsAll || clipsX) {
            visLeft = Math.max(visLeft, ancRect.left);
            visRight = Math.min(visRight, ancRect.right);
          }
          if (clipsAll || clipsY) {
            visTop = Math.max(visTop, ancRect.top);
            visBottom = Math.min(visBottom, ancRect.bottom);
          }
          if (visRight - visLeft < 24 || visBottom - visTop < 10) {
            visible = false;
            break;
          }
        }
      }
      if (cursor === document.documentElement) {
        break;
      }
      cursor = nextAncestorOrShadowHost(cursor);
    }

    const effectiveWidth = Math.max(0, clampI32(visRight - visLeft));
    const effectiveHeight = Math.max(0, clampI32(visBottom - visTop));
    if (effectiveWidth < 24 || effectiveHeight < 10) {
      visible = false;
    }
    const rawOpacityMilli = cumulativeOpacity * 1000;
    const opacityMilli = !Number.isFinite(rawOpacityMilli)
      ? 0
      : Math.max(0, Math.min(1000, Math.round(rawOpacityMilli)));
    return {
      visible,
      opacityMilli,
      widthPx: effectiveWidth,
      heightPx: effectiveHeight,
      leftPx: clampI32(rect.left),
      topPx: clampI32(rect.top),
    };
  }

  /**
   * Checks whether `input` is a visible, user-editable text control suitable for fill or submit capture.
   * @param {HTMLInputElement} input - Form input element.
   * @returns {boolean} `true` when visually interactive and non-honeypot.
   */
  function isVisuallyInteractiveInput(input) {
    if (!(input instanceof HTMLInputElement) || input.disabled || input.readOnly) {
      return false;
    }
    const attrType = (input.getAttribute("type") || "").trim().toLowerCase();
    const propType = (input.type || "text").trim().toLowerCase();
    if (NON_TEXT_INPUT_TYPES.has(attrType) || NON_TEXT_INPUT_TYPES.has(propType)) {
      return false;
    }
    const metrics = inspectInputVisibility(input);
    return (
      metrics.visible &&
      metrics.opacityMilli >= 50 &&
      metrics.widthPx >= 24 &&
      metrics.heightPx >= 10 &&
      metrics.leftPx + metrics.widthPx > 0 &&
      metrics.leftPx >= -4096 &&
      metrics.topPx >= -4096
    );
  }

  /**
   * Builds a single detached `DomInputDescriptor` for `input` at `index`.
   * @param {HTMLInputElement} input - DOM input element.
   * @param {number} index - Assigned descriptor index.
   * @param {Map<object, string>} groupMap - Form/ShadowRoot group key map.
   * @param {{ nextSeq: number }} seqRef - Group key sequence counter.
   * @returns {object} `DomInputDescriptor` object.
   */
  function buildSingleDescriptor(input, index, groupMap, seqRef) {
    let formKey = null;
    const ownerGroup =
      input.form ||
      (typeof input.getRootNode === "function" && input.getRootNode() instanceof ShadowRoot
        ? input.getRootNode()
        : null);
    if (ownerGroup) {
      if (!groupMap.has(ownerGroup)) {
        groupMap.set(ownerGroup, `form-${seqRef.nextSeq}`);
        seqRef.nextSeq += 1;
      }
      formKey = groupMap.get(ownerGroup);
    }
    const vis = inspectInputVisibility(input);
    const maxLenRaw = input.getAttribute("maxlength");
    const maxParsed = maxLenRaw ? Number.parseInt(maxLenRaw, 10) : NaN;

    return {
      index,
      form_key: formKey,
      input_type: (input.getAttribute("type") || input.type || "text").slice(0, 32),
      autocomplete: (input.getAttribute("autocomplete") || "").slice(0, 64),
      name: (input.getAttribute("name") || "").slice(0, 96),
      id_attr: (input.getAttribute("id") || "").slice(0, 96),
      placeholder: (input.getAttribute("placeholder") || "").slice(0, 128),
      aria_label: (input.getAttribute("aria-label") || "").slice(0, 128),
      label_text: extractInputLabelText(input),
      max_length:
        Number.isFinite(maxParsed) && maxParsed > 0 ? Math.min(maxParsed, 1_000_000) : null,
      visible: vis.visible,
      opacity_milli: vis.opacityMilli,
      width_px: clampI32(vis.widthPx),
      height_px: clampI32(vis.heightPx),
      left_px: clampI32(vis.leftPx),
      top_px: clampI32(vis.topPx),
      readonly_or_disabled: Boolean(input.disabled || input.readOnly),
    };
  }

  /**
   * Extracts detached `DomInputDescriptor` metadata for up to 128 non-hidden `<input>` elements
   * (including open Shadow DOM) alongside an immutable `nodes` snapshot, enforcing a strict
   * `<= 48 KiB` UTF-8 JSON ceiling so CJK pages never overflow the 64 KiB WASM scratch buffer.
   * @param {HTMLInputElement | null} focusedEl - Currently focused input element.
   * @returns {{ nodes: Array<HTMLInputElement>, descriptors: Array<object>, focusedIndex: number | null }} Extracted snapshot.
   */
  function collectInputDescriptors(focusedEl) {
    const discovered = [];
    scanInputsAcrossOpenShadows(document, 0, discovered, { scanned: 0 });

    const candidateNodes = discovered.slice(0, 128);
    if (
      focusedEl instanceof HTMLInputElement &&
      !NON_TEXT_INPUT_TYPES.has((focusedEl.getAttribute("type") || "").trim().toLowerCase()) &&
      !NON_TEXT_INPUT_TYPES.has((focusedEl.type || "text").trim().toLowerCase()) &&
      !candidateNodes.includes(focusedEl)
    ) {
      if (candidateNodes.length >= 128) {
        candidateNodes[127] = focusedEl;
      } else {
        candidateNodes.push(focusedEl);
      }
    }

    const groupMap = new Map();
    const seqRef = { nextSeq: 1 };
    const acceptedNodes = [];
    const descriptors = [];
    let focusedIndex = null;
    let totalUtf8Bytes = 256;

    // Reserve space for `focusedEl` if it sits near the end of a CJK-heavy form.
    const focusedReserveBytes = 1400;

    for (let i = 0; i < candidateNodes.length; i += 1) {
      const node = candidateNodes[i];
      const isFocused = node === focusedEl;
      const nextIndex = descriptors.length;
      const desc = buildSingleDescriptor(node, nextIndex, groupMap, seqRef);
      const itemBytes = utf8Encoder.encode(JSON.stringify(desc)).byteLength + 2;
      const effectiveCap =
        !isFocused && focusedEl && !acceptedNodes.includes(focusedEl)
          ? MAX_DESCRIPTOR_UTF8_BYTES - focusedReserveBytes
          : MAX_DESCRIPTOR_UTF8_BYTES;
      if (totalUtf8Bytes + itemBytes > effectiveCap) {
        continue;
      }
      totalUtf8Bytes += itemBytes;
      acceptedNodes.push(node);
      descriptors.push(desc);
      if (isFocused) {
        focusedIndex = nextIndex;
      }
    }

    return { nodes: acceptedNodes, descriptors, focusedIndex };
  }

  /**
   * Positions the inline `"C"` badge inside the right edge of `input`.
   * @param {HTMLInputElement} input - Verified credential input element.
   * @returns {void}
   */
  function positionBadgeForInput(input) {
    if (!input.isConnected) {
      badgeBtn.hidden = true;
      return;
    }
    const rect = input.getBoundingClientRect();
    if (
      rect.width < 40 ||
      rect.height < 16 ||
      rect.bottom <= 0 ||
      rect.top >= window.innerHeight ||
      rect.right <= 0 ||
      rect.left >= window.innerWidth
    ) {
      badgeBtn.hidden = true;
      return;
    }
    ensureOverlayMounted();
    const top = Math.max(4, Math.round(rect.top + (rect.height - 24) / 2));
    const left = Math.max(4, Math.round(rect.right - 30));
    badgeBtn.style.top = `${top}px`;
    badgeBtn.style.left = `${left}px`;
    badgeBtn.hidden = false;
  }

  /**
   * Positions `popoverEl` anchored to `anchorInput`, automatically flipping above the input when
   * near the bottom of the viewport so candidates and errors are never clipped off-screen.
   * @param {HTMLInputElement} anchorInput - Anchor input element.
   * @returns {void}
   */
  function positionPopoverForInput(anchorInput) {
    if (!anchorInput.isConnected) {
      closePopover();
      return;
    }
    const rect = anchorInput.getBoundingClientRect();
    const measuredHeight = Math.min(360, Math.max(150, popoverEl.offsetHeight || 220));
    const spaceBelow = window.innerHeight - rect.bottom - 10;
    const spaceAbove = rect.top - 10;
    let top;
    if (spaceBelow < measuredHeight && spaceAbove > spaceBelow) {
      top = Math.max(8, Math.round(rect.top - measuredHeight - 6));
    } else {
      top = Math.max(8, Math.min(window.innerHeight - measuredHeight - 8, Math.round(rect.bottom + 6)));
    }
    const left = Math.max(8, Math.min(window.innerWidth - 332, Math.round(rect.left)));
    popoverEl.style.top = `${top}px`;
    popoverEl.style.left = `${left}px`;
  }

  /**
   * Sets an `<input>` value using the native `HTMLInputElement.prototype.value` setter and
   * dispatches `composed: true` `InputEvent` + `change` events so React, Vue, Angular, and Shadow
   * DOM custom elements observe updates cleanly.
   * @param {HTMLInputElement | undefined} input - Target DOM input element.
   * @param {string} value - String value to populate.
   * @returns {boolean} `true` if `input` was visually interactive and populated.
   */
  function setControlledInputValue(input, value) {
    if (!(input instanceof HTMLInputElement) || !isVisuallyInteractiveInput(input)) {
      return false;
    }
    try {
      const protoSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
      input.focus();
      if (!isVisuallyInteractiveInput(input)) {
        return false;
      }
      if (protoSetter) {
        protoSetter.call(input, value);
      } else {
        input.value = value;
      }
    } catch (_err) {
      return false;
    }
    try {
      if (typeof InputEvent === "function") {
        input.dispatchEvent(
          new InputEvent("input", {
            bubbles: true,
            composed: true,
            data: value,
            inputType: "insertReplacementText",
          })
        );
      } else {
        input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      }
      input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    } catch (_err) {
      // Ignore host page event-listener exceptions after value assignment succeeded.
    }
    return true;
  }

  /**
   * Applies a decrypted login credential across the Rust-classified `FormFillPlan`, supporting
   * 6-box split OTP inputs (`plan.totp_indices`) and returning `{ ok, filledCount }`.
   * @param {string} username - Login username or email.
   * @param {string} password - Login password.
   * @param {string | null} totpCode - Optional 6–8 digit TOTP code.
   * @param {string} expectedOrigin - Origin verified before credential release.
   * @returns {Promise<{ ok: boolean, filledCount: number }>} Fill summary.
   */
  async function applyFillToClassifiedPlan(username, password, totpCode, expectedOrigin) {
    if (!expectedOrigin || window.location.origin !== expectedOrigin) {
      return { ok: false, filledCount: 0 };
    }
    const anchor =
      activeAnchorInput instanceof HTMLInputElement && activeAnchorInput.isConnected
        ? activeAnchorInput
        : resolveDeepActiveInput();
    const { nodes, descriptors, focusedIndex } = collectInputDescriptors(anchor);
    const resp = await sendBackgroundMessage({
      type: "classify_page_fields",
      focusedIndex,
      inputs: descriptors,
    });
    if (
      window.location.origin !== expectedOrigin ||
      !resp?.classification?.origin_eligible ||
      resp.classification.canonical_origin !== expectedOrigin
    ) {
      return { ok: false, filledCount: 0 };
    }
    const plan = resp.classification.active_plan;
    if (!plan) {
      return { ok: true, filledCount: 0 };
    }

    let filledCount = 0;
    if (typeof plan.username_index === "number" && username) {
      if (setControlledInputValue(nodes[plan.username_index], username)) {
        filledCount += 1;
      }
    }
    if (typeof plan.current_password_index === "number" && password) {
      if (setControlledInputValue(nodes[plan.current_password_index], password)) {
        filledCount += 1;
      }
    } else if (typeof plan.new_password_index === "number" && password) {
      if (setControlledInputValue(nodes[plan.new_password_index], password)) {
        filledCount += 1;
      }
      if (typeof plan.confirm_password_index === "number") {
        if (setControlledInputValue(nodes[plan.confirm_password_index], password)) {
          filledCount += 1;
        }
      }
    }
    if (totpCode) {
      if (
        Array.isArray(plan.totp_indices) &&
        plan.totp_indices.length === totpCode.length &&
        plan.totp_indices.length > 0
      ) {
        for (let i = 0; i < plan.totp_indices.length; i += 1) {
          if (setControlledInputValue(nodes[plan.totp_indices[i]], totpCode[i])) {
            filledCount += 1;
          }
        }
      } else if (
        typeof plan.totp_index === "number" &&
        (!Array.isArray(plan.totp_indices) || plan.totp_indices.length === 0)
      ) {
        if (setControlledInputValue(nodes[plan.totp_index], totpCode)) {
          filledCount += 1;
        }
      }
    }
    return { ok: true, filledCount };
  }

  /**
   * Populates a newly generated strong password strictly into `new_password_index` (+ optional
   * `confirm_password_index`) first so 3-field Change-Password forms NEVER clobber
   * `current_password_index`, and copies the generated password to the clipboard as a signup safety net.
   * @param {string} generatedPassword - CSPRNG password sampled from Rust core.
   * @param {string} expectedOrigin - Origin verified at popover open time.
   * @returns {Promise<number>} Number of password fields populated.
   */
  async function applyGeneratedPasswordFill(generatedPassword, expectedOrigin) {
    if (!generatedPassword || !expectedOrigin || window.location.origin !== expectedOrigin) {
      return 0;
    }
    try {
      const clip = navigator.clipboard?.writeText?.(generatedPassword);
      if (clip && typeof clip.catch === "function") {
        clip.catch(() => {});
      }
    } catch (_err) {
      // Clipboard write is best-effort alongside direct input population.
    }

    const anchor =
      activeAnchorInput instanceof HTMLInputElement && activeAnchorInput.isConnected
        ? activeAnchorInput
        : resolveDeepActiveInput();
    const { nodes, descriptors, focusedIndex } = collectInputDescriptors(anchor);
    const resp = await sendBackgroundMessage({
      type: "classify_page_fields",
      focusedIndex,
      inputs: descriptors,
    });
    if (
      window.location.origin !== expectedOrigin ||
      !resp?.classification?.origin_eligible ||
      resp.classification.canonical_origin !== expectedOrigin
    ) {
      return 0;
    }
    const plan = resp.classification.active_plan;
    let filledCount = 0;
    if (plan && typeof plan.new_password_index === "number") {
      if (setControlledInputValue(nodes[plan.new_password_index], generatedPassword)) {
        filledCount += 1;
      }
      if (typeof plan.confirm_password_index === "number") {
        if (setControlledInputValue(nodes[plan.confirm_password_index], generatedPassword)) {
          filledCount += 1;
        }
      }
      return filledCount;
    }
    if (plan && typeof plan.current_password_index === "number") {
      if (setControlledInputValue(nodes[plan.current_password_index], generatedPassword)) {
        filledCount += 1;
      }
      return filledCount;
    }
    if (anchor && setControlledInputValue(anchor, generatedPassword)) {
      filledCount += 1;
    }
    return filledCount;
  }

  /**
   * Updates visual keyboard focus highlight across `popoverItems`.
   * @param {number} nextIndex - Selected item index (`-1` clears highlight).
   * @returns {void}
   */
  function setPopoverHighlight(nextIndex) {
    highlightedItemIndex = nextIndex;
    for (let i = 0; i < popoverItems.length; i += 1) {
      const btn = popoverItems[i].button;
      btn.classList.toggle("coyote-btn-focused", i === highlightedItemIndex);
      if (i === highlightedItemIndex && typeof btn.scrollIntoView === "function") {
        btn.scrollIntoView({ block: "nearest" });
      }
    }
  }

  /**
   * Closes and scrubs the inline Coyote popover.
   * @returns {void}
   */
  function closePopover() {
    popoverRenderSeq += 1;
    popoverOpen = false;
    popoverItems = [];
    highlightedItemIndex = -1;
    popoverEl.hidden = true;
    clearChildren(popoverEl);
  }

  /**
   * Opens and populates the closed-Shadow-DOM Coyote autofill popover anchored to `anchorInput`.
   * @param {HTMLInputElement} anchorInput - Focused credential input element.
   * @param {object | null} fieldMeta - Rust `ClassifiedField` metadata for `anchorInput`.
   * @returns {Promise<void>}
   */
  async function openInlinePopover(anchorInput, fieldMeta) {
    const seq = ++popoverRenderSeq;
    const anchorOrigin = window.location.origin;
    ensureOverlayMounted();
    activeAnchorInput = anchorInput;
    popoverOpen = true;
    popoverItems = [];
    highlightedItemIndex = -1;
    clearChildren(popoverEl);
    popoverEl.hidden = false;
    positionPopoverForInput(anchorInput);

    const header = document.createElement("div");
    header.className = "coyote-header";
    const brand = document.createElement("span");
    brand.className = "coyote-brand";
    brand.textContent = "COYOTE VAULT";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "coyote-close";
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (ev) => {
      if (!ev.isTrusted) return;
      closePopover();
    });
    header.append(brand, closeBtn);

    const errorBox = document.createElement("p");
    errorBox.className = "coyote-error";
    errorBox.hidden = true;
    const showPopoverError = (msg) => {
      if (!popoverOpen || seq !== popoverRenderSeq) return;
      if (!msg) {
        errorBox.hidden = true;
        errorBox.textContent = "";
      } else {
        errorBox.textContent = msg;
        errorBox.hidden = false;
        positionPopoverForInput(anchorInput);
      }
    };

    popoverEl.append(header, errorBox);

    const registerPopoverAction = (button, handler) => {
      const idx = popoverItems.length;
      const activate = async (triggerEv) => {
        if (
          !triggerEv?.isTrusted ||
          button.disabled ||
          !popoverOpen ||
          seq !== popoverRenderSeq ||
          window.location.origin !== anchorOrigin
        ) {
          return;
        }
        await handler(triggerEv);
      };
      button.addEventListener("mouseenter", () => setPopoverHighlight(idx));
      button.addEventListener("click", (ev) => {
        activate(ev);
      });
      popoverItems.push({ button, activate });
    };

    const statusResp = await sendBackgroundMessage({ type: "bridge_status" });
    if (!popoverOpen || seq !== popoverRenderSeq || window.location.origin !== anchorOrigin) return;

    if (!statusResp?.daemon_running) {
      const msg = document.createElement("p");
      msg.className = "coyote-muted";
      msg.textContent =
        statusResp?.message || "Open Coyote Vault Desktop (or start coyoted) to autofill.";
      popoverEl.appendChild(msg);
      positionPopoverForInput(anchorInput);
      return;
    }

    if (!statusResp.paired) {
      const msg = document.createElement("p");
      msg.className = "coyote-muted";
      msg.textContent = "Click the Coyote toolbar icon to enter your 4-word pairing code.";
      popoverEl.appendChild(msg);
      positionPopoverForInput(anchorInput);
      return;
    }

    if (statusResp.state !== "unlocked") {
      if (statusResp.biometric_unlock_available) {
        const unlockBtn = document.createElement("button");
        unlockBtn.type = "button";
        unlockBtn.className = "coyote-action-btn";
        const strong = document.createElement("span");
        strong.className = "coyote-item-title";
        strong.textContent = "Unlock with Biometrics";
        const sub = document.createElement("span");
        sub.className = "coyote-item-sub";
        sub.textContent = "Vault is locked · verify Touch ID / Windows Hello";
        unlockBtn.append(strong, sub);
        registerPopoverAction(unlockBtn, async () => {
          showPopoverError("");
          unlockBtn.disabled = true;
          const res = await sendBackgroundMessage({ type: "unlock_biometric" });
          if (!popoverOpen || seq !== popoverRenderSeq || window.location.origin !== anchorOrigin) {
            return;
          }
          unlockBtn.disabled = false;
          if (res?.state === "unlocked") {
            await openInlinePopover(anchorInput, fieldMeta);
          } else {
            showPopoverError(res?.message || "Biometric unlock was cancelled or failed.");
          }
        });
        popoverEl.appendChild(unlockBtn);
        setPopoverHighlight(0);
      } else {
        const msg = document.createElement("p");
        msg.className = "coyote-muted";
        msg.textContent = "Coyote Vault is locked. Unlock in Coyote Desktop to fill.";
        popoverEl.appendChild(msg);
      }
      positionPopoverForInput(anchorInput);
      return;
    }

    const candResp = await sendBackgroundMessage({ type: "list_candidates" });
    if (!popoverOpen || seq !== popoverRenderSeq || window.location.origin !== anchorOrigin) return;
    if (candResp?.status === "error") {
      showPopoverError(candResp.message || "Unable to load matching logins.");
      return;
    }
    const candidates = Array.isArray(candResp?.candidates) ? candResp.candidates : [];

    if (candidates.length === 0) {
      const empty = document.createElement("p");
      empty.className = "coyote-muted";
      empty.textContent = "No saved logins match this website.";
      popoverEl.appendChild(empty);
    } else {
      for (const item of candidates) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "coyote-item-btn";
        const titleEl = document.createElement("span");
        titleEl.className = "coyote-item-title";
        titleEl.textContent = item.title || "Untitled Login";
        const subEl = document.createElement("span");
        subEl.className = "coyote-item-sub";
        subEl.textContent = item.username || item.subtitle || "Saved login";
        btn.append(titleEl, subEl);
        registerPopoverAction(btn, async () => {
          showPopoverError("");
          btn.disabled = true;
          const fillResp = await sendBackgroundMessage({
            type: "fill_credential",
            itemId: item.item_id,
          });
          if (!popoverOpen || seq !== popoverRenderSeq || window.location.origin !== anchorOrigin) {
            if (fillResp?.password) fillResp.password = "";
            return;
          }
          btn.disabled = false;
          if (fillResp?.status === "credential") {
            const applied = await applyFillToClassifiedPlan(
              fillResp.username,
              fillResp.password,
              fillResp.totp_code || null,
              anchorOrigin
            );
            fillResp.password = "";
            if (!popoverOpen || seq !== popoverRenderSeq) return;
            if (applied.filledCount > 0) {
              closePopover();
            } else {
              showPopoverError("No visible login or 2FA fields could be filled here.");
            }
          } else {
            showPopoverError(
              fillResp?.message || "Vault locked or Velocity Guard tripped. Unlock Coyote Vault."
            );
          }
        });
        popoverEl.appendChild(btn);
      }
    }

    if (fieldMeta?.supports_generator) {
      const genBtn = document.createElement("button");
      genBtn.type = "button";
      genBtn.className = "coyote-action-btn";
      const t = document.createElement("span");
      t.className = "coyote-item-title";
      t.textContent = "Generate Strong Password";
      const s = document.createElement("span");
      s.className = "coyote-item-sub";
      s.textContent = "24-char Rust CSPRNG password (copied to clipboard)";
      genBtn.append(t, s);
      registerPopoverAction(genBtn, async () => {
        showPopoverError("");
        genBtn.disabled = true;
        const genResp = await sendBackgroundMessage({
          type: "generate_secret",
          kind: {
            mode: "password",
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
          },
        });
        if (!popoverOpen || seq !== popoverRenderSeq || window.location.origin !== anchorOrigin) {
          if (genResp?.value) genResp.value = "";
          return;
        }
        genBtn.disabled = false;
        if (genResp?.status === "generated_secret" && genResp.value) {
          const count = await applyGeneratedPasswordFill(genResp.value, anchorOrigin);
          genResp.value = "";
          if (!popoverOpen || seq !== popoverRenderSeq) return;
          if (count > 0) {
            closePopover();
          } else {
            showPopoverError("Password copied to clipboard (no editable password box found).");
          }
        } else {
          showPopoverError(genResp?.message || "Unable to generate password.");
        }
      });
      popoverEl.appendChild(genBtn);
    }

    if (fieldMeta?.supports_alias && statusResp.simplelogin_configured) {
      const aliasBtn = document.createElement("button");
      aliasBtn.type = "button";
      aliasBtn.className = "coyote-action-btn";
      const t = document.createElement("span");
      t.className = "coyote-item-title";
      t.textContent = "Create SimpleLogin Email Alias";
      const s = document.createElement("span");
      s.className = "coyote-item-sub";
      const defaultSubText = "Mint and fill a private forwarding alias";
      s.textContent = defaultSubText;
      aliasBtn.append(t, s);
      registerPopoverAction(aliasBtn, async () => {
        showPopoverError("");
        aliasBtn.disabled = true;
        s.textContent = "Minting alias via SimpleLogin…";
        const aliasResp = await sendBackgroundMessage({
          type: "create_alias",
          aliasKind: "word",
        });
        if (!popoverOpen || seq !== popoverRenderSeq || window.location.origin !== anchorOrigin) {
          return;
        }
        if (
          aliasResp?.status === "alias_created" &&
          aliasResp.alias &&
          setControlledInputValue(anchorInput, aliasResp.alias)
        ) {
          closePopover();
          return;
        }
        aliasBtn.disabled = false;
        s.textContent = defaultSubText;
        showPopoverError(aliasResp?.message || "Unable to mint SimpleLogin email alias.");
      });
      popoverEl.appendChild(aliasBtn);
    }

    if (popoverItems.length > 0) {
      setPopoverHighlight(0);
    }
    positionPopoverForInput(anchorInput);
  }

  /**
   * Queries `background.js` for any redirect-staged login submission in this tab and renders the
   * closed-Shadow-DOM `"Save / Update in Coyote Vault?"` toast without transferring the password
   * back into page memory.
   * @returns {Promise<void>}
   */
  async function checkAndRenderPendingSaveLogin() {
    const pending = await sendBackgroundMessage({ type: "pending_save_login" });
    if (!pending?.hasPending) {
      return;
    }

    clearChildren(saveToastEl);
    clearTimeout(pendingSavePromptTimer);

    const heading = document.createElement("div");
    heading.className = "coyote-brand";
    heading.textContent = pending.isUpdate
      ? "UPDATE IN COYOTE VAULT?"
      : "SAVE TO COYOTE VAULT?";

    const detail = document.createElement("p");
    detail.className = "coyote-muted";
    const siteLabel = pending.hostname || window.location.hostname;
    if (pending.isUpdate) {
      detail.textContent = `Update saved password for ${pending.username} on ${siteLabel}?`;
    } else if (pending.username) {
      detail.textContent = `Save login for ${pending.username} on ${siteLabel}?`;
    } else {
      detail.textContent = `Save password for ${siteLabel}?`;
    }

    const errorLine = document.createElement("p");
    errorLine.className = "coyote-error";
    errorLine.hidden = true;

    const actions = document.createElement("div");
    actions.className = "coyote-toast-actions";
    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "coyote-primary";
    saveBtn.textContent = pending.isUpdate ? "Update Login" : "Save Login";
    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "coyote-secondary";
    dismissBtn.textContent = "Not Now";

    const hideToastUi = () => {
      saveToastEl.hidden = true;
      clearChildren(saveToastEl);
      clearTimeout(pendingSavePromptTimer);
    };

    saveBtn.addEventListener("click", async (clickEv) => {
      if (!clickEv.isTrusted || saveBtn.disabled) return;
      saveBtn.disabled = true;
      const res = await sendBackgroundMessage({ type: "confirm_pending_save_login" });
      if (res?.status === "login_saved") {
        hideToastUi();
      } else {
        saveBtn.disabled = false;
        errorLine.textContent = res?.message || "Unable to save login to Coyote Vault.";
        errorLine.hidden = false;
      }
    });

    dismissBtn.addEventListener("click", (clickEv) => {
      if (!clickEv.isTrusted) return;
      hideToastUi();
      sendBackgroundMessage({ type: "dismiss_pending_save_login" });
    });

    actions.append(saveBtn, dismissBtn);
    saveToastEl.append(heading, detail, errorLine, actions);
    ensureOverlayMounted();
    saveToastEl.hidden = false;
    pendingSavePromptTimer = setTimeout(() => {
      hideToastUi();
    }, 30000);
  }

  /**
   * Classifies the page inputs via Rust WASM and attaches the Coyote badge if `focusedEl` is a
   * verified, visible, non-honeypot credential field.
   * @param {HTMLInputElement | null} focusedEl - Currently focused input element.
   * @returns {Promise<void>}
   */
  async function refreshClassificationForFocus(focusedEl) {
    const seq = ++classifySeq;
    if (
      !(focusedEl instanceof HTMLInputElement) ||
      NON_TEXT_INPUT_TYPES.has((focusedEl.getAttribute("type") || "").trim().toLowerCase()) ||
      NON_TEXT_INPUT_TYPES.has((focusedEl.type || "text").trim().toLowerCase())
    ) {
      badgeBtn.hidden = true;
      if (!popoverOpen) {
        activeAnchorInput = null;
      }
      return;
    }
    const { nodes, descriptors, focusedIndex } = collectInputDescriptors(focusedEl);
    if (descriptors.length === 0) {
      latestClassification = null;
      latestClassifiedNodes = [];
      badgeBtn.hidden = true;
      if (!popoverOpen) {
        activeAnchorInput = null;
      }
      return;
    }
    const resp = await sendBackgroundMessage({
      type: "classify_page_fields",
      focusedIndex,
      inputs: descriptors,
    });
    if (seq !== classifySeq) {
      return;
    }
    const classification = resp?.classification || null;
    latestClassification = classification;
    latestClassifiedNodes = classification ? nodes : [];
    if (!classification?.origin_eligible || focusedIndex === null) {
      badgeBtn.hidden = true;
      if (!popoverOpen) {
        activeAnchorInput = null;
      }
      return;
    }
    const matched = classification.fields?.find((f) => f.index === focusedIndex);
    if (
      !matched?.show_badge ||
      !(focusedEl instanceof HTMLInputElement) ||
      nodes[focusedIndex] !== focusedEl
    ) {
      badgeBtn.hidden = true;
      if (!popoverOpen) {
        activeAnchorInput = null;
      }
      return;
    }
    activeAnchorInput = focusedEl;
    positionBadgeForInput(focusedEl);
  }

  /**
   * Classifies the page via Rust WASM for keyboard-shortcut `toggle_inline_popover` and opens the
   * popover strictly on a `show_badge === true` verified credential field.
   * @param {string} expectedOrigin - Browser-verified active tab origin.
   * @returns {Promise<void>}
   */
  async function handleShortcutTogglePopover(expectedOrigin) {
    if (popoverOpen) {
      closePopover();
      return;
    }
    if (!expectedOrigin || window.location.origin !== expectedOrigin) {
      return;
    }
    const seq = ++classifySeq;
    const focusedCandidate = resolveDeepActiveInput();
    const { nodes, descriptors, focusedIndex } = collectInputDescriptors(focusedCandidate);
    if (descriptors.length === 0) {
      return;
    }
    const resp = await sendBackgroundMessage({
      type: "classify_page_fields",
      focusedIndex,
      inputs: descriptors,
    });
    if (seq !== classifySeq || window.location.origin !== expectedOrigin) {
      return;
    }
    const classification = resp?.classification || null;
    latestClassification = classification;
    latestClassifiedNodes = classification ? nodes : [];
    if (!classification?.origin_eligible || !Array.isArray(classification.fields)) {
      return;
    }
    let matchedField =
      focusedIndex !== null
        ? classification.fields.find((f) => f.index === focusedIndex && f.show_badge === true)
        : null;
    if (!matchedField) {
      matchedField = classification.fields.find((f) => f.show_badge === true) || null;
    }
    if (!matchedField) {
      return;
    }
    const targetInput = nodes[matchedField.index];
    if (!(targetInput instanceof HTMLInputElement)) {
      return;
    }
    await openInlinePopover(targetInput, matchedField);
  }

  badgeBtn.addEventListener("click", (ev) => {
    if (!ev.isTrusted || !(activeAnchorInput instanceof HTMLInputElement)) return;
    ev.preventDefault();
    ev.stopPropagation();
    if (popoverOpen) {
      closePopover();
      return;
    }
    const idx = latestClassifiedNodes.indexOf(activeAnchorInput);
    const meta =
      idx >= 0 ? latestClassification?.fields?.find((f) => f.index === idx) || null : null;
    if (!meta?.show_badge) return;
    openInlinePopover(activeAnchorInput, meta);
  });

  document.addEventListener(
    "focusin",
    (ev) => {
      const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
      if (ev.target === hostEl || path.includes(hostEl)) return;
      clearTimeout(classifyDebounceTimer);
      classifySeq += 1;
      const targetInput = resolveEventInput(ev);
      if (!targetInput) {
        if (!popoverOpen) {
          badgeBtn.hidden = true;
          activeAnchorInput = null;
        }
        return;
      }
      classifyDebounceTimer = setTimeout(() => {
        refreshClassificationForFocus(targetInput);
      }, 40);
    },
    true
  );

  document.addEventListener(
    "keydown",
    (ev) => {
      if (!popoverOpen) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        closePopover();
        if (activeAnchorInput instanceof HTMLInputElement && activeAnchorInput.isConnected) {
          activeAnchorInput.focus();
        }
        return;
      }
      if (popoverItems.length === 0) return;
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        ev.stopPropagation();
        const next =
          highlightedItemIndex < 0 ? 0 : (highlightedItemIndex + 1) % popoverItems.length;
        setPopoverHighlight(next);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        ev.stopPropagation();
        const prev =
          highlightedItemIndex <= 0
            ? popoverItems.length - 1
            : (highlightedItemIndex - 1) % popoverItems.length;
        setPopoverHighlight(prev);
      } else if (ev.key === "Enter" && ev.isTrusted && highlightedItemIndex >= 0) {
        const chosen = popoverItems[highlightedItemIndex];
        if (chosen) {
          ev.preventDefault();
          ev.stopPropagation();
          chosen.activate(ev);
        }
      }
    },
    true
  );

  document.addEventListener(
    "mousedown",
    (ev) => {
      const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
      if (ev.target === hostEl || path.includes(hostEl)) return;
      if (popoverOpen) closePopover();
    },
    true
  );

  const syncAnchorOverlayGeometry = () => {
    if (!(activeAnchorInput instanceof HTMLInputElement)) return;
    if (!activeAnchorInput.isConnected || !inspectInputVisibility(activeAnchorInput).visible) {
      activeAnchorInput = null;
      badgeBtn.hidden = true;
      if (popoverOpen) closePopover();
      return;
    }
    if (!badgeBtn.hidden) {
      positionBadgeForInput(activeAnchorInput);
    }
    if (popoverOpen) {
      positionPopoverForInput(activeAnchorInput);
    }
  };

  window.addEventListener(
    "scroll",
    () => {
      if (activeAnchorInput instanceof HTMLInputElement && !badgeBtn.hidden) {
        positionBadgeForInput(activeAnchorInput);
      }
      if (popoverOpen) closePopover();
    },
    { passive: true }
  );

  window.addEventListener("resize", syncAnchorOverlayGeometry, { passive: true });

  const domObserver = new MutationObserver(() => {
    if (!activeAnchorInput || mutationCheckScheduled) return;
    mutationCheckScheduled = true;
    queueMicrotask(() => {
      mutationCheckScheduled = false;
      syncAnchorOverlayGeometry();
    });
  });
  domObserver.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["hidden", "style", "class", "inert"],
  });

  // Stage submitted login forms & Step-1 usernames immediately in volatile background RAM so
  // both SPA transitions and full-page HTTP POST redirects prompt Save/Update reliably.
  document.addEventListener(
    "submit",
    (ev) => {
      if (!ev.isTrusted) return;
      const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
      const formTarget =
        (path.find((node) => node instanceof HTMLFormElement) ||
          (ev.target instanceof HTMLFormElement ? ev.target : null));
      if (!formTarget) return;

      const candidateInputSet = new Set(
        Array.from(formTarget.elements || []).filter((el) => el instanceof HTMLInputElement)
      );
      const shadowInputs = [];
      scanInputsAcrossOpenShadows(formTarget, 0, shadowInputs, { scanned: 0 });
      for (const el of shadowInputs) {
        candidateInputSet.add(el);
      }
      const visibleFormInputs = Array.from(candidateInputSet).filter(isVisuallyInteractiveInput);
      const pwInputs = visibleFormInputs.filter(
        (inp) => inp.type === "password" && inp.value && inp.value.length > 0
      );
      // On 3-field Change-Password forms (`[current, new, confirm]`) or 2-field Signup forms,
      // prefer the new password (`pwInputs[1]` on 3-field, `pwInputs[0]` on 1-or-2-field).
      const chosenPwInput =
        pwInputs.length >= 3 ? pwInputs[1] : pwInputs.length >= 1 ? pwInputs[0] : null;
      const userInput = visibleFormInputs.find(
        (inp) =>
          inp.type !== "password" &&
          (inp.type === "email" || inp.type === "text" || inp.type === "tel") &&
          inp.value &&
          inp.value.trim().length > 0
      );
      const capturedPassword = chosenPwInput ? chosenPwInput.value : "";
      const capturedUsername = userInput ? userInput.value.trim() : "";
      if (!capturedUsername && !capturedPassword) return;

      sendBackgroundMessage({
        type: "stage_submitted_login",
        title: document.title || window.location.hostname,
        username: capturedUsername,
        password: capturedPassword,
      }).then((res) => {
        if (capturedPassword && res?.status === "staged") {
          setTimeout(() => {
            checkAndRenderPendingSaveLogin();
          }, 350);
        }
      });
    },
    true
  );

  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!(!sender?.id || sender.id === api.runtime.id)) {
      return false;
    }
    if (!msg || typeof msg.type !== "string") return false;
    if (msg.type === "coyote_ping") {
      sendResponse({ ok: true, origin: window.location.origin });
      return false;
    }
    if (msg.type === "apply_credential_fill") {
      if (!msg.expectedOrigin || window.location.origin !== msg.expectedOrigin) {
        sendResponse({ ok: false, filledCount: 0 });
        return false;
      }
      applyFillToClassifiedPlan(
        msg.username || "",
        msg.password || "",
        msg.totpCode || null,
        msg.expectedOrigin
      )
        .then((outcome) => sendResponse(outcome))
        .catch(() => sendResponse({ ok: false, filledCount: 0 }));
      return true;
    }
    if (msg.type === "toggle_inline_popover") {
      if (!msg.expectedOrigin || window.location.origin !== msg.expectedOrigin) {
        sendResponse({ ok: false });
        return false;
      }
      handleShortcutTogglePopover(msg.expectedOrigin)
        .then(() => sendResponse({ ok: true }))
        .catch(() => sendResponse({ ok: false }));
      return true;
    }
    return false;
  });

  // Zero-trust WebAuthn passkey prompt bridge (`webauthn_page.js` -> closed Shadow Root -> `background.js`).
  const PASSKEY_REQUEST_ID_RE = /^[0-9a-f]{32}$/;
  const PASSKEY_CLICK_ACTIVATION_DELAY_MS = 350;
  let activePasskeyModal = null;
  let passkeyRequestInFlight = false;
  let activePasskeyRequestId = null;

  /**
   * Resolves the current document origin when non-opaque for strict `postMessage` scoping.
   * @returns {string | null} Exact `window.location.origin`, or `null` for opaque `"null"` origins.
   */
  function getPasskeyWindowOrigin() {
    const origin = window.location?.origin;
    return typeof origin === "string" && origin !== "null" && origin.length > 0
      ? origin
      : null;
  }

  /**
   * Sends a correlation-ID passkey bridge response back to `webauthn_page.js`.
   * @param {string} requestId - Correlation ID from the originating `coyote-webauthn-page` message.
   * @param {object} reply - Structured reply payload (`passthrough`, `ok`, `data`, or `error`).
   * @returns {void}
   */
  function postPasskeyReply(requestId, reply) {
    const targetOrigin = getPasskeyWindowOrigin();
    if (!targetOrigin) return;
    window.postMessage(
      {
        source: "coyote-webauthn-content",
        requestId,
        ...reply,
      },
      targetOrigin
    );
  }

  /**
   * Completes an in-flight passkey ceremony, releasing the synchronous concurrency guard.
   * @param {string} requestId - Correlation ID from the originating `coyote-webauthn-page` message.
   * @param {object} reply - Terminal reply payload.
   * @returns {void}
   */
  function finishPasskeyReply(requestId, reply) {
    if (activePasskeyRequestId !== requestId) {
      return;
    }
    passkeyRequestInFlight = false;
    activePasskeyRequestId = null;
    closePasskeyModal();
    postPasskeyReply(requestId, reply);
  }

  /**
   * Removes any currently displayed closed-Shadow-Root passkey modal.
   * @returns {void}
   */
  function closePasskeyModal() {
    if (activePasskeyModal) {
      activePasskeyModal.remove();
      activePasskeyModal = null;
    }
  }

  /**
   * Renders a closed-Shadow-Root passkey modal built strictly via `createElement` + `textContent`.
   * Enforces a brief click-activation delay to defeat bait-and-switch clickjacking.
   * @param {string} headingText - Modal title text.
   * @param {string} bodyText - Supporting description (RP ID, account label, or error status).
   * @param {Array<{ label: string, primary?: boolean, onTrustedClick: () => void }>} actions - Action buttons.
   * @returns {void}
   */
  function renderPasskeyModal(headingText, bodyText, actions) {
    closePasskeyModal();
    if (!hostEl.isConnected) {
      document.documentElement.appendChild(hostEl);
    }
    const openedAtMs = performance.now();
    const card = document.createElement("div");
    card.setAttribute("role", "dialog");
    card.style.cssText =
      "position:fixed;top:16px;right:16px;width:320px;max-width:calc(100vw - 32px);max-height:calc(100vh - 32px);overflow-y:auto;" +
      "background:#0d1321;color:#f3f4f6;border:1px solid rgba(212,175,55,0.45);" +
      "border-radius:12px;padding:14px 16px;box-shadow:0 16px 40px rgba(0,0,0,0.55);" +
      "font:13px/1.4 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;pointer-events:auto;";
    const title = document.createElement("div");
    title.textContent = headingText;
    title.style.cssText = "font-weight:600;font-size:14px;color:#e6c15a;margin-bottom:6px;";
    const body = document.createElement("div");
    body.textContent = bodyText;
    body.style.cssText = "color:#cbd5e1;font-size:12px;margin-bottom:12px;word-break:break-word;";
    const btnRow = document.createElement("div");
    btnRow.style.cssText = "display:flex;flex-direction:column;gap:6px;";
    for (const action of actions) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = action.label;
      btn.style.cssText = action.primary
        ? "width:100%;padding:8px 10px;border-radius:8px;border:0;background:#e6c15a;color:#0d1321;font-weight:600;cursor:pointer;text-align:left;"
        : "width:100%;padding:7px 10px;border-radius:8px;border:1px solid rgba(148,163,184,0.35);background:transparent;color:#e2e8f0;font-weight:500;cursor:pointer;text-align:left;";
      btn.addEventListener("click", (ev) => {
        if (!ev.isTrusted) return;
        if (performance.now() - openedAtMs < PASSKEY_CLICK_ACTIVATION_DELAY_MS) return;
        action.onTrustedClick();
      });
      btnRow.appendChild(btn);
    }
    card.appendChild(title);
    card.appendChild(body);
    card.appendChild(btnRow);
    shadow.appendChild(card);
    activePasskeyModal = card;
  }

  window.addEventListener("message", (event) => {
    const expectedOrigin = getPasskeyWindowOrigin();
    if (
      !expectedOrigin ||
      event.source !== window ||
      event.origin !== expectedOrigin ||
      !event.data ||
      event.data.source !== "coyote-webauthn-page"
    ) {
      return;
    }
    const { requestId, action, payload } = event.data;
    if (
      typeof requestId !== "string" ||
      !PASSKEY_REQUEST_ID_RE.test(requestId) ||
      !payload ||
      typeof payload !== "object"
    ) {
      return;
    }
    if (action === "cancel") {
      if (activePasskeyRequestId === requestId) {
        passkeyRequestInFlight = false;
        activePasskeyRequestId = null;
        closePasskeyModal();
      }
      return;
    }
    if (activePasskeyModal || passkeyRequestInFlight) {
      postPasskeyReply(requestId, {
        ok: false,
        message: "Another passkey request is already active.",
      });
      return;
    }
    const isUnpairedOrMissing = (res) =>
      res?.status === "error" &&
      (res.code === "not_paired" ||
        res.code === "unpaired" ||
        res.code === "daemon_offline" ||
        res.code === "native_host_missing" ||
        res.code === "native_messaging_unavailable" ||
        res.code === "pairing_revoked");

    const safeStr = (val, maxLen = 256) =>
      typeof val === "string"
        ? val.replace(/[\u0000-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "").slice(0, maxLen)
        : "";
    const safeStrArray = (val) =>
      Array.isArray(val) ? val.filter((x) => typeof x === "string") : [];

    if (action === "get") {
      const rpId = safeStr(payload.rpId, 253);
      const allowCredentialIds = safeStrArray(payload.allowCredentialIds);
      const challengeB64Url = safeStr(payload.challengeB64Url, 256);
      passkeyRequestInFlight = true;
      activePasskeyRequestId = requestId;
      sendBackgroundMessage({
        type: "passkey_list_candidates",
        rpId,
        allowCredentialIds,
      }).then((res) => {
        if (activePasskeyRequestId !== requestId) return;
        if (!res || isUnpairedOrMissing(res)) {
          finishPasskeyReply(requestId, { passthrough: true });
          return;
        }
        if (res.status === "error") {
          if (res.code === "invalid_input" || res.code === "ineligible_tab") {
            finishPasskeyReply(requestId, {
              ok: false,
              domErrorName: "SecurityError",
              message: res.message || "The Relying Party ID is invalid for this origin.",
            });
            return;
          }
          renderPasskeyModal(
            "Coyote Vault Passkey",
            res.message || "Unlock Coyote Vault to use saved passkeys.",
            [
              {
                label: "Use Browser / Security Key",
                onTrustedClick: () => finishPasskeyReply(requestId, { passthrough: true }),
              },
              {
                label: "Cancel",
                onTrustedClick: () =>
                  finishPasskeyReply(requestId, {
                    ok: false,
                    message: "Passkey request cancelled.",
                  }),
              },
            ]
          );
          return;
        }
        const candidates = Array.isArray(res.candidates) ? res.candidates : [];
        if (candidates.length === 0) {
          finishPasskeyReply(requestId, { passthrough: true });
          return;
        }
        const actions = candidates.slice(0, 6).map((cand, idx) => ({
          label: `${cand.title || cand.rp_id} — ${cand.user_name || cand.username || "Passkey"}`,
          primary: idx === 0,
          onTrustedClick: () => {
            closePasskeyModal();
            sendBackgroundMessage({
              type: "passkey_get_assertion",
              itemId: cand.item_id,
              rpId: res.rp_id || rpId,
              challengeB64Url,
            }).then((signRes) => {
              if (signRes?.status === "passkey_assertion") {
                finishPasskeyReply(requestId, { ok: true, data: signRes });
              } else {
                finishPasskeyReply(requestId, {
                  ok: false,
                  message: signRes?.message || "Passkey assertion failed.",
                });
              }
            }).catch(() => {
              finishPasskeyReply(requestId, {
                ok: false,
                message: "Passkey assertion failed.",
              });
            });
          },
        }));
        actions.push({
          label: "Use Browser / Security Key",
          onTrustedClick: () => finishPasskeyReply(requestId, { passthrough: true }),
        });
        actions.push({
          label: "Cancel",
          onTrustedClick: () =>
            finishPasskeyReply(requestId, {
              ok: false,
              message: "Passkey sign-in cancelled.",
            }),
        });
        renderPasskeyModal(
          "Sign in with Coyote Passkey",
          `Choose a passkey for ${res.rp_id || window.location.hostname} (${expectedOrigin}):`,
          actions
        );
      }).catch(() => {
        finishPasskeyReply(requestId, { passthrough: true });
      });
    } else if (action === "create") {
      const rpId = safeStr(payload.rpId, 253);
      const rpName = safeStr(payload.rpName, 256);
      const userHandleB64Url = safeStr(payload.userHandleB64Url, 128);
      const userName = safeStr(payload.userName, 256);
      const userDisplayName = safeStr(payload.userDisplayName, 256);
      const challengeB64Url = safeStr(payload.challengeB64Url, 256);
      const algorithm = payload.algorithm === "eddsa" ? "eddsa" : "es256";
      const excludeCredentialIds = safeStrArray(payload.excludeCredentialIds);
      passkeyRequestInFlight = true;
      activePasskeyRequestId = requestId;
      sendBackgroundMessage({
        type: "passkey_list_candidates",
        rpId,
        allowCredentialIds: [],
      }).then((probe) => {
        if (activePasskeyRequestId !== requestId) return;
        if (!probe || isUnpairedOrMissing(probe)) {
          finishPasskeyReply(requestId, { passthrough: true });
          return;
        }
        if (probe.status === "error") {
          if (probe.code === "invalid_input" || probe.code === "ineligible_tab") {
            finishPasskeyReply(requestId, {
              ok: false,
              domErrorName: "SecurityError",
              message: probe.message || "The Relying Party ID is invalid for this origin.",
            });
            return;
          }
          renderPasskeyModal(
            "Coyote Vault Passkey",
            probe.message || "Unlock Coyote Vault to save this passkey.",
            [
              {
                label: "Use Browser / Security Key",
                onTrustedClick: () => finishPasskeyReply(requestId, { passthrough: true }),
              },
              {
                label: "Cancel",
                onTrustedClick: () =>
                  finishPasskeyReply(requestId, {
                    ok: false,
                    message: "Passkey creation cancelled.",
                  }),
              },
            ]
          );
          return;
        }
        const verifiedRp = probe.rp_id || window.location.hostname;
        const account = userName.slice(0, 128) || "account";
        renderPasskeyModal(
          "Save Passkey in Coyote Vault?",
          `Create a synced ${algorithm === "eddsa" ? "EdDSA" : "ES256"} passkey for ${verifiedRp} (${expectedOrigin}) — ${account}.`,
          [
            {
              label: "Save Passkey",
              primary: true,
              onTrustedClick: () => {
                closePasskeyModal();
                sendBackgroundMessage({
                  type: "passkey_create",
                  rpId: verifiedRp,
                  rpName,
                  userHandleB64Url,
                  userName,
                  userDisplayName,
                  challengeB64Url,
                  algorithm,
                  excludeCredentialIds,
                }).then((createRes) => {
                  if (createRes?.status === "passkey_created") {
                    finishPasskeyReply(requestId, { ok: true, data: createRes });
                  } else {
                    const msg = String(createRes?.message || "Passkey creation failed.");
                    finishPasskeyReply(requestId, {
                      ok: false,
                      message: msg,
                      domErrorName: msg.toLowerCase().includes("already exists")
                        ? "InvalidStateError"
                        : "NotAllowedError",
                    });
                  }
                }).catch(() => {
                  finishPasskeyReply(requestId, {
                    ok: false,
                    message: "Passkey creation failed.",
                  });
                });
              },
            },
            {
              label: "Use Browser / Security Key",
              onTrustedClick: () => finishPasskeyReply(requestId, { passthrough: true }),
            },
            {
              label: "Cancel",
              onTrustedClick: () =>
                finishPasskeyReply(requestId, {
                  ok: false,
                  message: "Passkey creation cancelled.",
                }),
            },
          ]
        );
      }).catch(() => {
        finishPasskeyReply(requestId, { passthrough: true });
      });
    }
  });

  // Check whether an HTTP POST form submission just landed on this page with a staged credential.
  checkAndRenderPendingSaveLogin();
})();
