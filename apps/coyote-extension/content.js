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
 * - Walks ancestors up to `document.documentElement` to compute cumulative opacity, hidden/inert
 *   states, and overflow clipping before passing descriptors to Rust WASM (`vault-browser-wasm`).
 */

(() => {
  const api = globalThis.browser || globalThis.chrome;
  if (
    window.top !== window ||
    !api?.runtime?.sendMessage ||
    !(document.documentElement instanceof HTMLElement)
  ) {
    return;
  }

  let trackedInputs = [];
  let latestClassification = null;
  let activeAnchorInput = null;
  let popoverOpen = false;
  let classifyDebounceTimer = null;
  let pendingSavePromptTimer = null;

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
    .coyote-item-btn:hover, .coyote-action-btn:hover {
      background: rgba(51, 65, 85, 0.78);
      border-color: rgba(230, 193, 90, 0.45);
    }
    .coyote-item-title { font-weight: 600; font-size: 13px; color: #f8fafc; }
    .coyote-item-sub { font-size: 11px; color: #94a3b8; }
    .coyote-muted { font-size: 12px; color: #94a3b8; padding: 6px 2px; }
    .coyote-save-toast {
      position: fixed;
      top: 16px;
      right: 16px;
      width: 310px;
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
  (document.body || document.documentElement).appendChild(hostEl);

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
   * Walks `input` and every ancestor up to `document.documentElement` checking cumulative opacity,
   * `display: none`, `visibility: hidden|collapse`, `[hidden]`, `[inert]`, `[aria-hidden="true"]`,
   * and `overflow !== "visible"` ancestor clipping (`< 24x10 px`).
   * @param {HTMLInputElement} input - Candidate input element.
   * @returns {{ visible: boolean, opacityMilli: number, widthPx: number, heightPx: number, leftPx: number, topPx: number }} Visibility metrics.
   */
  function inspectInputVisibility(input) {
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
      cursor = cursor.parentElement;
    }

    const effectiveWidth = Math.max(0, Math.round(visRight - visLeft));
    const effectiveHeight = Math.max(0, Math.round(visBottom - visTop));
    if (effectiveWidth < 24 || effectiveHeight < 10) {
      visible = false;
    }
    const opacityMilli = Math.max(0, Math.min(1000, Math.round(cumulativeOpacity * 1000)));
    return {
      visible,
      opacityMilli,
      widthPx: effectiveWidth,
      heightPx: effectiveHeight,
      leftPx: Math.round(rect.left + window.scrollX),
      topPx: Math.round(rect.top + window.scrollY),
    };
  }

  /**
   * Checks whether `input` is a visible, user-editable control suitable for submit-time save capture.
   * @param {HTMLInputElement} input - Form input element.
   * @returns {boolean} `true` when visually interactive and non-honeypot.
   */
  function isVisuallyInteractiveInput(input) {
    if (!(input instanceof HTMLInputElement) || input.disabled || input.readOnly) {
      return false;
    }
    const rawType = (input.getAttribute("type") || input.type || "text").trim().toLowerCase();
    if (rawType === "hidden") {
      return false;
    }
    const metrics = inspectInputVisibility(input);
    return (
      metrics.visible &&
      metrics.opacityMilli >= 50 &&
      metrics.widthPx >= 24 &&
      metrics.heightPx >= 10 &&
      metrics.leftPx + metrics.widthPx > 0 &&
      metrics.topPx + metrics.heightPx > 0
    );
  }

  /**
   * Extracts detached `DomInputDescriptor` metadata for up to 128 non-hidden `<input>` elements,
   * excluding `input[type="hidden"]` before slicing and preserving `focusedEl`.
   * @param {HTMLInputElement | null} focusedEl - Currently focused input element.
   * @returns {{ descriptors: Array<object>, focusedIndex: number | null }} Extracted descriptors.
   */
  function collectInputDescriptors(focusedEl) {
    const nonHiddenNodes = Array.from(document.querySelectorAll("input")).filter((inp) => {
      const rawType = (inp.getAttribute("type") || inp.type || "text").trim().toLowerCase();
      return rawType !== "hidden";
    });
    const rawNodes = nonHiddenNodes.slice(0, 128);
    if (
      focusedEl instanceof HTMLInputElement &&
      (focusedEl.getAttribute("type") || focusedEl.type || "text").trim().toLowerCase() !==
        "hidden" &&
      !rawNodes.includes(focusedEl)
    ) {
      if (rawNodes.length >= 128) {
        rawNodes[127] = focusedEl;
      } else {
        rawNodes.push(focusedEl);
      }
    }

    trackedInputs = rawNodes;
    const formMap = new Map();
    let nextFormSeq = 1;
    let focusedIndex = null;

    const descriptors = rawNodes.map((input, index) => {
      if (input === focusedEl) {
        focusedIndex = index;
      }
      let formKey = null;
      if (input.form) {
        if (!formMap.has(input.form)) {
          formMap.set(input.form, `form-${nextFormSeq}`);
          nextFormSeq += 1;
        }
        formKey = formMap.get(input.form);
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
        max_length: Number.isFinite(maxParsed) && maxParsed > 0 ? maxParsed : null,
        visible: vis.visible,
        opacity_milli: vis.opacityMilli,
        width_px: vis.widthPx,
        height_px: vis.heightPx,
        left_px: vis.leftPx,
        top_px: vis.topPx,
        readonly_or_disabled: Boolean(input.disabled || input.readOnly),
      };
    });

    return { descriptors, focusedIndex };
  }

  /**
   * Positions the inline `"C"` badge inside the right edge of `input`.
   * @param {HTMLInputElement} input - Verified credential input element.
   * @returns {void}
   */
  function positionBadgeForInput(input) {
    const rect = input.getBoundingClientRect();
    if (rect.width < 40 || rect.height < 16) {
      badgeBtn.hidden = true;
      return;
    }
    const top = Math.max(4, Math.round(rect.top + (rect.height - 24) / 2));
    const left = Math.max(4, Math.round(rect.right - 30));
    badgeBtn.style.top = `${top}px`;
    badgeBtn.style.left = `${left}px`;
    badgeBtn.hidden = false;
  }

  /**
   * Sets an `<input>` value using the native `HTMLInputElement.prototype.value` setter so React,
   * Vue, and Angular controlled inputs observe `input` and `change` events cleanly.
   * @param {HTMLInputElement | undefined} input - Target DOM input element.
   * @param {string} value - String value to populate.
   * @returns {void}
   */
  function setControlledInputValue(input, value) {
    if (!(input instanceof HTMLInputElement)) return;
    const protoSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    input.focus();
    if (protoSetter) {
      protoSetter.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  /**
   * Applies a decrypted login credential across the Rust-classified `FormFillPlan`, re-verifying
   * `window.location.origin === expectedOrigin` after async WASM classification completes.
   * @param {string} username - Login username or email.
   * @param {string} password - Login password.
   * @param {string | null} totpCode - Optional 6-digit TOTP code.
   * @param {string} expectedOrigin - Origin verified before credential release.
   * @returns {Promise<void>}
   */
  async function applyFillToClassifiedPlan(username, password, totpCode, expectedOrigin) {
    if (!expectedOrigin || window.location.origin !== expectedOrigin) {
      return;
    }
    const anchor = activeAnchorInput instanceof HTMLInputElement ? activeAnchorInput : null;
    const { descriptors, focusedIndex } = collectInputDescriptors(anchor);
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
      return;
    }
    const plan = resp.classification.active_plan;
    if (!plan) return;
    if (typeof plan.username_index === "number" && username) {
      setControlledInputValue(trackedInputs[plan.username_index], username);
    }
    if (typeof plan.current_password_index === "number" && password) {
      setControlledInputValue(trackedInputs[plan.current_password_index], password);
    } else if (typeof plan.new_password_index === "number" && password) {
      setControlledInputValue(trackedInputs[plan.new_password_index], password);
      if (typeof plan.confirm_password_index === "number") {
        setControlledInputValue(trackedInputs[plan.confirm_password_index], password);
      }
    }
    if (typeof plan.totp_index === "number" && totpCode) {
      setControlledInputValue(trackedInputs[plan.totp_index], totpCode);
    }
  }

  /**
   * Closes and scrubs the inline Coyote popover.
   * @returns {void}
   */
  function closePopover() {
    popoverOpen = false;
    popoverEl.hidden = true;
    clearChildren(popoverEl);
  }

  /**
   * Opens and populates the closed-Shadow-DOM Coyote autofill popover below `anchorInput`.
   * @param {HTMLInputElement} anchorInput - Focused credential input element.
   * @param {object | null} fieldMeta - Rust `ClassifiedField` metadata for `anchorInput`.
   * @returns {Promise<void>}
   */
  async function openInlinePopover(anchorInput, fieldMeta) {
    const anchorOrigin = window.location.origin;
    activeAnchorInput = anchorInput;
    popoverOpen = true;
    clearChildren(popoverEl);

    const rect = anchorInput.getBoundingClientRect();
    popoverEl.style.top = `${Math.min(window.innerHeight - 220, Math.round(rect.bottom + 6))}px`;
    popoverEl.style.left = `${Math.max(8, Math.min(window.innerWidth - 332, Math.round(rect.left)))}px`;
    popoverEl.hidden = false;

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
    popoverEl.appendChild(header);

    const statusResp = await sendBackgroundMessage({ type: "bridge_status" });
    if (!popoverOpen || window.location.origin !== anchorOrigin) return;

    if (!statusResp?.daemon_running) {
      const msg = document.createElement("p");
      msg.className = "coyote-muted";
      msg.textContent = "Open Coyote Vault Desktop (or start coyoted) to autofill.";
      popoverEl.appendChild(msg);
      return;
    }

    if (!statusResp.paired) {
      const msg = document.createElement("p");
      msg.className = "coyote-muted";
      msg.textContent = "Click the Coyote toolbar icon to enter your 4-word pairing code.";
      popoverEl.appendChild(msg);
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
        sub.textContent = "Vault is locked · tap to verify Touch ID / Windows Hello";
        unlockBtn.append(strong, sub);
        unlockBtn.addEventListener("click", async (ev) => {
          if (!ev.isTrusted || window.location.origin !== anchorOrigin) return;
          const res = await sendBackgroundMessage({ type: "unlock_biometric" });
          if (res?.state === "unlocked" && window.location.origin === anchorOrigin) {
            await openInlinePopover(anchorInput, fieldMeta);
          }
        });
        popoverEl.appendChild(unlockBtn);
      } else {
        const msg = document.createElement("p");
        msg.className = "coyote-muted";
        msg.textContent = "Coyote Vault is locked. Unlock in Coyote Desktop to fill.";
        popoverEl.appendChild(msg);
      }
      return;
    }

    const candResp = await sendBackgroundMessage({ type: "list_candidates" });
    if (!popoverOpen || window.location.origin !== anchorOrigin) return;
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
        btn.addEventListener("click", async (ev) => {
          if (!ev.isTrusted || window.location.origin !== anchorOrigin) return;
          const fillResp = await sendBackgroundMessage({
            type: "fill_credential",
            itemId: item.item_id,
          });
          if (fillResp?.status === "credential") {
            await applyFillToClassifiedPlan(
              fillResp.username,
              fillResp.password,
              fillResp.totp_code || null,
              anchorOrigin
            );
            closePopover();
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
      s.textContent = "24-character CSPRNG password from Rust core";
      genBtn.append(t, s);
      genBtn.addEventListener("click", async (ev) => {
        if (!ev.isTrusted || window.location.origin !== anchorOrigin) return;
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
        if (genResp?.status === "generated_secret" && genResp.value) {
          await applyFillToClassifiedPlan("", genResp.value, null, anchorOrigin);
          closePopover();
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
      s.textContent = "Mint and fill a private forwarding alias";
      aliasBtn.append(t, s);
      aliasBtn.addEventListener("click", async (ev) => {
        if (!ev.isTrusted || window.location.origin !== anchorOrigin) return;
        const aliasResp = await sendBackgroundMessage({
          type: "create_alias",
          aliasKind: "word",
        });
        if (
          aliasResp?.status === "alias_created" &&
          aliasResp.alias &&
          window.location.origin === anchorOrigin &&
          isVisuallyInteractiveInput(anchorInput)
        ) {
          setControlledInputValue(anchorInput, aliasResp.alias);
          closePopover();
        }
      });
      popoverEl.appendChild(aliasBtn);
    }
  }

  /**
   * Classifies the page inputs via Rust WASM and attaches the Coyote badge if `focusedEl` is a
   * verified, visible, non-honeypot credential field.
   * @param {HTMLInputElement | null} focusedEl - Currently focused input element.
   * @returns {Promise<void>}
   */
  async function refreshClassificationForFocus(focusedEl) {
    const { descriptors, focusedIndex } = collectInputDescriptors(focusedEl);
    if (descriptors.length === 0) {
      badgeBtn.hidden = true;
      return;
    }
    const resp = await sendBackgroundMessage({
      type: "classify_page_fields",
      focusedIndex,
      inputs: descriptors,
    });
    latestClassification = resp?.classification || null;
    if (!latestClassification?.origin_eligible || focusedIndex === null) {
      badgeBtn.hidden = true;
      return;
    }
    const matched = latestClassification.fields?.find((f) => f.index === focusedIndex);
    if (!matched?.show_badge || !(focusedEl instanceof HTMLInputElement)) {
      badgeBtn.hidden = true;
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
    const focusedCandidate =
      document.activeElement instanceof HTMLInputElement ? document.activeElement : null;
    const { descriptors, focusedIndex } = collectInputDescriptors(focusedCandidate);
    if (descriptors.length === 0) {
      return;
    }
    const resp = await sendBackgroundMessage({
      type: "classify_page_fields",
      focusedIndex,
      inputs: descriptors,
    });
    if (window.location.origin !== expectedOrigin) {
      return;
    }
    const classification = resp?.classification || null;
    latestClassification = classification;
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
    const targetInput = trackedInputs[matchedField.index];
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
    const idx = trackedInputs.indexOf(activeAnchorInput);
    const meta = latestClassification?.fields?.find((f) => f.index === idx) || null;
    if (!meta?.show_badge) return;
    openInlinePopover(activeAnchorInput, meta);
  });

  document.addEventListener(
    "focusin",
    (ev) => {
      if (!(ev.target instanceof HTMLInputElement)) return;
      clearTimeout(classifyDebounceTimer);
      classifyDebounceTimer = setTimeout(() => {
        refreshClassificationForFocus(ev.target);
      }, 40);
    },
    true
  );

  document.addEventListener(
    "mousedown",
    (ev) => {
      if (ev.target === hostEl) return;
      if (popoverOpen) closePopover();
    },
    true
  );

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

  // Offer an unobtrusive Save-to-Coyote prompt after form submission with visible username + password.
  document.addEventListener(
    "submit",
    async (ev) => {
      if (!ev.isTrusted || !(ev.target instanceof HTMLFormElement)) return;
      const submitOrigin = window.location.origin;
      const visibleFormInputs = Array.from(ev.target.querySelectorAll("input")).filter(
        isVisuallyInteractiveInput
      );
      const pwInput = visibleFormInputs.find(
        (inp) => inp.type === "password" && inp.value && inp.value.length > 0
      );
      if (!pwInput) return;
      const userInput = visibleFormInputs.find(
        (inp) =>
          inp !== pwInput &&
          (inp.type === "email" || inp.type === "text" || inp.type === "tel") &&
          inp.value &&
          inp.value.trim().length > 0
      );
      let capturedPassword = pwInput.value;
      const capturedUsername = userInput ? userInput.value.trim() : "";
      if (!capturedUsername && !capturedPassword) return;

      const statusResp = await sendBackgroundMessage({ type: "bridge_status" });
      if (
        !statusResp?.paired ||
        statusResp.state !== "unlocked" ||
        window.location.origin !== submitOrigin
      ) {
        capturedPassword = "";
        return;
      }

      clearChildren(saveToastEl);
      clearTimeout(pendingSavePromptTimer);

      const heading = document.createElement("div");
      heading.className = "coyote-brand";
      heading.textContent = "SAVE TO COYOTE VAULT?";
      const detail = document.createElement("p");
      detail.className = "coyote-muted";
      detail.textContent = capturedUsername
        ? `Save login for ${capturedUsername} on ${window.location.hostname}?`
        : `Save password for ${window.location.hostname}?`;

      const actions = document.createElement("div");
      actions.className = "coyote-toast-actions";
      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.className = "coyote-primary";
      saveBtn.textContent = "Save Login";
      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "coyote-secondary";
      dismissBtn.textContent = "Not Now";

      const hideAndScrubToast = () => {
        capturedPassword = "";
        saveToastEl.hidden = true;
        clearChildren(saveToastEl);
        clearTimeout(pendingSavePromptTimer);
      };

      saveBtn.addEventListener("click", async (clickEv) => {
        if (!clickEv.isTrusted || !capturedPassword || window.location.origin !== submitOrigin) {
          hideAndScrubToast();
          return;
        }
        const pwToSend = capturedPassword;
        hideAndScrubToast();
        await sendBackgroundMessage({
          type: "save_login",
          title: document.title || window.location.hostname,
          username: capturedUsername,
          password: pwToSend,
        });
      });
      dismissBtn.addEventListener("click", (clickEv) => {
        if (!clickEv.isTrusted) return;
        hideAndScrubToast();
      });

      actions.append(saveBtn, dismissBtn);
      saveToastEl.append(heading, detail, actions);
      saveToastEl.hidden = false;
      pendingSavePromptTimer = setTimeout(hideAndScrubToast, 25000);
    },
    true
  );

  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!(!sender?.id || sender.id === api.runtime.id)) {
      return false;
    }
    if (!msg || typeof msg.type !== "string") return false;
    if (msg.type === "apply_credential_fill") {
      if (!msg.expectedOrigin || window.location.origin !== msg.expectedOrigin) {
        sendResponse({ ok: false });
        return false;
      }
      applyFillToClassifiedPlan(
        msg.username || "",
        msg.password || "",
        msg.totpCode || null,
        msg.expectedOrigin
      ).then(() => sendResponse({ ok: true }));
      return true;
    }
    if (msg.type === "toggle_inline_popover") {
      if (!msg.expectedOrigin || window.location.origin !== msg.expectedOrigin) {
        return false;
      }
      handleShortcutTogglePopover(msg.expectedOrigin).then(() => sendResponse({ ok: true }));
      return true;
    }
    return false;
  });
})();
