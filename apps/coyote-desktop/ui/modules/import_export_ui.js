// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * File Purpose: Stateless 1Password (.1pux), KeePass (.kdbx), CSV, and FIDO Alliance CXF import/export preview and execution helpers for Coyote Desktop.
 *
 * Stateless ES module: never caches `window`, `document`, or DOM nodes at module
 * evaluation time so auxiliary-window boots (`?aux_mini_boot=1`) remain isolated.
 */

/**
 * Returns the canonical file extension (`"kdbx"`, `"1pux"`, `"csv"`, `"coyote-cxf"`, or `"cxf"`)
 * for the selected vault export UI format option.
 * @param {string} format - Selected `#export-format` value.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} File extension without leading dot.
 */
export function exportExtensionForFormat(ctx, format) {
  if (format === "1pux") return "1pux";
  if (format === "csv") return "csv";
  if (format === "cxf_encrypted") return "coyote-cxf";
  if (format === "cxf_json") return "cxf";
  return "kdbx";
}

/**
 * Maps the UI export format value (`"kdbx"`, `"1pux"`, `"csv"`, `"cxf_encrypted"`, `"cxf_json"`)
 * to the daemon `ExportFormat` enum variant.
 * @param {string} format - Selected `#export-format` value.
 * @param {object} ctx - Per-window controller context.
 * @returns {string} Daemon IPC `format` identifier.
 */
export function exportApiFormat(ctx, format) {
  if (format === "1pux") return "one_pux";
  if (format === "csv") return "csv";
  if (format === "cxf_encrypted") return "cxf_encrypted";
  if (format === "cxf_json") return "cxf_json";
  return "kdbx";
}

/**
 * Counts encrypted vault files that will be omitted when exporting to a flat `.csv` credential
 * table (respecting whether trashed records are included).
 * @param {boolean} includeTrashed - Whether `#export-include-trashed` is checked.
 * @param {object} ctx - Per-window controller context.
 * @returns {{files: number}} Count of encrypted files omitted by CSV export.
 */
export function csvUnsupportedCounts(ctx, includeTrashed) {
  const files = ctx.s.allVaultFiles.filter((file) => includeTrashed || file.trashed_at_unix == null).length;
  return { files };
}

/**
 * Updates `#export-csv-omission-box` and its mandatory acknowledgment checkbox label when `.csv`
 * export is selected, disclosing omitted encrypted file counts and spreadsheet formula-prefix safety.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Toggles and populates CSV omission warnings in `#export-vault-modal`.
 */
export function syncExportCsvOmissionNotice(ctx) {
  const isCsv = ctx.byId("export-format").value === "csv";
  const box = ctx.byId("export-csv-omission-box");
  if (!isCsv) {
    box.hidden = true;
    ctx.byId("export-csv-omission-row").hidden = true;
    ctx.byId("export-csv-omission-ack").checked = false;
    return;
  }
  box.hidden = false;
  const includeTrashed = ctx.byId("export-include-trashed").checked;
  const { files } = ctx.f.csvUnsupportedCounts(includeTrashed);
  ctx.byId("export-csv-omission-note").textContent = files > 0
    ? `CSV is a limited credential table, not a full backup: ${files} encrypted file(s) in this vault and all password history entries will be omitted. Descriptive cells beginning with =, +, -, or @ are prefixed for spreadsheet safety while passwords and TOTP secrets stay byte-exact. Use KeePass (.kdbx) or 1Password (.1pux) for a full-fidelity export.`
    : "CSV is a limited credential table, not a full backup: encrypted files/attachments and password history entries are not included. Descriptive cells beginning with =, +, -, or @ are prefixed for spreadsheet safety while passwords and TOTP secrets stay byte-exact.";
  ctx.byId("export-csv-omission-row").hidden = false;
  ctx.byId("export-csv-omission-label").textContent = files > 0
    ? `I understand CSV is not a full backup and will omit ${files} encrypted file(s) and any password history.`
    : "I understand CSV is a limited credential table (omitting files and password history) and is not a full backup.";
}

/**
 * Reconfigures `#export-vault-modal` when `#export-format` changes between encrypted `.kdbx`
 * (archive password + confirmation) and unencrypted `.1pux` / `.csv` (plaintext and CSV omission
 * acknowledgments), updating any chosen output path's file extension.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Synchronizes export modal fields, checkboxes, and `#export-out-path` extension.
 */
export function syncExportModalFormat(ctx) {
  const format = ctx.byId("export-format").value;
  const isEncrypted = format === "kdbx" || format === "cxf_encrypted";
  ctx.byId("export-kdbx-fields").hidden = !isEncrypted;
  ctx.byId("export-plaintext-fields").hidden = isEncrypted;
  if (!isEncrypted) {
    ctx.byId("export-kdbx-password").value = "";
    ctx.byId("export-kdbx-confirm").value = "";
    ctx.f.setPasswordVisibility(ctx.byId("export-kdbx-password"), false);
    ctx.f.setPasswordVisibility(ctx.byId("export-kdbx-confirm"), false);
  }
  ctx.byId("export-plaintext-ack").checked = false;
  ctx.byId("export-csv-omission-ack").checked = false;
  ctx.f.syncExportCsvOmissionNotice();
  const currentPath = ctx.f.pathValue("export-out-path");
  if (currentPath) {
    const ext = ctx.f.exportExtensionForFormat(format);
    const updated = /\.(kdbx|1pux|csv|coyote-cxf|cxf)$/i.test(currentPath)
      ? currentPath.replace(/\.(kdbx|1pux|csv|coyote-cxf|cxf)$/i, `.${ext}`)
      : `${currentPath}.${ext}`;
    ctx.f.setPathInput("export-out-path", updated);
  }
}

/**
 * Resets export options to encrypted KeePass `.kdbx` defaults, opens `#export-vault-modal` when
 * unlocked, and initializes biometric or Master Password Step-Up controls.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets and opens `#export-vault-modal`.
 */
export function openExportVaultModal(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.byId("export-format").value = "kdbx";
  ctx.byId("export-kdbx-password").value = "";
  ctx.byId("export-kdbx-confirm").value = "";
  ctx.byId("export-plaintext-ack").checked = false;
  ctx.byId("export-csv-omission-ack").checked = false;
  ctx.byId("export-include-trashed").checked = false;
  ctx.f.setPathInput("export-out-path", "");
  ctx.f.syncExportModalFormat();
  ctx.f.openModal("export-vault-modal", "export-vault-form");
  ctx.f.setStepUpAuthMode("export", ctx.f.canUseBiometricStepUp() ? "biometric" : "password");
  ctx.f.focusFirstModalControl(ctx.byId("export-vault-modal"));
}

/**
 * Validates archive password or plaintext/CSV acknowledgments and output path, invokes
 * `export_vault` with Step-Up authentication (`useBiometric` or `currentAuthArgs()`), closes the
 * modal, refreshes status, and notifies the user with exported/omitted record counts.
 * @param {boolean} useBiometric - Whether to authorize the export using enrolled biometric Step-Up.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the export completes and user guidance is displayed.
 */
export async function executeVaultExport(ctx, useBiometric) {
  if (ctx.s.sessionState !== "unlocked") return;
  const uiFormat = ctx.byId("export-format").value;
  const outPath = ctx.f.pathValue("export-out-path");
  if (!outPath) {
    throw new Error("Choose where to save the vault export outside your Vault Data Folder.");
  }
  let kdbxPassword = null;
  if (uiFormat === "kdbx" || uiFormat === "cxf_encrypted") {
    const first = ctx.byId("export-kdbx-password").value;
    const second = ctx.byId("export-kdbx-confirm").value;
    if ([...first].length < 12) {
      throw new Error("Use an export passphrase of at least 12 characters.");
    }
    if (first !== second) throw new Error("The export passphrase entries do not match.");
    kdbxPassword = first;
  } else {
    if (uiFormat === "csv" && !ctx.byId("export-csv-omission-ack").checked) {
      throw new Error("Confirm that you understand CSV is a limited credential table and omits files and password history.");
    }
    if (!ctx.byId("export-plaintext-ack").checked) {
      throw new Error("Confirm that you understand unencrypted exports (.1pux, .csv, .cxf) write plaintext secrets to disk.");
    }
  }
  const authPayload = useBiometric
    ? {
        useBiometric: true,
        currentPassword: null,
        keyfilePaths: [],
        useYubikey: Boolean(ctx.s.inspection?.biometric_requires_yubikey),
        yubikeySerial: null,
        fido2Pin: ctx.byId("export-bio-fido-pin").value || null
      }
    : {
        useBiometric: false,
        ...ctx.f.currentAuthArgs()
      };
  const epoch = ctx.s.workspaceEpoch;
  const response = await ctx.invoke("export_vault", {
    ...authPayload,
    format: ctx.f.exportApiFormat(uiFormat),
    outPath,
    kdbxPassword,
    includeTrashed: ctx.byId("export-include-trashed").checked
  });
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  const report = response.report;
  ctx.f.closeModal();
  await ctx.f.refreshStatus();
  if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
  if (report.format === "cxf_encrypted") {
    ctx.f.notify(`Encrypted FIDO CXF passkey bundle saved (${report.exported_items} passkey(s)).`);
  } else if (report.format === "cxf_json") {
    ctx.f.notify(`FIDO CXF passkey JSON saved (${report.exported_items} passkey(s)). Securely delete this unencrypted file after migration.`);
  } else if (report.encrypted) {
    ctx.f.notify(`Encrypted KDBX 4.0 export saved (${report.exported_items} item(s), ${report.exported_files} file(s)).`);
  } else if (report.format === "csv") {
    const details = [];
    if (report.omitted_files > 0 || report.omitted_password_history_entries > 0) {
      details.push(`${report.omitted_files} file(s) and ${report.omitted_password_history_entries} history entry/entries omitted`);
    }
    if (report.formula_like_secret_cells > 0) {
      details.push("do not open in spreadsheet software (password/TOTP starts with formula character)");
    }
    const suffix = details.length ? ` (${details.join("; ")})` : "";
    ctx.f.notify(`CSV credential table saved (${report.exported_items} item(s))${suffix}. Delete this unencrypted file after migration.`);
  } else {
    ctx.f.notify(`1Password (.1pux) archive saved (${report.exported_items} item(s), ${report.exported_files} file(s)). Securely delete this unencrypted file after migration.`);
  }
}

/**
 * Resets `.1pux` migration controls and preview metrics, opens `#import-1pux-modal` when unlocked,
 * and focuses `#choose-1pux-file`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets and opens `#import-1pux-modal`.
 */
export function open1PuxImport(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.setPathInput("import-1pux-path", "");
  ctx.byId("import-preview").hidden = true;
  ctx.byId("run-1pux-preview").disabled = true;
  ctx.byId("import-1pux-submit").disabled = true;
  ctx.f.openModal("import-1pux-modal");
  ctx.byId("choose-1pux-file").focus();
}

/**
 * Renders dry-run `.1pux` import counts (items, folders, resolved/unresolved item links,
 * encrypted attachments, passkey reminders, and skipped oversized/excess files) into
 * `#import-preview` and enables `#import-1pux-submit` when `imported_items > 0`.
 * @param {Object} report - Dry-run migration report returned by `import_1pux`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#import-preview` metric tiles.
 */
export function renderImportPreview(ctx, report) {
  const preview = ctx.byId("import-preview");
  ctx.f.clearChildren(preview);
  for (const [label, value] of [
    ["Items", report.imported_items],
    ["Vault Folders", report.created_folders],
    ["Linked Item Relationships", report.resolved_links],
    ["Encrypted Attachments", report.imported_attachments],
    ["Passkey reminders", report.passkey_notes_count],
    ["Unresolved references retained as text", report.unresolved_links],
    ["Oversized attachments skipped", report.skipped_oversized_attachments],
    ["Excess attachments skipped", report.skipped_excess_attachments]
  ]) {
    const metric = ctx.doc.createElement("div");
    metric.className = "import-metric";
    const number = ctx.doc.createElement("strong");
    number.textContent = String(value);
    const text = ctx.doc.createElement("span");
    text.textContent = label;
    metric.append(number, text);
    preview.append(metric);
  }
  preview.hidden = false;
  ctx.byId("import-1pux-submit").disabled = report.imported_items === 0;
}

/**
 * Executes `import_1pux` against `#import-1pux-path` in either `dryRun: true` preview mode or
 * live import mode (`dryRun: false`), guarded by `importPreviewGeneration`, and refreshes the
 * workspace and advises secure plaintext cleanup after live import.
 * @param {boolean} dryRun - `true` to preview without writing to the vault; `false` to commit the import.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once preview rendering or full vault refresh completes.
 */
export async function run1PuxImport(ctx, dryRun) {
  const inputPath = ctx.f.pathValue("import-1pux-path");
  if (!inputPath) { ctx.f.notify("Choose a .1pux export first.", true); return; }
  const generation = ++ctx.s.importPreviewGeneration;
  const submit = ctx.byId("import-1pux-submit");
  submit.disabled = true;
  try {
    const response = await ctx.invoke("import_1pux", {
      inputPath,
      includeArchived: ctx.byId("import-include-archived").checked,
      includeTrashed: ctx.byId("import-include-trashed").checked,
      createVaultFolders: ctx.byId("import-create-folders").checked,
      dryRun
    });
    if (generation !== ctx.s.importPreviewGeneration || ctx.s.sessionState !== "unlocked") return;
    if (dryRun) {
      ctx.f.renderImportPreview(response.report);
      ctx.byId("run-1pux-preview").disabled = false;
      ctx.f.notify("Dry run complete. Nothing has been written to your vault.");
    } else {
      ctx.f.closeModal();
      await ctx.f.syncGenerationAfterLocalMutation();
      await ctx.f.refreshAll();
      ctx.f.notify(`Imported ${response.report.imported_items} item(s). Securely delete the plaintext .1pux export from Downloads and your system Trash.`);
    }
  } catch (error) { ctx.f.notify(ctx.f.friendlyError(error), true); }
  finally {
    if (ctx.s.activeModal === "import-1pux-modal") submit.disabled = ctx.byId("import-preview").hidden;
  }
}

/**
 * Resets KeePassXC `.kdbx` path, optional keyfile, archive password, options, and preview tiles,
 * opens `#import-kdbx-modal` when unlocked, and focuses `#choose-kdbx-file`.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Resets and opens `#import-kdbx-modal`.
 */
export function openKdbxImport(ctx) {
  if (ctx.s.sessionState !== "unlocked") return;
  ctx.f.setPathInput("import-kdbx-path", "");
  ctx.f.setPathInput("import-kdbx-keyfile", "");
  ctx.byId("clear-kdbx-keyfile").hidden = true;
  ctx.byId("import-kdbx-keyfile-details").open = false;
  ctx.byId("import-kdbx-password").value = "";
  ctx.f.setPasswordVisibility(ctx.byId("import-kdbx-password"), false);
  ctx.byId("import-kdbx-create-folders").checked = true;
  ctx.byId("import-kdbx-include-recycle").checked = false;
  ctx.f.clearChildren(ctx.byId("import-kdbx-preview"));
  ctx.byId("import-kdbx-preview").hidden = true;
  ctx.byId("run-kdbx-preview").disabled = true;
  ctx.byId("import-kdbx-submit").disabled = true;
  ctx.f.openModal("import-kdbx-modal");
  ctx.byId("choose-kdbx-file").focus();
}

/**
 * Renders dry-run KeePassXC `.kdbx` import metrics (items, Personal Folders, encrypted attachments,
 * Recycle Bin items routed to Trash or skipped, skipped attachments, and clamped fields) into
 * `#import-kdbx-preview`.
 * @param {Object} report - Dry-run report returned by `import_kdbx`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#import-kdbx-preview` and updates `#import-kdbx-submit` enablement.
 */
export function renderKdbxImportPreview(ctx, report) {
  const preview = ctx.byId("import-kdbx-preview");
  ctx.f.clearChildren(preview);
  for (const [label, value] of [
    ["Items", report.imported_items],
    ["Personal Folders", report.created_folders],
    ["Encrypted Attachments", report.imported_attachments],
    ["Recycle Bin items to Trash", report.trashed_items],
    ["Recycle Bin items skipped", report.skipped_recycle_bin],
    ["Oversized attachments skipped", report.skipped_oversized_attachments],
    ["Excess attachments skipped", report.skipped_excess_attachments],
    ["Fields clamped to limits", report.truncated_fields]
  ]) {
    const metric = ctx.doc.createElement("div");
    metric.className = "import-metric";
    const number = ctx.doc.createElement("strong");
    number.textContent = String(value ?? 0);
    const text = ctx.doc.createElement("span");
    text.textContent = label;
    metric.append(number, text);
    preview.append(metric);
  }
  preview.hidden = false;
  ctx.byId("import-kdbx-submit").disabled = report.imported_items === 0;
}

/**
 * Invokes `import_kdbx` with the selected `.kdbx` database path, password, optional keyfile, and
 * folder/Recycle Bin flags in either dry-run preview mode or live import mode, guarded by
 * `kdbxPreviewGeneration`.
 * @param {boolean} dryRun - `true` to preview counts without writing; `false` to import into the vault.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the `.kdbx` preview or post-import `refreshAll()` finishes.
 */
export async function runKdbxImport(ctx, dryRun) {
  const inputPath = ctx.f.pathValue("import-kdbx-path");
  if (!inputPath) {
    ctx.f.notify("Choose a .kdbx database first.", true);
    return;
  }
  const generation = ++ctx.s.kdbxPreviewGeneration;
  const previewBtn = ctx.byId("run-kdbx-preview");
  const submit = ctx.byId("import-kdbx-submit");
  previewBtn.disabled = true;
  submit.disabled = true;
  try {
    const passwordValue = ctx.byId("import-kdbx-password").value;
    const keyfilePath = ctx.f.pathValue("import-kdbx-keyfile") || null;
    const response = await ctx.invoke("import_kdbx", {
      inputPath,
      kdbxPassword: passwordValue ? passwordValue : null,
      keyfilePath,
      includeRecycleBin: ctx.byId("import-kdbx-include-recycle").checked,
      createGroupFolders: ctx.byId("import-kdbx-create-folders").checked,
      dryRun
    });
    if (generation !== ctx.s.kdbxPreviewGeneration || ctx.s.sessionState !== "unlocked") return;
    if (dryRun) {
      ctx.f.renderKdbxImportPreview(response.report);
      ctx.f.notify("Preview complete. Nothing has been written to your vault yet.");
    } else {
      ctx.f.closeModal();
      await ctx.f.syncGenerationAfterLocalMutation();
      await ctx.f.refreshAll();
      ctx.f.notify(`Imported ${response.report.imported_items} item(s) from KeePassXC.`);
    }
  } catch (error) {
    if (generation === ctx.s.kdbxPreviewGeneration && ctx.s.activeModal === "import-kdbx-modal") {
      ctx.f.clearChildren(ctx.byId("import-kdbx-preview"));
      ctx.byId("import-kdbx-preview").hidden = true;
    }
    ctx.f.notify(ctx.f.friendlyError(error), true);
  } finally {
    if (ctx.s.activeModal === "import-kdbx-modal") {
      previewBtn.disabled = !ctx.f.pathValue("import-kdbx-path");
      submit.disabled = ctx.byId("import-kdbx-preview").hidden;
    }
  }
}

/**
 * Resets `#import-cxf-modal` fields and opens the FIDO Passkey (`CXF`) import workflow when unlocked.
 * Inputs: None.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Initializes `#import-cxf-modal` controls and focuses `#choose-cxf-file`.
 */
export function openCxfImport(ctx) {
  if (ctx.s.sessionState !== "unlocked" || ctx.s.cxfCommitInFlight) return;
  ctx.s.cxfPreviewGeneration += 1;
  ctx.s.cxfPreviewHasImportable = false;
  ctx.s.cxfPreviewInFlight = false;
  ctx.f.setPathInput("import-cxf-path", "");
  ctx.byId("choose-cxf-file").disabled = false;
  ctx.byId("import-cxf-passphrase").disabled = false;
  ctx.byId("import-cxf-passphrase").value = "";
  ctx.f.setPasswordVisibility(ctx.byId("import-cxf-passphrase"), false);
  ctx.f.clearChildren(ctx.byId("import-cxf-preview"));
  ctx.byId("import-cxf-preview").hidden = true;
  ctx.byId("run-cxf-preview").disabled = true;
  ctx.byId("import-cxf-submit").disabled = true;
  ctx.f.openModal("import-cxf-modal");
  ctx.byId("choose-cxf-file").focus();
}

/**
 * Renders dry-run FIDO `CXF` passkey import metrics (importable passkeys, skipped duplicates,
 * and skipped non-passkey records) into `#import-cxf-preview`.
 * @param {Object} report - Dry-run report returned by `import_cxf`.
 * @param {object} ctx - Per-window controller context.
 * @returns {void} Populates `#import-cxf-preview` and updates `#import-cxf-submit` enablement.
 */
export function renderCxfImportPreview(ctx, report) {
  const preview = ctx.byId("import-cxf-preview");
  ctx.f.clearChildren(preview);
  for (const [label, value] of [
    ["Passkeys to Import", report.imported_items],
    ["Duplicate Passkeys Skipped", report.skipped_duplicates],
    ["Non-Passkey Records Skipped", report.skipped_non_passkey_items]
  ]) {
    const metric = ctx.doc.createElement("div");
    metric.className = "import-metric";
    const number = ctx.doc.createElement("strong");
    number.textContent = String(value ?? 0);
    const text = ctx.doc.createElement("span");
    text.textContent = label;
    metric.append(number, text);
    preview.append(metric);
  }
  preview.hidden = false;
  ctx.s.cxfPreviewHasImportable = Number(report.imported_items ?? 0) > 0;
  ctx.byId("import-cxf-submit").disabled = !ctx.s.cxfPreviewHasImportable;
}

/**
 * Invokes `import_cxf` with the selected `.coyote-cxf` or `.cxf` path and optional passphrase in
 * either dry-run preview or live commit mode, guarded by `cxfPreviewGeneration` and `workspaceEpoch`.
 * @param {boolean} dryRun - `true` to preview passkey counts without writing; `false` to import.
 * @param {object} ctx - Per-window controller context.
 * @returns {Promise<void>} Resolves once the preview or post-import `refreshAll()` completes.
 */
export async function runCxfImport(ctx, dryRun) {
  if (ctx.s.cxfCommitInFlight || (dryRun && ctx.s.cxfPreviewInFlight)) return;
  if (!dryRun && (ctx.s.cxfPreviewInFlight || !ctx.s.cxfPreviewHasImportable)) return;
  const inputPath = ctx.f.pathValue("import-cxf-path");
  if (!inputPath) {
    ctx.f.notify("Choose a .coyote-cxf or .cxf passkey file first.", true);
    return;
  }
  const epoch = ctx.s.workspaceEpoch;
  const generation = ++ctx.s.cxfPreviewGeneration;
  const commitGen = dryRun ? ctx.s.cxfCommitGeneration : ++ctx.s.cxfCommitGeneration;
  const chooseBtn = ctx.byId("choose-cxf-file");
  const passphraseInput = ctx.byId("import-cxf-passphrase");
  const previewBtn = ctx.byId("run-cxf-preview");
  const submit = ctx.byId("import-cxf-submit");
  if (dryRun) {
    ctx.s.cxfPreviewInFlight = true;
  } else {
    ctx.s.cxfCommitInFlight = true;
    chooseBtn.disabled = true;
    passphraseInput.disabled = true;
  }
  previewBtn.disabled = true;
  submit.disabled = true;
  try {
    const passphraseValue = passphraseInput.value;
    const response = await ctx.invoke("import_cxf", {
      inputPath,
      passphrase: passphraseValue ? passphraseValue : null,
      dryRun
    });
    if (dryRun) {
      if (
        generation !== ctx.s.cxfPreviewGeneration ||
        epoch !== ctx.s.workspaceEpoch ||
        ctx.s.sessionState !== "unlocked" ||
        ctx.s.activeModal !== "import-cxf-modal"
      ) {
        return;
      }
      ctx.f.renderCxfImportPreview(response.report);
      ctx.f.notify("Passkey preview complete. Nothing has been written to your vault yet.");
    } else {
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.s.cxfPreviewHasImportable = false;
      if (ctx.s.activeModal === "import-cxf-modal") ctx.f.closeModal();
      await ctx.f.syncGenerationAfterLocalMutation();
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      await ctx.f.refreshAll();
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      ctx.f.notify(`Imported ${response.report.imported_items} passkey(s) from FIDO CXF.`);
    }
  } catch (error) {
    if (dryRun) {
      if (generation !== ctx.s.cxfPreviewGeneration || epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      if (ctx.s.activeModal === "import-cxf-modal") {
        ctx.s.cxfPreviewHasImportable = false;
        ctx.f.clearChildren(ctx.byId("import-cxf-preview"));
        ctx.byId("import-cxf-preview").hidden = true;
      }
      ctx.f.notify(ctx.f.friendlyError(error), true);
    } else {
      if (epoch !== ctx.s.workspaceEpoch || ctx.s.sessionState !== "unlocked") return;
      if (ctx.s.activeModal === "import-cxf-modal") {
        ctx.s.cxfPreviewHasImportable = false;
        ctx.f.clearChildren(ctx.byId("import-cxf-preview"));
        ctx.byId("import-cxf-preview").hidden = true;
      }
      ctx.f.notify(ctx.f.friendlyError(error), true);
    }
  } finally {
    if (dryRun) {
      if (generation === ctx.s.cxfPreviewGeneration) {
        ctx.s.cxfPreviewInFlight = false;
        if (ctx.s.activeModal === "import-cxf-modal" && !ctx.s.cxfCommitInFlight) {
          previewBtn.disabled = !ctx.f.pathValue("import-cxf-path");
          submit.disabled = ctx.byId("import-cxf-preview").hidden || !ctx.s.cxfPreviewHasImportable;
        }
      }
    } else if (commitGen === ctx.s.cxfCommitGeneration) {
      ctx.s.cxfCommitInFlight = false;
      chooseBtn.disabled = false;
      passphraseInput.disabled = false;
      if (ctx.s.activeModal === "import-cxf-modal") {
        previewBtn.disabled = !ctx.f.pathValue("import-cxf-path");
        submit.disabled = ctx.byId("import-cxf-preview").hidden || !ctx.s.cxfPreviewHasImportable;
      }
    }
  }
}
