// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Bounded desktop subprocess helpers, pre-warmed concealed `MacosPasteboardWorker`,
//! cross-platform native clipboard writers, and clipboard timer IPC commands.
//!
//! Routes concealed secret copies directly from `coyoted` without exposing secrets to WebView JS.

use super::*;

/// Executes a native desktop helper subprocess with zeroizing `stdin` piping, bounded `stdout`
/// capture (`<= 8 MiB`), silenced `stderr`, and hard wall-clock `timeout` enforcement.
///
/// Kills and reaps the child process immediately if `timeout` elapses or if `stdout` exceeds
/// [`MAX_DESKTOP_HELPER_STDOUT_BYTES`], wrapping both `stdin` and `stdout` buffers in
/// [`Zeroizing`] so secret clipboard or QR payloads never linger in heap memory.
///
/// # Arguments
/// * `command` - Configured [`Command`] pointing to a verified system helper executable.
/// * `input` - Optional byte slice piped over `stdin` inside a [`Zeroizing`] buffer.
/// * `capture_stdout` - When `true`, captures up to [`MAX_DESKTOP_HELPER_STDOUT_BYTES`] from
///   `stdout`; when `false`, redirects `stdout` to `Stdio::null()`.
/// * `timeout` - Maximum wall-clock [`Duration`] before the child process is killed and reaped.
///
/// # Returns
/// * `Ok((ExitStatus, Zeroizing<Vec<u8>>))` on completion within bounds, or `Err(String)` on
///   spawn failure, broken `stdin`, `stdout` byte-budget overflow, or timeout.
pub(super) fn run_desktop_command_bounded(
    mut command: Command,
    input: Option<&[u8]>,
    capture_stdout: bool,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Zeroizing<Vec<u8>>), String> {
    use std::io::Read;

    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    if capture_stdout {
        command.stdout(Stdio::piped());
    } else {
        command.stdout(Stdio::null());
    }
    command.stderr(Stdio::null());

    let mut child = command.spawn().map_err(command_error)?;
    let stdin_writer = if let Some(bytes) = input {
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("helper input stream is unavailable".to_owned());
        };
        let payload = Zeroizing::new(bytes.to_vec());
        Some(thread::spawn(move || {
            stdin.write_all(&payload).and_then(|()| stdin.flush())
        }))
    } else {
        None
    };

    let overflow = Arc::new(AtomicBool::new(false));
    let stdout_reader = if capture_stdout {
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("helper output stream is unavailable".to_owned());
        };
        let reader_overflow = Arc::clone(&overflow);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Zeroizing<Vec<u8>>, String>>(1);
        thread::spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let cap = (MAX_DESKTOP_HELPER_STDOUT_BYTES as u64).saturating_add(1);
            let res = match stdout.take(cap).read_to_end(&mut buf) {
                Ok(_) if buf.len() > MAX_DESKTOP_HELPER_STDOUT_BYTES => {
                    drop(buf);
                    reader_overflow.store(true, Ordering::SeqCst);
                    Err("native helper output exceeded maximum byte budget".to_owned())
                }
                Ok(_) => Ok(buf),
                Err(error) => {
                    drop(buf);
                    Err(command_error(error))
                }
            };
            let _ = tx.send(res);
        });
        Some(rx)
    } else {
        None
    };

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if overflow.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("native helper output exceeded maximum byte budget".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("native helper timed out".into());
                }
                thread::sleep((deadline - now).min(Duration::from_millis(10)));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(command_error(error));
            }
        }
    };

    let stdout = if let Some(rx) = stdout_reader {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) => return Err(error),
            Err(_) if overflow.load(Ordering::SeqCst) => {
                return Err("native helper output exceeded maximum byte budget".into());
            }
            Err(_) => Zeroizing::new(Vec::new()),
        }
    } else {
        Zeroizing::new(Vec::new())
    };

    if overflow.load(Ordering::SeqCst) {
        return Err("native helper output exceeded maximum byte budget".into());
    }

    if let Some(writer) = stdin_writer
        && let Ok(Err(write_err)) = writer.join()
        && status.success()
    {
        return Err(command_error(write_err));
    }

    Ok((status, stdout))
}

/// Pipes raw UTF-8 clipboard bytes into a native clipboard helper over `stdin` under
/// [`CLIPBOARD_HELPER_TIMEOUT`] without exposing any bytes on the command line or environment.
///
/// # Arguments
/// * `command` - Configured native clipboard [`Command`] (`osascript`, `powershell.exe`,
///   `wl-copy`, `xclip`, or `xsel`).
/// * `input` - Raw UTF-8 secret or public text bytes (empty slice when clearing).
///
/// # Returns
/// * `Ok(())` when the helper exits with status `0`, or `Err(String)` if the subprocess fails or
///   times out.
pub(super) fn pipe_clipboard_command(command: Command, input: &[u8]) -> Result<(), String> {
    let (status, _) =
        run_desktop_command_bounded(command, Some(input), false, CLIPBOARD_HELPER_TIMEOUT)?;
    if status.success() {
        Ok(())
    } else {
        Err("native clipboard command failed".into())
    }
}

/// One-shot macOS JXA (`osascript -l JavaScript`) fallback script that reads UTF-8 bytes from
/// `stdin` and writes an atomic `NSPasteboardItem` tagged with `org.nspasteboard.ConcealedType`,
/// `org.nspasteboard.LocalOnlyType`, `org.nspasteboard.TransientType`, and
/// `org.nspasteboard.AutoGeneratedType`.
#[cfg(target_os = "macos")]
pub(super) const MACOS_CONCEALED_PASTEBOARD_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
const env = $.NSProcessInfo.processInfo.environment;
const pbName = env.objectForKey('COYOTE_PASTEBOARD_NAME');
const modeObj = env.objectForKey('COYOTE_PASTEBOARD_MODE');
const concealed = modeObj.isNil() || ObjC.unwrap(modeObj) !== 'public';
const pb = pbName.isNil() || ObjC.unwrap(pbName).length === 0
    ? $.NSPasteboard.generalPasteboard
    : $.NSPasteboard.pasteboardWithName(ObjC.unwrap(pbName));
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFileAndReturnError($());
if (typeof pb.clearContents === 'function') {
    pb.clearContents();
}
if (!data.isNil() && Number(data.length) > 0) {
    const text = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
    if (text.isNil()) {
        throw new Error('pasteboard UTF-8 decode failed');
    }
    const item = $.NSPasteboardItem.alloc.init;
    const empty = $.NSData.dataWithBytesLength($(), 0);
    let markersOk = true;
    if (concealed) {
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.ConcealedType'));
        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.LocalOnlyType'));
    }
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.TransientType'));
    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.AutoGeneratedType'));
    markersOk = markersOk && Boolean(item.setStringForType(text, 'public.utf8-plain-text'));
    if (!markersOk || !pb.writeObjects($.NSArray.arrayWithObject(item))) {
        if (typeof pb.clearContents === 'function') {
            pb.clearContents();
        }
        throw new Error('pasteboard atomic item write failed');
    }
}
"#;

/// Long-lived macOS JXA (`osascript -l JavaScript`) pasteboard worker script accepting line-framed
/// `C:<base64>` (concealed), `P:<base64>` (public), `X:` (clear), and `Q:` (quit) commands over
/// `stdin` while zeroing intermediate `NSMutableData` buffers in place after each write.
#[cfg(target_os = "macos")]
pub(super) const MACOS_WARM_PASTEBOARD_WORKER_SCRIPT: &str = r#"
ObjC.import('Foundation');
ObjC.import('AppKit');
ObjC.import('stdlib');
const stdin = $.NSFileHandle.fileHandleWithStandardInput;
const stdout = $.NSFileHandle.fileHandleWithStandardOutput;
const env = $.NSProcessInfo.processInfo.environment;
const pbName = env.objectForKey('COYOTE_PASTEBOARD_NAME');
const okReply = $.NSString.stringWithString('1\n').dataUsingEncoding($.NSUTF8StringEncoding);
const errReply = $.NSString.stringWithString('0\n').dataUsingEncoding($.NSUTF8StringEncoding);
let pendingAscii = '';

function readLineAscii() {
    while (true) {
        const nl = pendingAscii.indexOf('\n');
        if (nl !== -1) {
            const line = pendingAscii.slice(0, nl);
            pendingAscii = pendingAscii.slice(nl + 1);
            return line;
        }
        let chunk;
        try {
            chunk = stdin.availableData;
        } catch (_readErr) {
            pendingAscii = '';
            return null;
        }
        if (!chunk || chunk.isNil() || !(Number(chunk.length) > 0)) {
            pendingAscii = '';
            return null;
        }
        const mutChunk = $.NSMutableData.dataWithData(chunk);
        const piece = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(mutChunk, $.NSISOLatin1StringEncoding));
        mutChunk.resetBytesInRange($.NSMakeRange(0, Number(mutChunk.length)));
        pendingAscii += piece;
    }
}

while (true) {
    const line = readLineAscii();
    if (line === null || line.startsWith('Q:')) break;
    let ok = true;
    try {
        const pb = pbName.isNil() || ObjC.unwrap(pbName).length === 0
            ? $.NSPasteboard.generalPasteboard
            : $.NSPasteboard.pasteboardWithName(ObjC.unwrap(pbName));
        if (typeof pb.clearContents === 'function') {
            pb.clearContents();
        }
        const isConcealed = line.startsWith('C:');
        const isPublic = line.startsWith('P:');
        if (line.length > 2 && (isConcealed || isPublic)) {
            const b64Str = $.NSString.stringWithString(line.slice(2));
            const raw = $.NSData.alloc.initWithBase64EncodedStringOptions(b64Str, 0);
            if (raw.isNil()) {
                ok = false;
            } else if (Number(raw.length) > 0) {
                const mutRaw = $.NSMutableData.dataWithData(raw);
                const text = $.NSString.alloc.initWithDataEncoding(mutRaw, $.NSUTF8StringEncoding);
                if (text.isNil()) {
                    ok = false;
                } else {
                    const item = $.NSPasteboardItem.alloc.init;
                    const empty = $.NSData.dataWithBytesLength($(), 0);
                    let markersOk = true;
                    if (isConcealed) {
                        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.ConcealedType'));
                        markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.LocalOnlyType'));
                    }
                    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.TransientType'));
                    markersOk = markersOk && Boolean(item.setDataForType(empty, 'org.nspasteboard.AutoGeneratedType'));
                    markersOk = markersOk && Boolean(item.setStringForType(text, 'public.utf8-plain-text'));
                    if (!markersOk || !pb.writeObjects($.NSArray.arrayWithObject(item))) {
                        if (typeof pb.clearContents === 'function') {
                            pb.clearContents();
                        }
                        ok = false;
                    }
                }
                mutRaw.resetBytesInRange($.NSMakeRange(0, Number(mutRaw.length)));
            }
        } else if (!line.startsWith('X:')) {
            ok = false;
        }
    } catch (_err) {
        ok = false;
    }
    try {
        stdout.writeData(ok ? okReply : errReply);
    } catch (_writeErr) {
        break;
    }
}
$.exit(0);
"#;

/// Persistent warm macOS `osascript` JXA subprocess handle used for low-latency concealed and
/// public `NSPasteboard` writes without per-copy Objective-C bridge startup overhead.
#[cfg(target_os = "macos")]
pub(super) struct MacosPasteboardWorker {
    pub(super) child: std::process::Child,
    pub(super) stdin: Option<std::process::ChildStdin>,
    pub(super) reply_rx: std::sync::mpsc::Receiver<Result<String, String>>,
}

#[cfg(target_os = "macos")]
impl MacosPasteboardWorker {
    /// Spawns a warm macOS JXA pasteboard helper bound to `NSPasteboard.generalPasteboard` (or an
    /// isolated test pasteboard when `pasteboard_name` is supplied) along with a dedicated reply
    /// reader thread.
    ///
    /// # Arguments
    /// * `pasteboard_name` - Optional isolated `NSPasteboard` name passed via
    ///   `COYOTE_PASTEBOARD_NAME` for parallel integration tests; `None` targets the general
    ///   system pasteboard.
    ///
    /// # Returns
    /// * `Ok(MacosPasteboardWorker)` ready to accept line-framed pasteboard commands, or
    ///   `Err(String)` if `/usr/bin/osascript` fails to spawn or attach stdio pipes.
    pub(super) fn spawn(pasteboard_name: Option<&str>) -> Result<Self, String> {
        use std::io::BufRead;

        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.args([
            "-l",
            "JavaScript",
            "-e",
            MACOS_WARM_PASTEBOARD_WORKER_SCRIPT,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        if let Some(name) = pasteboard_name {
            cmd.env("COYOTE_PASTEBOARD_NAME", name);
        }
        let mut child = cmd.spawn().map_err(command_error)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "pasteboard worker stdin unavailable".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "pasteboard worker stdout unavailable".to_owned())?;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel::<Result<String, String>>(1);
        let _ = thread::Builder::new()
            .name("coyote-pb-reply".into())
            .spawn(move || {
                let mut reader = std::io::BufReader::new(stdout);
                loop {
                    let mut line = String::with_capacity(4);
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = reply_tx.send(Err("pasteboard worker closed stdout".into()));
                            return;
                        }
                        Ok(_) => {
                            if reply_tx.send(Ok(line)).is_err() {
                                return;
                            }
                        }
                        Err(error) => {
                            let _ = reply_tx.send(Err(command_error(error)));
                            return;
                        }
                    }
                }
            });
        Ok(Self {
            child,
            stdin: Some(stdin),
            reply_rx,
        })
    }

    /// Writes or clears UTF-8 bytes on the target macOS `NSPasteboard` over the warm worker's
    /// `stdin` pipe under [`MACOS_PASTEBOARD_WORKER_TIMEOUT`].
    ///
    /// Encodes non-empty payloads in a [`Zeroizing`] Base64 line prefixed with `C:` (applying
    /// `org.nspasteboard.ConcealedType` and `org.nspasteboard.LocalOnlyType`) or `P:` (public
    /// transient text), or sends `X:\n` to clear the pasteboard when `bytes` is empty. Kills and
    /// reaps the worker immediately on timeout.
    ///
    /// # Arguments
    /// * `self` - Mutable borrow of the live [`MacosPasteboardWorker`].
    /// * `bytes` - Raw UTF-8 payload bytes to place on the pasteboard (or empty slice to clear).
    /// * `concealed` - When `true`, attaches concealed and local-only Universal Clipboard exclusion
    ///   markers in addition to transient markers.
    ///
    /// # Returns
    /// * `Ok(())` when the worker acknowledges atomic `NSPasteboardItem` commitment with `"1"`, or
    ///   `Err(String)` on rejection, broken pipe, or timeout.
    pub(super) fn execute(&mut self, bytes: &[u8], concealed: bool) -> Result<(), String> {
        use coyote_vault_daemon::base64::Engine;
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| "pasteboard worker stdin closed".to_owned())?;
        if bytes.is_empty() {
            stdin.write_all(b"X:\n").map_err(command_error)?;
        } else {
            let encoded = coyote_vault_daemon::Zeroizing::new(
                coyote_vault_daemon::base64::engine::general_purpose::STANDARD.encode(bytes),
            );
            let mut line = coyote_vault_daemon::Zeroizing::new(Vec::with_capacity(
                encoded.len().saturating_add(3),
            ));
            line.extend_from_slice(if concealed { b"C:" } else { b"P:" });
            line.extend_from_slice(encoded.as_bytes());
            line.push(b'\n');
            stdin.write_all(&line).map_err(command_error)?;
        }
        stdin.flush().map_err(command_error)?;
        match self.reply_rx.recv_timeout(MACOS_PASTEBOARD_WORKER_TIMEOUT) {
            Ok(Ok(reply)) if reply.trim_ascii() == "1" => Ok(()),
            Ok(Ok(_)) => Err("native pasteboard worker rejected write".into()),
            Ok(Err(error)) => Err(error),
            Err(_) => {
                let _ = self.stdin.take();
                let _ = self.child.kill();
                let _ = self.child.wait();
                Err("native pasteboard worker timed out".into())
            }
        }
    }

    #[cfg(test)]
    pub(super) fn execute_concealed(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.execute(bytes, true)
    }

    /// Requests graceful worker shutdown via `Q:\n`, waiting up to `150 ms` before forcibly killing
    /// and reaping the `osascript` child process so no zombie or residual JS heap survives.
    ///
    /// # Arguments
    /// * `self` - Mutable borrow of the [`MacosPasteboardWorker`] to terminate.
    ///
    /// # Returns
    /// * `()` once the child process has exited and been reaped.
    pub(super) fn terminate(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"Q:\n");
            let _ = stdin.flush();
        }
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(150);
        loop {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Consumes the [`MacosPasteboardWorker`] and deterministically terminates its child process.
    ///
    /// # Arguments
    /// * `self` - Owned [`MacosPasteboardWorker`] instance to shut down.
    ///
    /// # Returns
    /// * `()` after delegating to [`Self::terminate`].
    pub(super) fn shutdown(mut self) {
        self.terminate();
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosPasteboardWorker {
    /// Ensures dropping a [`MacosPasteboardWorker`] without an explicit [`MacosPasteboardWorker::shutdown`]
    /// call still reaps the `osascript` child process immediately.
    ///
    /// # Arguments
    /// * `self` - Mutable reference to the [`MacosPasteboardWorker`] being dropped.
    ///
    /// # Returns
    /// * `()` after terminating and reaping the child process.
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Returns the process-global mutex guarding the optional warm [`MacosPasteboardWorker`] singleton.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `'static` reference to `Mutex<Option<MacosPasteboardWorker>>`.
#[cfg(target_os = "macos")]
pub(super) fn global_macos_pasteboard_worker() -> &'static Mutex<Option<MacosPasteboardWorker>> {
    static WORKER: std::sync::OnceLock<Mutex<Option<MacosPasteboardWorker>>> =
        std::sync::OnceLock::new();
    WORKER.get_or_init(|| Mutex::new(None))
}

/// Spawns a background thread (`coyote-pb-warm`) to initialize the global [`MacosPasteboardWorker`]
/// ahead of the user's first clipboard copy.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `()` immediately after detaching the pre-warm thread.
#[cfg(target_os = "macos")]
pub(super) fn prewarm_macos_pasteboard_worker() {
    let _ = thread::Builder::new()
        .name("coyote-pb-warm".into())
        .spawn(|| {
            let mut guard = global_macos_pasteboard_worker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_none()
                && let Ok(worker) = MacosPasteboardWorker::spawn(None)
            {
                *guard = Some(worker);
            }
        });
}

/// No-op pasteboard pre-warm hook on non-macOS targets.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `()`.
#[cfg(not(target_os = "macos"))]
pub(super) fn prewarm_macos_pasteboard_worker() {}

/// Terminates and drops any active global [`MacosPasteboardWorker`] so prior JXA heap allocations
/// are destroyed on vault lock, Distress execution, or application exit.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `()` once any cached warm worker has been shut down and reaped.
#[cfg(target_os = "macos")]
pub(super) fn shutdown_macos_pasteboard_worker() {
    let mut guard = global_macos_pasteboard_worker()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(worker) = guard.take() {
        worker.shutdown();
    }
}

/// No-op pasteboard shutdown hook on non-macOS targets.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `()`.
#[cfg(not(target_os = "macos"))]
pub(super) fn shutdown_macos_pasteboard_worker() {}

/// Writes or clears UTF-8 text on macOS `NSPasteboard.generalPasteboard` using the warm JXA worker
/// with automatic respawn and one-shot `MACOS_CONCEALED_PASTEBOARD_SCRIPT` fallback.
///
/// Never exposes secret bytes via `argv` or environment variables; tags concealed writes with
/// `org.nspasteboard.ConcealedType` and `org.nspasteboard.LocalOnlyType` to block clipboard
/// managers and Universal Clipboard Handoff.
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] to copy; `None` or empty clears the pasteboard.
/// * `concealed` - `true` for secrets (passwords, TOTP, recovery kits); `false` for public fields.
///
/// # Returns
/// * `Ok(())` once `NSPasteboard` is updated or cleared, or `Err(String)` if all native helpers
///   fail.
#[cfg(target_os = "macos")]
pub(super) fn native_clipboard_write(
    secret: Option<SensitiveString>,
    concealed: bool,
) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    let bytes = input.as_str().as_bytes();
    {
        let mut guard = global_macos_pasteboard_worker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none()
            && let Ok(worker) = MacosPasteboardWorker::spawn(None)
        {
            *guard = Some(worker);
        }
        if let Some(worker) = guard.as_mut() {
            if worker.execute(bytes, concealed).is_ok() {
                return Ok(());
            }
            if let Some(stale) = guard.take() {
                stale.shutdown();
            }
            if let Ok(mut fresh) = MacosPasteboardWorker::spawn(None)
                && fresh.execute(bytes, concealed).is_ok()
            {
                *guard = Some(fresh);
                return Ok(());
            }
        }
    }
    let mut command = Command::new("/usr/bin/osascript");
    command
        .args(["-l", "JavaScript", "-e", MACOS_CONCEALED_PASTEBOARD_SCRIPT])
        .env(
            "COYOTE_PASTEBOARD_MODE",
            if concealed { "concealed" } else { "public" },
        );
    pipe_clipboard_command(command, bytes)
}

/// Writes or clears UTF-8 text on the Windows system clipboard using a windowless STA PowerShell
/// `System.Windows.Forms.DataObject` piped over `stdin`.
///
/// Marks every write with `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0`,
/// and adds `ExcludeClipboardContentFromMonitorProcessing` plus `Clipboard Viewer Ignore` when
/// `concealed` is `true`.
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] piped over UTF-8 `stdin`; `None` or empty clears the
///   Windows clipboard.
/// * `concealed` - `true` to attach monitor-exclusion formats for secrets; `false` for public text.
///
/// # Returns
/// * `Ok(())` when PowerShell commits or clears the clipboard, or `Err(String)` if PowerShell is
///   missing, fails, or times out.
#[cfg(target_os = "windows")]
pub(super) fn native_clipboard_write(
    secret: Option<SensitiveString>,
    concealed: bool,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let input = secret.unwrap_or_default();
    let powershell = windows_powershell_path()?;
    let script = if secret_is_empty(&input) {
        "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear();"
    } else if concealed {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $ignoreMonitor = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $ignoreViewer = New-Object System.IO.MemoryStream (,[byte[]]@(0));
    $do.SetData('ExcludeClipboardContentFromMonitorProcessing', $false, $ignoreMonitor);
    $do.SetData('Clipboard Viewer Ignore', $false, $ignoreViewer);
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    } else {
        r#"
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false);
$text = [Console]::In.ReadToEnd();
try {
    Add-Type -AssemblyName System.Windows.Forms;
    $do = New-Object System.Windows.Forms.DataObject;
    $do.SetText($text);
    $zeroDword = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $zeroDwordCloud = New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0));
    $do.SetData('CanIncludeInClipboardHistory', $false, $zeroDword);
    $do.SetData('CanUploadToCloudClipboard', $false, $zeroDwordCloud);
    [System.Windows.Forms.Clipboard]::SetDataObject($do, $true);
} catch {
    exit 1;
}
"#
    };
    let mut command = Command::new(powershell);
    command.creation_flags(CREATE_NO_WINDOW).args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-Command",
        script,
    ]);
    pipe_clipboard_command(command, input.as_str().as_bytes())
}

/// Checks whether a [`SensitiveString`] carries zero UTF-8 bytes so Windows clipboard clearing can
/// invoke `Clipboard::Clear()` directly.
///
/// # Arguments
/// * `secret` - Borrowed [`SensitiveString`] payload to inspect.
///
/// # Returns
/// * `true` if `secret` is empty; `false` otherwise.
#[cfg(target_os = "windows")]
pub(super) fn secret_is_empty(secret: &SensitiveString) -> bool {
    secret.as_str().is_empty()
}

/// Canonical system binary directories searched on Linux (including NixOS `/run/current-system/sw/bin`)
/// when resolving clipboard, dialog, browser, reveal, and audio helper executables.
#[cfg(any(target_os = "linux", test))]
pub(super) const TRUSTED_LINUX_CLIPBOARD_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
    "/run/current-system/sw/bin",
];

/// Verifies that a Linux helper executable is either a regular non-symlink file without
/// group/world write bits, or a NixOS `/run/current-system/sw/bin` symlink resolving directly to a
/// non-writable regular file inside `/nix/store/`.
///
/// # Arguments
/// * `candidate` - Absolute path to the candidate Linux helper binary.
///
/// # Returns
/// * `true` when `candidate` passes regular-file or Nix-store symlink verification; `false`
///   otherwise.
#[cfg(all(unix, any(target_os = "linux", test)))]
pub(super) fn validate_trusted_linux_helper(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if validate_daemon_binary(candidate) {
        return true;
    }
    candidate.starts_with("/run/current-system/sw/bin")
        && std::fs::symlink_metadata(candidate).is_ok_and(|meta| meta.file_type().is_symlink())
        && std::fs::canonicalize(candidate).is_ok_and(|resolved| {
            resolved.starts_with("/nix/store/")
                && std::fs::symlink_metadata(&resolved).is_ok_and(|meta| {
                    meta.is_file()
                        && !meta.file_type().is_symlink()
                        && meta.permissions().mode() & 0o022 == 0
                })
        })
}

/// Non-Unix test fallback delegating Linux helper validation to [`validate_daemon_binary`].
///
/// # Arguments
/// * `candidate` - Path to the candidate helper executable under test.
///
/// # Returns
/// * `true` when `candidate` is a regular non-symlink file; `false` otherwise.
#[cfg(all(not(unix), test))]
pub(super) fn validate_trusted_linux_helper(candidate: &Path) -> bool {
    validate_daemon_binary(candidate)
}

/// Searches `search_dirs` in order for `program`, returning the first path passing
/// [`validate_trusted_linux_helper`] without consulting untrusted `$PATH` entries.
///
/// # Arguments
/// * `program` - Bare executable filename (such as `"wl-copy"`, `"xclip"`, or `"zenity"`).
/// * `search_dirs` - Ordered slice of trusted directory roots to inspect.
///
/// # Returns
/// * `Some(PathBuf)` to the first verified helper executable, or `None` if absent or untrusted.
#[cfg(any(target_os = "linux", test))]
pub(super) fn resolve_trusted_linux_clipboard_binary(
    program: &str,
    search_dirs: &[&Path],
) -> Option<PathBuf> {
    search_dirs
        .iter()
        .map(|dir| dir.join(program))
        .find(|candidate| validate_trusted_linux_helper(candidate))
}

/// Resolves a Linux helper binary name strictly within [`TRUSTED_LINUX_CLIPBOARD_DIRS`].
///
/// # Arguments
/// * `program` - Bare executable name (such as `"xdg-open"`, `"zbarimg"`, or `"pw-play"`).
///
/// # Returns
/// * `Some(PathBuf)` to the verified system executable, or `None` if not installed in a trusted
///   system directory.
#[cfg(target_os = "linux")]
pub(super) fn resolve_trusted_linux_system_binary(program: &str) -> Option<PathBuf> {
    let search_dirs: Vec<&Path> = TRUSTED_LINUX_CLIPBOARD_DIRS
        .iter()
        .map(|dir| Path::new(*dir))
        .collect();
    resolve_trusted_linux_clipboard_binary(program, &search_dirs)
}

/// Builds the ordered list of Linux clipboard helper programs and arguments (`wl-copy` first when
/// `WAYLAND_DISPLAY` is non-empty, followed by X11 `xclip` and `xsel`).
///
/// # Arguments
/// * `wayland_display` - Optional `$WAYLAND_DISPLAY` environment value indicating an active
///   Wayland compositor session.
/// * `clearing` - When `true`, passes `--clear` to `wl-copy` so Wayland selection data is erased.
///
/// # Returns
/// * Ordered `Vec<(&'static str, &'static [&'static str])>` of `(program_name, cli_args)` pairs.
#[cfg(any(target_os = "linux", test))]
pub(super) fn linux_clipboard_candidates(
    wayland_display: Option<&std::ffi::OsStr>,
    clearing: bool,
) -> Vec<(&'static str, &'static [&'static str])> {
    let mut candidates = Vec::with_capacity(3);
    if wayland_display.is_some_and(|value| !value.is_empty()) {
        let arguments: &'static [&'static str] = if clearing { &["--clear"] } else { &[] };
        candidates.push(("wl-copy", arguments));
    }
    candidates.push(("xclip", &["-selection", "clipboard"]));
    candidates.push(("xsel", &["--clipboard", "--input"]));
    candidates
}

/// Writes or clears UTF-8 clipboard bytes on Linux by piping `stdin` to the first available
/// trusted Wayland (`wl-copy`) or X11 (`xclip`, `xsel`) helper under [`TRUSTED_LINUX_CLIPBOARD_DIRS`].
///
/// # Arguments
/// * `secret` - Optional [`SensitiveString`] piped over `stdin`; `None` or empty clears the
///   clipboard selection.
/// * `_concealed` - Unused on Linux Wayland/X11 clipboard protocols.
///
/// # Returns
/// * `Ok(())` once a trusted clipboard helper succeeds, or `Err(String)` if no provider is
///   installed or all candidates fail.
#[cfg(target_os = "linux")]
pub(super) fn native_clipboard_write(
    secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), String> {
    let input = secret.unwrap_or_default();
    let candidates = linux_clipboard_candidates(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        input.as_str().is_empty(),
    );
    let search_dirs: Vec<&Path> = TRUSTED_LINUX_CLIPBOARD_DIRS
        .iter()
        .map(|dir| Path::new(*dir))
        .collect();
    let mut last_error = None;
    for (program, arguments) in candidates {
        let Some(binary_path) = resolve_trusted_linux_clipboard_binary(program, &search_dirs)
        else {
            continue;
        };
        let mut command = Command::new(binary_path);
        command.args(arguments);
        match pipe_clipboard_command(command, input.as_str().as_bytes()) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| "no native clipboard provider is available".into()))
}

/// Fallback clipboard stub returning an error on unsupported target operating systems.
///
/// # Arguments
/// * `_secret` - Ignored clipboard payload.
/// * `_concealed` - Ignored concealment flag.
///
/// # Returns
/// * Always returns `Err(String)` stating native clipboard access is unsupported.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub(super) fn native_clipboard_write(
    _secret: Option<SensitiveString>,
    _concealed: bool,
) -> Result<(), String> {
    Err("native clipboard is unsupported on this platform".into())
}

/// Copies a WebView-supplied secret (such as a generated password, `CYQ1` recovery code, live
/// TOTP code, or decrypted passphrase Coyote Drop field) to the OS clipboard with
/// concealed/transient pasteboard markers and arms automatic timed clearing.
///
/// Enforces [`require_unlocked_session`] by default so out-of-band daemon locks fail closed for
/// every unlocked workspace caller. When `allow_locked_drop == Some(true)` and the daemon is
/// locked, only exact secret values extracted from the active locked-screen `CoyoteDropOpened`
/// payload are permitted. Rejects payloads larger than [`MAX_SECRET_BYTES`] and aborts if
/// `clipboard_lock_epoch` changes while acquiring `clipboard_io_lock`.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] coordinating pasteboard locks and auto-clear generations.
/// * `secret` - Zeroizing [`SensitiveString`] payload to place on the concealed OS clipboard.
/// * `allow_locked_drop` - Optional flag (`Some(true)` only from `#coyote-drop-open-modal` while
///   locked) authorizing a match against `locked_drop_secrets`.
///
/// # Returns
/// * `Ok(ClipboardCountdownView)` containing the clear interval and generation counter, or
///   `Err(String)` if locked/unauthorized, oversized, interrupted by a lock transition, or rejected
///   by the pasteboard.
#[tauri::command]
pub(super) async fn copy_secret(
    state: State<'_, DesktopState>,
    secret: SensitiveString,
    allow_locked_drop: Option<bool>,
) -> Result<ClipboardCountdownView, String> {
    desktop_command!(state, {
        if allow_locked_drop == Some(true) {
            if !state.is_authorized_locked_drop_secret(&secret) {
                require_unlocked_session(&state)?;
            }
        } else {
            require_unlocked_session(&state)?;
        }
        if secret.as_str().len() > MAX_SECRET_BYTES {
            return Err("secret exceeds the size boundary".into());
        }
        let lock_epoch = state.clipboard_lock_epoch.load(Ordering::SeqCst);
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if state.clipboard_lock_epoch.load(Ordering::SeqCst) != lock_epoch {
            return Err("vault locked before clipboard copy completed".into());
        }
        native_clipboard_write(Some(secret), true)?;
        Ok(state.arm_clipboard_timer())
    })
}

/// Copies a stored item secret directly from `coyoted` into the concealed native OS clipboard
/// without routing plaintext secret bytes through WebView DOM nodes.
///
/// Verifies `clipboard_lock_epoch` before and after the IPC fetch so a concurrent vault lock or
/// Anti-Harvesting Velocity Guard trip never writes a late secret onto the pasteboard.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated IPC and clipboard locks.
/// * `id` - Target vault item [`Uuid`].
/// * `field` - Typed `CopySecretField` selector (`Password`, `Totp`, card `Number`/`Cvv`/`Pin`,
///   `IdNumber`, `PrivateKey`, or `CustomField { index }`).
///
/// # Returns
/// * `Ok(ClipboardCountdownView)` once written and timed clearing is armed, or `Err(String)` on
///   lock, Velocity Guard trigger, or pasteboard failure.
#[tauri::command]
pub(super) async fn copy_item_secret(
    state: State<'_, DesktopState>,
    id: Uuid,
    field: coyote_vault_daemon::protocol::CopySecretField,
) -> Result<ClipboardCountdownView, String> {
    desktop_command!(state, {
        let lock_epoch = state.clipboard_lock_epoch.load(Ordering::SeqCst);
        let response = send(
            &state,
            DaemonRequest::CopyItemSecret {
                id,
                field,
                step_up_auth: None,
            },
        )?;
        let value = match response {
            DaemonResponse::SecretValue { ref value } => value.clone(),
            _ => return Err("daemon returned an unexpected secret response".into()),
        };
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if state.clipboard_lock_epoch.load(Ordering::SeqCst) != lock_epoch {
            return Err("vault locked before clipboard copy completed".into());
        }
        native_clipboard_write(Some(value), true)?;
        Ok(state.arm_clipboard_timer())
    })
}

/// Reveals a single stored item secret field on an explicit user reveal gesture.
///
/// Forwards `DaemonRequest::RevealItemSecret` to `coyoted` (which records the target against the
/// Anti-Harvesting Velocity Guard and emits a `WatchVaultActivity` cue).
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] providing authenticated `coyoted` IPC.
/// * `id` - Target vault item [`Uuid`].
/// * `field` - Typed `CopySecretField` selector identifying the secret field to reveal.
///
/// # Returns
/// * `Ok(SensitiveString)` containing the decrypted field value, or `Err(String)` if locked,
///   missing, or blocked by the Velocity Guard.
#[tauri::command]
pub(super) async fn reveal_item_secret(
    state: State<'_, DesktopState>,
    id: Uuid,
    field: coyote_vault_daemon::protocol::CopySecretField,
) -> Result<SensitiveString, String> {
    desktop_command!(state, {
        match send(
            &state,
            DaemonRequest::RevealItemSecret {
                id,
                field,
                step_up_auth: None,
            },
        )? {
            DaemonResponse::SecretValue { ref value } => Ok(value.clone()),
            _ => Err("daemon returned an unexpected secret response".into()),
        }
    })
}

/// Copies non-secret public text (such as a username, website URL, SSH public key, or item UUID)
/// to the OS clipboard and disarms any active secret auto-clear countdown so public text is not
/// unexpectedly erased.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] coordinating pasteboard access and countdown state.
/// * `text` - Non-empty public UTF-8 string up to [`MAX_TEXT_CHARS`] bytes.
///
/// # Returns
/// * `Ok(())` once copied and any prior secret timer is disarmed, or `Err(String)` on size
///   violation or pasteboard error.
#[tauri::command]
pub(super) async fn copy_public_text(
    state: State<'_, DesktopState>,
    text: String,
) -> Result<(), String> {
    desktop_command!(state, {
        if text.is_empty() || text.len() > MAX_TEXT_CHARS {
            return Err("public text is empty or exceeds the size boundary".into());
        }
        let lock_epoch = state.clipboard_lock_epoch.load(Ordering::SeqCst);
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if state.clipboard_lock_epoch.load(Ordering::SeqCst) != lock_epoch {
            return Err("vault locked before clipboard copy completed".into());
        }
        native_clipboard_write(Some(SensitiveString::new(text)), false)?;
        state.clipboard_generation.fetch_add(1, Ordering::SeqCst);
        state.clipboard_active.store(false, Ordering::SeqCst);
        state.clipboard_condvar.notify_all();
        Ok(())
    })
}

/// Disarms any active timed clipboard scrub after a verified WebView public-text fallback write
/// succeeds, provided no newer secret copy armed a subsequent generation in the meantime.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] tracking `clipboard_generation` and `clipboard_active`.
/// * `expected_generation` - Optional generation observed prior to the fallback write; when
///   `Some(gen)`, disarms only if the current generation still equals `gen`.
///
/// # Returns
/// * `Ok(())` after conditionally disarming the timer, or `Err(String)` if `clipboard_io_lock` is
///   unavailable.
#[tauri::command]
pub(super) async fn disarm_clipboard_timer(
    state: State<'_, DesktopState>,
    expected_generation: Option<u64>,
) -> Result<(), String> {
    desktop_command!(state, {
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        if expected_generation
            .is_none_or(|expected| state.clipboard_generation.load(Ordering::SeqCst) == expected)
        {
            state.clipboard_generation.fetch_add(1, Ordering::SeqCst);
            state.clipboard_active.store(false, Ordering::SeqCst);
            state.clipboard_condvar.notify_all();
        }
        Ok(())
    })
}

/// Opens the native OS print sheet for `window` (used when printing the Emergency Recovery Kit).
///
/// # Arguments
/// * `window` - Active [`tauri::WebviewWindow`] requesting printing.
///
/// # Returns
/// * `Ok(())` when the native print dialog is invoked, or `Err(String)` if WebView printing fails.
#[tauri::command]
pub(super) fn print_window(window: tauri::WebviewWindow) -> Result<(), String> {
    window.print().map_err(command_error)
}

/// Toggles `window` between compact floating Quick Access dimensions (`460x560`, optional
/// always-on-top) and full 3-pane workspace dimensions (`>= 900x640`, default `1220x820`).
///
/// # Arguments
/// * `window` - Target [`tauri::WebviewWindow`] to resize and focus.
/// * `compact` - `true` to shrink to compact Quick Access geometry; `false` to restore 3-pane
///   minimum and default dimensions.
/// * `always_on_top` - Whether `window` should float above other application windows while
///   `compact` is `true`.
///
/// # Returns
/// * `Ok(())` once window bounds, floating state, and focus are applied, or `Err(String)` on
///   window-manager error.
#[tauri::command]
pub(super) fn set_quick_access_window(
    window: tauri::WebviewWindow,
    compact: bool,
    always_on_top: bool,
) -> Result<(), String> {
    if compact {
        window
            .set_min_size(Some(tauri::LogicalSize::new(420.0, 480.0)))
            .map_err(command_error)?;
        window
            .set_size(tauri::LogicalSize::new(460.0, 560.0))
            .map_err(command_error)?;
        window
            .set_always_on_top(always_on_top)
            .map_err(command_error)?;
    } else {
        window.set_always_on_top(false).map_err(command_error)?;
        window
            .set_min_size(Some(tauri::LogicalSize::new(900.0, 640.0)))
            .map_err(command_error)?;
        if window
            .inner_size()
            .is_ok_and(|size| size.width < 900 || size.height < 640)
        {
            window
                .set_size(tauri::LogicalSize::new(1220.0, 820.0))
                .map_err(command_error)?;
        }
    }
    window.set_focus().map_err(command_error)
}

/// Clears any currently active Coyote secret from the native OS clipboard without erasing
/// unrelated user clipboard contents when no Coyote secret is active.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] tracking `clipboard_active` and `clipboard_io_lock`.
///
/// # Returns
/// * `Ok(())` once cleared (or if no Coyote secret was active), or `Err(String)` if the native
///   clear helper fails.
#[tauri::command]
pub(super) async fn clear_clipboard(state: State<'_, DesktopState>) -> Result<(), String> {
    desktop_command!(state, {
        let _guard = state
            .clipboard_io_lock
            .lock()
            .map_err(|_| "clipboard I/O lock is unavailable".to_owned())?;
        state
            .clear_active_clipboard_with(|| native_clipboard_write(None, true))
            .map(|_| ())
    })
}

/// Revokes and zeroizes any cached locked-screen Coyote Drop secret copy allowlist when the
/// drop modal closes, hides, or scrubs.
///
/// # Arguments
/// * `state` - Managed [`DesktopState`] owning `locked_drop_secrets`.
///
/// # Returns
/// * `Ok(())` once `locked_drop_secrets` has been cleared.
#[tauri::command]
pub(super) async fn clear_locked_drop_secrets(
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    desktop_command!(state, {
        state.clear_locked_drop_secrets();
        Ok(())
    })
}
