//! Administrator-approved helper processes.
//!
//! A helper runs with the service's privileges because it needs kernel-level redirection that an
//! unelevated GUI cannot load. Only the copies the privileged installer staged are executed, and
//! only on behalf of the active owner session, so a local account cannot turn owner
//! authentication into arbitrary privileged execution.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use once_cell::sync::Lazy;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::core::auth::ServiceError;
use crate::core::paths::service_paths;
use crate::core::trusted_core_location::require_trusted_core_location;
use crate::{HelperExit, HelperStartRequest, HelperStatus, OwnerIdentity, ServiceErrorCode};

/// Largest payload the service writes to disk for a helper.
const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_LOG_LINES: usize = 400;
const MAX_LOG_LINE_BYTES: usize = 2048;
const STOP_GRACE: Duration = Duration::from_secs(5);

/// One helper the service is allowed to run, with the files the installer must stage.
pub struct HelperAllowlist {
    pub name: &'static str,
    pub executable: &'static str,
    pub files: &'static [&'static str],
    pub verbose_max: u8,
}

/// Helpers this build may execute. Empty where no approved mechanism exists yet.
#[cfg(windows)]
pub const HELPER_ALLOWLIST: &[HelperAllowlist] = &[HelperAllowlist {
    name: "proxybridge",
    executable: "ProxyBridge_CLI.exe",
    files: &[
        "ProxyBridge_CLI.exe",
        "ProxyBridgeCore.dll",
        "WinDivert.dll",
        "WinDivert64.sys",
    ],
    verbose_max: 3,
}];

#[cfg(not(windows))]
pub const HELPER_ALLOWLIST: &[HelperAllowlist] = &[];

pub fn helper_allowlist_entry(name: &str) -> Option<&'static HelperAllowlist> {
    HELPER_ALLOWLIST.iter().find(|entry| entry.name == name)
}

static HELPER_LOGS: Lazy<parking_lot::Mutex<VecDeque<String>>> = Lazy::new(|| parking_lot::Mutex::new(VecDeque::new()));

pub(super) static HELPER_MANAGER: Lazy<Arc<Mutex<HelperManager>>> =
    Lazy::new(|| Arc::new(Mutex::new(HelperManager::new())));

/// At most one helper runs at a time: two redirectors would fight over the same flows.
pub(super) struct HelperManager {
    child: Option<Child>,
    name: Option<String>,
    started_at: Option<u64>,
    last_exit: Option<HelperExit>,
}

impl HelperManager {
    const fn new() -> Self {
        Self {
            child: None,
            name: None,
            started_at: None,
            last_exit: None,
        }
    }

    pub(super) fn status(&mut self) -> HelperStatus {
        self.reap();
        HelperStatus {
            name: self.name.clone(),
            running: self.child.is_some(),
            pid: self.child.as_ref().and_then(Child::id),
            started_at: self.started_at,
            last_exit: self.last_exit.clone(),
        }
    }

    pub(super) async fn start(
        &mut self,
        owner: &OwnerIdentity,
        request: &HelperStartRequest,
    ) -> Result<HelperStatus, ServiceError> {
        let spec = helper_allowlist_entry(&request.name)
            .ok_or_else(|| ServiceError::new(ServiceErrorCode::HelperRejected, "unsupported helper name"))?;
        if request.verbose > spec.verbose_max {
            return Err(ServiceError::new(
                ServiceErrorCode::HelperRejected,
                format!("verbosity {} exceeds {}", request.verbose, spec.verbose_max),
            ));
        }
        if request.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ServiceError::new(
                ServiceErrorCode::HelperRejected,
                format!("helper payload exceeds {MAX_PAYLOAD_BYTES} bytes"),
            ));
        }
        // A helper left over from the previous request would keep routing with a stale profile.
        self.stop().await?;

        let executable = approved_helper_file(&request.name, spec.executable)?;
        for file in spec.files {
            approved_helper_file(&request.name, file)?;
        }
        let profile = write_payload(owner, &request.name, &request.payload).await?;

        let child = spawn(&executable, &profile, request.verbose).await?;
        info!("Started helper {} with pid {:?}", request.name, child.id());
        HELPER_LOGS.lock().clear();
        self.child = Some(child);
        self.name = Some(request.name.clone());
        self.started_at = Some(unix_timestamp_secs());
        Ok(self.status())
    }

    pub(super) async fn stop(&mut self) -> Result<(), ServiceError> {
        let Some(mut child) = self.child.take() else {
            self.started_at = None;
            return Ok(());
        };
        let pid = child.id();
        // The helper loads its redirector in-process, so terminating it releases the filters.
        // A session-0 service has no console to deliver CTRL_BREAK_EVENT to, so this is a kill.
        if let Err(error) = child.start_kill() {
            warn!("Failed to terminate helper pid {pid:?}: {error}");
        }
        let status = match tokio::time::timeout(STOP_GRACE, child.wait()).await {
            Ok(Ok(status)) => Some(status),
            Ok(Err(error)) => {
                warn!("Failed to reap helper pid {pid:?}: {error}");
                None
            }
            Err(_) => {
                warn!("Helper pid {pid:?} did not exit within {STOP_GRACE:?}");
                None
            }
        };
        self.last_exit = status.map(|status| HelperExit {
            code: status.code(),
            detail: describe_exit(&status),
        });
        self.started_at = None;
        Ok(())
    }

    /// Records an exit the helper made on its own, so `status` reports it instead of a stale pid.
    fn reap(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                warn!("Helper exited on its own: {}", describe_exit(&status));
                self.last_exit = Some(HelperExit {
                    code: status.code(),
                    detail: describe_exit(&status),
                });
                self.child = None;
                self.started_at = None;
            }
            Ok(None) => {}
            Err(error) => warn!("Failed to poll helper state: {error}"),
        }
    }
}

/// Stops a running helper as part of an owner change or shutdown. Never fails the caller.
pub(super) async fn stop_helper_if_running() {
    let mut manager = HELPER_MANAGER.lock().await;
    if manager.child.is_none() {
        return;
    }
    if let Err(error) = manager.stop().await {
        warn!("Failed to stop helper: {error}");
    }
}

pub(super) fn helper_logs() -> Vec<String> {
    HELPER_LOGS.lock().iter().cloned().collect()
}

fn describe_exit(status: &std::process::ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("helper exited with code {code}"),
        None => "helper was terminated by a signal".to_owned(),
    }
}

/// Resolves a staged helper file, rejecting anything an unprivileged account could have replaced.
fn approved_helper_file(helper: &str, file: &str) -> Result<PathBuf, ServiceError> {
    let paths =
        service_paths().map_err(|error| ServiceError::new(ServiceErrorCode::HelperUnavailable, error.to_string()))?;
    let directory = paths.helper_dir().join(helper);
    let candidate = directory.join(file);
    let metadata = std::fs::symlink_metadata(&candidate).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::HelperUnavailable,
            format!(
                "no administrator-approved copy of {file:?} is installed in {directory:?} ({error}); \
                 run the elevated service installer with --install-helper to stage it"
            ),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ServiceError::new(
            ServiceErrorCode::HelperUnavailable,
            format!("approved helper {candidate:?} is not an ordinary file"),
        ));
    }
    let canonical = std::fs::canonicalize(&candidate).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::HelperUnavailable,
            format!("failed to canonicalize approved helper {candidate:?}: {error}"),
        )
    })?;
    require_trusted_core_location(&canonical)?;
    Ok(canonical)
}

/// Writes the payload where only the service can read it and returns the path passed to the helper.
async fn write_payload(owner: &OwnerIdentity, helper: &str, payload: &str) -> Result<PathBuf, ServiceError> {
    let paths =
        service_paths().map_err(|error| ServiceError::new(ServiceErrorCode::HelperFailed, error.to_string()))?;
    let target = paths.for_owner(owner).helper_profile_path(helper);
    let parent = target
        .parent()
        .ok_or_else(|| ServiceError::new(ServiceErrorCode::HelperFailed, "helper profile has no parent"))?;
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|error| ServiceError::new(ServiceErrorCode::HelperFailed, error.to_string()))?;
    tokio::fs::write(&target, payload)
        .await
        .map_err(|error| ServiceError::new(ServiceErrorCode::HelperFailed, error.to_string()))?;
    Ok(target)
}

async fn spawn(executable: &Path, profile: &Path, verbose: u8) -> Result<Child, ServiceError> {
    let directory = executable
        .parent()
        .ok_or_else(|| ServiceError::new(ServiceErrorCode::HelperFailed, "helper has no directory"))?;
    let mut command = Command::new(executable);
    command
        // Sibling DLLs and the redirector driver resolve from the executable's own directory.
        .current_dir(directory)
        .arg("--profile")
        .arg(profile)
        .arg("--verbose")
        .arg(verbose.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::HelperFailed,
            format!("failed to start helper: {error}"),
        )
    })?;
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(read_helper_lines(stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(read_helper_lines(stderr));
    }
    Ok(child)
}

async fn read_helper_lines<R>(mut reader: R)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut chunk = vec![0u8; 4096];
    let mut pending = Vec::with_capacity(MAX_LOG_LINE_BYTES);
    loop {
        let read = match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                append_log_line(&pending);
                pending.clear();
            } else if pending.len() < MAX_LOG_LINE_BYTES {
                pending.push(byte);
            }
        }
    }
    append_log_line(&pending);
}

fn append_log_line(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let line = String::from_utf8_lossy(bytes).trim_end_matches('\r').to_owned();
    let mut logs = HELPER_LOGS.lock();
    if logs.len() == MAX_LOG_LINES {
        logs.pop_front();
    }
    logs.push_back(line);
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{HELPER_ALLOWLIST, helper_allowlist_entry};

    #[test]
    fn unknown_helper_names_are_not_resolvable() {
        assert!(helper_allowlist_entry("proxybridge-but-not-really").is_none());
        assert!(helper_allowlist_entry("../proxybridge").is_none());
        assert!(helper_allowlist_entry("").is_none());
    }

    #[test]
    fn allowlist_entries_name_their_own_executable() {
        for entry in HELPER_ALLOWLIST {
            assert!(
                entry.files.contains(&entry.executable),
                "{} must stage the executable it runs",
                entry.name
            );
            assert!(entry.verbose_max > 0, "{} must accept a verbosity", entry.name);
        }
    }

    #[cfg(windows)]
    #[test]
    fn proxybridge_stages_every_file_it_loads() {
        let entry = helper_allowlist_entry("proxybridge").expect("proxybridge is allowlisted on Windows");
        for required in ["ProxyBridgeCore.dll", "WinDivert.dll", "WinDivert64.sys"] {
            assert!(entry.files.contains(&required), "missing {required}");
        }
    }

    fn request(name: &str, verbose: u8, payload: &str) -> crate::HelperStartRequest {
        crate::HelperStartRequest {
            name: name.to_owned(),
            payload: payload.to_owned(),
            verbose,
        }
    }

    fn owner() -> crate::OwnerIdentity {
        crate::OwnerIdentity::Windows {
            sid: "S-1-5-21-1-2-3-1001".to_owned(),
        }
    }

    #[tokio::test]
    async fn a_name_outside_the_allowlist_never_reaches_file_resolution() {
        let mut manager = super::HelperManager::new();

        let error = manager
            .start(&owner(), &request("curl", 0, "{}"))
            .await
            .expect_err("an unlisted helper must be refused");

        assert_eq!(error.code, crate::ServiceErrorCode::HelperRejected);
        assert!(manager.child.is_none(), "nothing may be spawned");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn verbosity_and_payload_bounds_are_enforced_before_spawning() {
        let mut manager = super::HelperManager::new();

        let too_verbose = manager
            .start(&owner(), &request("proxybridge", 4, "{}"))
            .await
            .expect_err("verbosity above the allowlist must be refused");
        assert_eq!(too_verbose.code, crate::ServiceErrorCode::HelperRejected);

        let payload = "x".repeat(super::MAX_PAYLOAD_BYTES + 1);
        let too_large = manager
            .start(&owner(), &request("proxybridge", 0, &payload))
            .await
            .expect_err("an oversized payload must be refused");
        assert_eq!(too_large.code, crate::ServiceErrorCode::HelperRejected);
        assert!(manager.child.is_none(), "nothing may be spawned");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_missing_approved_copy_is_reported_as_unavailable() {
        let mut manager = super::HelperManager::new();

        let error = manager
            .start(&owner(), &request("proxybridge", 0, "{}"))
            .await
            .expect_err("an unstaged helper must not run");

        assert_eq!(error.code, crate::ServiceErrorCode::HelperUnavailable);
        assert!(
            error.message.contains("--install-helper"),
            "the error must name the installer flag: {}",
            error.message
        );
    }
}
