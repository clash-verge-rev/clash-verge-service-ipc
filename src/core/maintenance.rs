use crate::core::desired::ActiveOwnerState;
use crate::core::manager::CORE_TERM_GRACE;
use crate::core::paths::service_paths;
use crate::core::process::terminate_process_if_identity;
use crate::{OwnerIdentity, owner_key};
use anyhow::{Context as _, Result};
use std::fs::{File, OpenOptions};

/// Only privileged installation/repair may discard unreadable authorization state.
pub fn repair_active_owner_state() -> Result<Option<std::path::PathBuf>> {
    crate::prepare_service_install_directory()?;
    let _stopped_guard = acquire_stopped_service_guard()?;
    quarantine_invalid_active_owner(false)
}

fn quarantine_invalid_active_owner(preserve_proxy_receipt: bool) -> Result<Option<std::path::PathBuf>> {
    let path = service_paths()?.active_owner_path();
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("failed to inspect active owner state for repair"),
    };
    if !metadata.file_type().is_file() {
        anyhow::bail!("active owner state {path:?} is not an ordinary file");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            anyhow::bail!("active owner state {path:?} is a reparse point");
        }
    }
    let content = std::fs::read(&path).context("failed to read active owner state for repair")?;
    if serde_json::from_slice::<ActiveOwnerState>(&content).is_ok() {
        return Ok(None);
    }
    if preserve_proxy_receipt {
        let raw: serde_json::Value = serde_json::from_slice(&content)
            .with_context(|| format!("cannot verify proxy receipt in {path:?}; preserving the owner file"))?;
        anyhow::ensure!(
            raw.as_object()
                .is_some_and(|owner| owner.get("proxy_receipt").is_none_or(serde_json::Value::is_null)),
            "cannot verify proxy receipt in {path:?}; preserving the owner file"
        );
    }
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let backup = path.with_file_name(format!("active-owner.json.corrupt-{}-{timestamp}", std::process::id()));
    std::fs::rename(&path, &backup).context("failed to quarantine corrupt active owner state")?;
    Ok(Some(backup))
}

/// Keeps the daemon stopped while privileged maintenance replaces or removes its files.
pub fn stop_for_maintenance(stop: impl FnOnce() -> Result<()>) -> Result<StoppedServiceGuard> {
    use crate::core::runtime::read_core_record_at;

    crate::prepare_service_install_directory()?;
    let paths = service_paths()?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let previous = runtime.block_on(read_core_record_at(paths.core_runtime_path()))?;
    let legacy = paths.runtime_dir().join(format!("{}.core.json", crate::SERVICE_SLUG));
    if let Some(old) = runtime.block_on(read_core_record_at(&legacy))?
        && old.is_running()?
        && previous.as_ref() != Some(&old)
    {
        if let Some(previous) = &previous {
            anyhow::ensure!(
                !previous.is_running()?,
                "another recorded Service core is still running"
            );
        }
        runtime.block_on(crate::core::runtime::write_core_runtime_record(&old))?;
    }
    stop()?;
    let guard = acquire_stopped_service_guard()?;
    runtime.block_on(async {
        let current = read_core_record_at(paths.core_runtime_path()).await?;
        let old = read_core_record_at(&legacy).await?;
        for record in previous.iter().chain(&current).chain(&old) {
            if record.is_running()? {
                // The daemon that supervised this core is gone; maintenance is the last caller able to stop it.
                eprintln!("Stopping the previous Service core (PID {})", record.pid);
                terminate_process_if_identity(record.pid, &record.identity, CORE_TERM_GRACE)
                    .await
                    .with_context(|| format!("failed to stop the previous Service core {}", record.pid))?;
            }
            anyhow::ensure!(
                !record.is_running()?,
                "the previous Service core (PID {}) is still running; maintenance is incomplete",
                record.pid
            );
        }
        if let Some(backup) = quarantine_invalid_active_owner(cfg!(target_os = "macos"))? {
            eprintln!("Quarantined corrupt active owner state at {backup:?}");
        }
        #[cfg(target_os = "macos")]
        if let Some(active) = crate::core::desired::load_active_owner().await? {
            crate::core::proxy::ProxyScope::restored(active).finish().await?;
        }
        if current.is_some() {
            std::fs::remove_file(paths.core_runtime_path()).context("failed to retire Service core identity")?;
        }
        if old.is_some() {
            std::fs::remove_file(&legacy).context("failed to retire legacy Service core identity")?;
        }
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(guard)
}

pub fn cleanup_stale_owner_state() -> Result<Vec<String>> {
    let _stopped_guard = acquire_stopped_service_guard()?;
    let paths = service_paths()?;
    let users_root = paths.persistent_state_dir().join("users");
    let entries = match std::fs::read_dir(&users_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to enumerate {users_root:?}"));
        }
    };
    let active_owner = read_active_owner().ok().flatten();
    let mut removed = Vec::new();

    for entry in entries {
        let entry = entry?;
        let metadata = std::fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let Some(key) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(identity) = owner_identity_for_directory(&entry.path(), &key)? else {
            continue;
        };
        if identity_exists(&identity)? {
            continue;
        }
        if active_owner.as_ref().is_some_and(|active| active.owner_key == key) {
            match std::fs::remove_file(paths.active_owner_path()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("failed to clear stale active owner"),
            }
        }
        std::fs::remove_dir_all(entry.path()).with_context(|| format!("failed to remove stale owner state {key}"))?;
        removed.push(key);
    }
    Ok(removed)
}

#[cfg(windows)]
pub(crate) async fn persist_owner_identity(identity: &OwnerIdentity, owner_root: &std::path::Path) -> Result<()> {
    let path = owner_root.join("owner.json");
    let temporary = owner_root.join("owner.json.tmp");
    tokio::fs::write(&temporary, serde_json::to_vec_pretty(identity)?)
        .await
        .with_context(|| format!("failed to write owner identity {temporary:?}"))?;
    crate::core::atomic_file::replace(&temporary, &path)
        .await
        .with_context(|| format!("failed to activate owner identity {path:?}"))?;
    Ok(())
}

#[must_use]
pub struct StoppedServiceGuard {
    _file: File,
}

impl StoppedServiceGuard {
    /// With no active session a later install cannot restore the core that was uninstalled.
    pub fn retire_uninstalled_session(&self) -> Result<()> {
        let path = service_paths()?.active_owner_path();
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("failed to retire Service session at {path:?}")),
        }
    }
}

fn acquire_stopped_service_guard() -> Result<StoppedServiceGuard> {
    let paths = service_paths()?;
    #[cfg(unix)]
    {
        #[cfg(not(target_os = "macos"))]
        use std::os::fd::AsRawFd as _;

        crate::core::unix_security::ensure_service_directory(paths.runtime_dir(), 0o755)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(paths.owner_lock_path())?;
        #[cfg(target_os = "macos")]
        // Core startup may hold the manager lock for 15s before shutdown grace and output draining.
        lock_stopped_service(&file, std::time::Duration::from_secs(25))?;
        #[cfg(not(target_os = "macos"))]
        if unsafe { platform_lib::flock(file.as_raw_fd(), platform_lib::LOCK_EX | platform_lib::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("service owner lock is held; stop the service before stale-owner maintenance");
        }
        Ok(StoppedServiceGuard { _file: file })
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::LockFile;

        crate::core::windows_security::ensure_private_installer_directory(paths.runtime_dir())?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(paths.owner_lock_path())?;
        if unsafe { LockFile(file.as_raw_handle(), 0, 0, u32::MAX, u32::MAX) } == 0 {
            return Err(std::io::Error::last_os_error())
                .context("service owner lock is held; stop the service before stale-owner maintenance");
        }
        Ok(StoppedServiceGuard { _file: file })
    }
}

fn read_active_owner() -> Result<Option<ActiveOwnerState>> {
    let path = service_paths()?.active_owner_path();
    match std::fs::read(&path) {
        Ok(content) => serde_json::from_slice(&content)
            .map(Some)
            .with_context(|| format!("failed to parse {path:?}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {path:?}")),
    }
}

fn owner_identity_for_directory(path: &std::path::Path, key: &str) -> Result<Option<OwnerIdentity>> {
    #[cfg(unix)]
    let identity = match key.parse::<u32>() {
        Ok(uid) => OwnerIdentity::Unix { uid, gid: 0 },
        Err(_) => return Ok(None),
    };

    #[cfg(windows)]
    let identity: OwnerIdentity = match std::fs::read(path.join("owner.json")) {
        Ok(content) => serde_json::from_slice(&content).context("failed to parse Windows owner metadata")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };

    if owner_key(&identity) != key {
        return Ok(None);
    }
    let _ = path;
    Ok(Some(identity))
}

#[cfg(unix)]
fn identity_exists(identity: &OwnerIdentity) -> Result<bool> {
    use nix::unistd::{Uid, User};
    let OwnerIdentity::Unix { uid, .. } = identity else {
        return Ok(false);
    };
    Ok(User::from_uid(Uid::from_raw(*uid))?.is_some())
}

#[cfg(windows)]
fn identity_exists(identity: &OwnerIdentity) -> Result<bool> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NONE_MAPPED, GetLastError};
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::LookupAccountSidW;

    let OwnerIdentity::Windows { sid } = identity else {
        return Ok(false);
    };
    let mut wide: Vec<u16> = std::ffi::OsStr::new(sid).encode_wide().collect();
    wide.push(0);
    let mut binary_sid = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut binary_sid) } == 0 || binary_sid.is_null() {
        return Err(std::io::Error::last_os_error()).context("failed to parse owner SID");
    }
    let binary_sid = LocalSid(binary_sid);
    let mut name_length = 0;
    let mut domain_length = 0;
    let mut use_type = 0;
    unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            binary_sid.0,
            std::ptr::null_mut(),
            &mut name_length,
            std::ptr::null_mut(),
            &mut domain_length,
            &mut use_type,
        )
    };
    match unsafe { GetLastError() } {
        ERROR_INSUFFICIENT_BUFFER => Ok(true),
        ERROR_NONE_MAPPED => Ok(false),
        _ => Err(std::io::Error::last_os_error()).context("failed to resolve owner SID"),
    }
}

#[cfg(windows)]
struct LocalSid(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalSid {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
    }
}

#[cfg(target_os = "macos")]
fn lock_stopped_service(file: &File, timeout: std::time::Duration) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::time::{Duration, Instant};

    // launchctl bootout can return before the daemon finishes SIGTERM cleanup and releases its lock.
    let deadline = Instant::now() + timeout;
    loop {
        if unsafe { platform_lib::flock(file.as_raw_fd(), platform_lib::LOCK_EX | platform_lib::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error).context("failed to acquire service owner lock for stale-owner maintenance");
        }
        if remaining.is_zero() {
            return Err(error).with_context(|| {
                format!("service owner lock is still held after {timeout:?}; stop the service before stale-owner maintenance")
            });
        }
        std::thread::sleep(Duration::from_millis(100).min(remaining));
    }
}

#[cfg(all(test, unix, feature = "test"))]
mod tests {
    use super::*;
    use crate::core::process::{ProcessIdentity, process_identity};
    use crate::core::runtime::{CoreRuntimeRecord, write_core_runtime_record};
    use serial_test::serial;

    fn recorded_stand_in(identity: impl FnOnce(u32) -> Result<ProcessIdentity>) -> Result<std::process::Child> {
        let core = std::process::Command::new("sleep").args(["30"]).spawn()?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(write_core_runtime_record(&CoreRuntimeRecord {
            pid: core.id(),
            ipc_path: String::new(),
            identity: identity(core.id())?,
        }))?;
        Ok(core)
    }

    /// The kernel can report a just-killed process as gone before its exit is collectable.
    fn exited_within(core: &mut std::process::Child) -> Result<bool> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while core.try_wait()?.is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok(core.try_wait()?.is_some())
    }

    #[test]
    #[serial]
    fn stop_for_maintenance_terminates_a_verified_surviving_core() -> Result<()> {
        let mut core =
            recorded_stand_in(|pid| process_identity(pid)?.context("surviving core exited before maintenance"))?;

        let stopped = stop_for_maintenance(|| Ok(()));

        let exited = exited_within(&mut core)?;
        let _stopped = stopped?;
        anyhow::ensure!(exited, "maintenance left the surviving core running");
        Ok(())
    }

    #[test]
    #[serial]
    fn stop_for_maintenance_spares_a_process_reusing_a_dead_core_pid() -> Result<()> {
        let mut stand_in = recorded_stand_in(|_| {
            Ok(ProcessIdentity {
                executable: "/retired/core".into(),
                started_at: 0,
            })
        })?;

        let stopped = stop_for_maintenance(|| Ok(()));
        let exited = exited_within(&mut stand_in)?;
        stand_in.kill()?;
        stand_in.wait()?;

        let _stopped = stopped?;
        anyhow::ensure!(
            !exited,
            "maintenance killed a process that only reuses the recorded PID"
        );
        Ok(())
    }
}
