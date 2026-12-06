//! Privileged maintenance shared by the installer and uninstaller binaries.

use anyhow::Error;

// Runtime execution locks were removed; only uninstall and upgrade cleanup need the old path.
pub(crate) struct LegacyExecutionLockCleanup;

impl Drop for LegacyExecutionLockCleanup {
    fn drop(&mut self) {
        #[cfg(unix)]
        let root = std::path::PathBuf::from("/tmp");
        #[cfg(windows)]
        let root = {
            use std::os::windows::ffi::OsStringExt as _;
            use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
            let mut buffer = vec![0u16; 32768];
            let size = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
            if size == 0 || size >= buffer.len() {
                return;
            }
            std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..size])).join("Temp")
        };
        #[cfg(feature = "test")]
        let path = root.join("clash-verge-service.core-execution-test.lock");
        #[cfg(not(feature = "test"))]
        let path = root.join("clash-verge-service.core-execution.lock");
        #[cfg(unix)]
        let _guard = {
            use std::os::unix::fs::OpenOptionsExt as _;
            let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(platform_lib::O_NOFOLLOW | platform_lib::O_NONBLOCK)
                .open(&path)
            else {
                return;
            };
            if !file.metadata().is_ok_and(|metadata| metadata.is_file()) || file.try_lock().is_err() {
                return;
            }
            file
        };
        let _ = std::fs::remove_file(path);
    }
}

pub(crate) fn enter_repair_gate() -> Result<clash_verge_service_ipc::ServiceRepairGate, Error> {
    match clash_verge_service_ipc::acquire_service_repair_gate()? {
        Some(gate) => Ok(gate),
        None => {
            eprintln!("Service repair is already in progress");
            std::process::exit(clash_verge_service_ipc::REPAIR_IN_PROGRESS_EXIT_CODE);
        }
    }
}

pub(crate) fn run_maintenance_if_requested() -> Result<bool, Error> {
    if !std::env::args_os().any(|argument| argument == "--cleanup-stale-owners") {
        return Ok(false);
    }
    let removed = clash_verge_service_ipc::cleanup_stale_owner_state()?;
    println!("Removed {} stale owner state directories", removed.len());
    Ok(true)
}

#[cfg(target_os = "macos")]
pub(crate) fn launchd_service_target() -> String {
    format!("system/{}", clash_verge_service_ipc::MACOS_SERVICE_ID)
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, PartialEq, Eq)]
enum LaunchdInstallPlan {
    SkipBootout,
    Bootout,
}

#[cfg(any(target_os = "macos", test))]
fn classify_launchd_service_probe(exit_code: Option<i32>, diagnostic: &str) -> Result<LaunchdInstallPlan, Error> {
    match exit_code {
        Some(0) => Ok(LaunchdInstallPlan::Bootout),
        Some(113) if diagnostic.contains("Could not find service") => Ok(LaunchdInstallPlan::SkipBootout),
        _ => Err(anyhow::anyhow!(
            "Unexpected launchctl service probe result (exit code: {:?}): {}",
            exit_code,
            diagnostic
        )),
    }
}

#[cfg(target_os = "macos")]
fn probe_launchd_service(debug: bool) -> Result<LaunchdInstallPlan, Error> {
    if debug {
        println!("Executing: launchctl print {}", launchd_service_target());
    }

    let output = std::process::Command::new("launchctl")
        .args(["print", &launchd_service_target()])
        .output()
        .map_err(|e| anyhow::anyhow!("Failed to probe launchd service: {}", e))?;
    let diagnostic = format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    classify_launchd_service_probe(output.status.code(), &diagnostic)
}

#[cfg(target_os = "macos")]
pub(crate) fn bootout_launchd_service(debug: bool) -> Result<(), Error> {
    if probe_launchd_service(debug)? == LaunchdInstallPlan::Bootout {
        run_command("launchctl", &["bootout", &launchd_service_target()], debug)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn stop_linux_service(openrc: bool, debug: bool) -> Result<(), Error> {
    let unit = format!("{}.service", clash_verge_service_ipc::SERVICE_SLUG);
    if openrc {
        if openrc_script_path().try_exists()?
            || std::path::Path::new("/run/openrc/started")
                .join(clash_verge_service_ipc::SERVICE_SLUG)
                .try_exists()?
        {
            run_command("rc-service", &[clash_verge_service_ipc::SERVICE_SLUG, "stop"], debug)?;
        }
    } else {
        if let Err(stop) = run_command("systemctl", &["stop", &unit], debug) {
            let status = std::process::Command::new("systemctl")
                .args(["show", "--property=LoadState,ActiveState", &unit])
                .output()?;
            let properties = String::from_utf8_lossy(&status.stdout);
            if !(status.status.success() || status.status.code() == Some(4))
                || !properties.lines().any(|line| line == "LoadState=not-found")
                || !properties.lines().any(|line| line == "ActiveState=inactive")
            {
                return Err(stop);
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn uninstall_old_service() -> Result<(), Error> {
    use std::path::Path;

    let target_binary_path = "/Library/PrivilegedHelperTools/io.github.clashverge.helper";
    let plist_file = "/Library/LaunchDaemons/io.github.clashverge.helper.plist";

    run_command("launchctl", &["stop", "io.github.clashverge.helper"], false)?;
    run_command("launchctl", &["bootout", "system", plist_file], false)?;
    run_command("launchctl", &["disable", "system/io.github.clashverge.helper"], false)?;

    if Path::new(plist_file).exists() {
        std::fs::remove_file(plist_file).map_err(|e| anyhow::anyhow!("Failed to remove plist file: {}", e))?;
    }

    if Path::new(target_binary_path).exists() {
        std::fs::remove_file(target_binary_path)
            .map_err(|e| anyhow::anyhow!("Failed to remove service binary: {}", e))?;
    }

    Ok(())
}

/// OpenRC manages the service when the system was not booted by systemd.
#[cfg(target_os = "linux")]
pub(crate) fn openrc_booted() -> bool {
    !std::path::Path::new("/run/systemd/system").exists() && std::path::Path::new("/run/openrc").exists()
}

#[cfg(target_os = "linux")]
pub(crate) fn openrc_script_path() -> std::path::PathBuf {
    std::path::Path::new("/etc/init.d").join(clash_verge_service_ipc::SERVICE_SLUG)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn run_command(cmd: &str, args: &[&str], debug: bool) -> Result<(), Error> {
    if debug {
        println!("Executing: {} {}", cmd, args.join(" "));
    }

    let output = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("Failed to execute '{}': {}", cmd, e))?;

    if output.status.success() {
        return Ok(());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if debug {
        eprintln!(
            "Command failed (status: {}):\nstdout: {}\nstderr: {}",
            output.status, stdout, stderr
        );
    }

    Err(anyhow::anyhow!(
        "Command '{}' failed (status: {}):\nstdout: {}\nstderr: {}",
        cmd,
        output.status,
        stdout,
        stderr
    ))
}

/// Names the Windows Firewall rule that admits the approved copy of `core`.
#[cfg(windows)]
pub(crate) fn core_firewall_rule_name(core: &std::path::Path) -> Result<String, Error> {
    use anyhow::Context as _;

    let name = core.file_name().context("core path has no file name")?;
    Ok(format!(
        "{} core ({})",
        clash_verge_service_ipc::SERVICE_DISPLAY_NAME,
        name.to_string_lossy()
    ))
}

/// Survives removal of `cores`, so a later uninstall can retry failed rule deletions.
#[cfg(windows)]
pub(crate) fn core_firewall_records(cores: &std::path::Path) -> std::path::PathBuf {
    cores.with_file_name("core-firewall-rules")
}

#[cfg(windows)]
pub(crate) fn record_core_firewall_rule(core: &std::path::Path) -> Result<(), Error> {
    use anyhow::Context as _;

    // Record before changing the firewall. Independent empty files cannot truncate an
    // existing inventory if the installer crashes. The parent is installer-protected.
    let records = core_firewall_records(core.parent().context("core path has no parent")?);
    std::fs::create_dir_all(&records).context("failed to create firewall cleanup records")?;
    let record = records.join(core.file_name().context("core path has no file name")?);
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&record) {
        Ok(file) => file.sync_all().context("failed to persist firewall cleanup record"),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error).context("failed to record firewall cleanup obligation"),
    }
}

#[cfg(windows)]
fn netsh_path() -> Result<std::path::PathBuf, Error> {
    use std::os::windows::ffi::OsStringExt as _;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    // The caller controls inherited environment variables, including SystemRoot and PATH.
    // Ask Windows instead. WOW64 may redirect this to its own system netsh, which also
    // supports advfirewall; no filesystem-redirection override is needed.
    let mut buffer = vec![0_u16; 260];
    loop {
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if length == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if length < buffer.len() {
            return Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length])).join("netsh.exe"));
        }
        buffer.resize(length, 0);
    }
}

/// Runs `netsh advfirewall firewall` with `arguments`, failing on a non-zero exit.
///
/// netsh prints localized text only, so callers can react to the status alone.
#[cfg(windows)]
pub(crate) fn netsh_firewall(arguments: &[&str]) -> Result<(), Error> {
    use anyhow::Context as _;
    use std::os::windows::process::CommandExt as _;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let netsh = netsh_path().context("failed to locate the Windows system netsh")?;
    let output = std::process::Command::new(&netsh)
        .args(["advfirewall", "firewall"])
        .args(arguments)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("failed to run {}", netsh.display()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(anyhow::anyhow!(
        "netsh advfirewall firewall {} failed (status: {}): {} {}",
        arguments.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

#[cfg(all(windows, test))]
mod tests {
    #[test]
    fn netsh_ignores_caller_system_root() -> anyhow::Result<()> {
        const EXPECTED: &str = "CVR_TEST_EXPECTED_NETSH";
        if let Some(expected) = std::env::var_os(EXPECTED) {
            assert_eq!(super::netsh_path()?, std::path::PathBuf::from(expected));
            return Ok(());
        }
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "shared::tests::netsh_ignores_caller_system_root"])
            .env(EXPECTED, super::netsh_path()?)
            .env("SystemRoot", std::env::temp_dir().join("caller controlled (windows)"))
            .status()?;
        assert!(status.success());
        Ok(())
    }
}

#[cfg(test)]
mod launchd_tests {
    #[test]
    fn missing_launchd_service_skips_bootout() {
        let plan = super::classify_launchd_service_probe(
            Some(113),
            "Could not find service \"io.github.clash-verge-rev.clash-verge-rev.service\" in domain for system",
        )
        .unwrap();

        assert_eq!(plan, super::LaunchdInstallPlan::SkipBootout);
    }

    #[test]
    fn loaded_launchd_service_runs_bootout() {
        let plan = super::classify_launchd_service_probe(Some(0), "").unwrap();

        assert_eq!(plan, super::LaunchdInstallPlan::Bootout);
    }

    #[test]
    fn unexpected_launchd_exit_is_an_error() {
        let result = super::classify_launchd_service_probe(Some(5), "Could not find service");

        assert!(result.is_err());
    }

    #[test]
    fn unexpected_launchd_diagnostic_is_an_error() {
        let result = super::classify_launchd_service_probe(Some(113), "Operation not permitted");

        assert!(result.is_err());
    }
}
