use anyhow::Error;

#[cfg(target_os = "macos")]
pub(super) fn service_target() -> String {
    format!("system/{}", clash_verge_service_ipc::MACOS_SERVICE_ID)
}

pub(super) fn service_loaded(exit_code: Option<i32>, diagnostic: &str) -> Result<bool, Error> {
    match exit_code {
        Some(0) => Ok(true),
        Some(113) if diagnostic.contains("Could not find service") => Ok(false),
        _ => Err(anyhow::anyhow!(
            "Unexpected launchctl service probe result (exit code: {:?}): {}",
            exit_code,
            diagnostic
        )),
    }
}

#[cfg(target_os = "macos")]
pub(super) fn bootout(debug: bool) -> Result<(), Error> {
    let target = service_target();
    if debug {
        println!("Executing: launchctl print {target}");
    }

    let output = std::process::Command::new("launchctl")
        .args(["print", &target])
        .output()
        .map_err(|e| anyhow::anyhow!("Failed to probe launchd service: {}", e))?;
    let diagnostic = format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    if service_loaded(output.status.code(), &diagnostic)? {
        super::shared::run_command("launchctl", &["bootout", &target], debug)?;
    }
    Ok(())
}
