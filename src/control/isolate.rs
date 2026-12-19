use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;

use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

static ISOLATION_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Extracts clean IP or hostname from a URL or socket address (e.g. "https://192.168.1.5:8080/api" -> "192.168.1.5", "http://[::1]:5000" -> "::1")
pub fn extract_ip_or_host(input: &str) -> &str {
    let mut s = input.trim();
    if let Some(pos) = s.find("://") {
        s = &s[pos + 3..];
    }
    if let Some(pos) = s.find('/') {
        s = &s[..pos];
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let inner = &rest[..end];
            return if inner.is_empty() { "127.0.0.1" } else { inner };
        }
    }
    if s.matches(':').count() == 1 {
        if let Some(pos) = s.find(':') {
            s = &s[..pos];
        }
    }
    if s.is_empty() {
        "127.0.0.1"
    } else {
        s
    }
}

fn netsh_error(out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    match (stderr.is_empty(), stdout.is_empty()) {
        (false, false) => format!("{stderr} | {stdout}"),
        (false, true) => stderr,
        (true, false) => stdout,
        (true, true) => format!("netsh exited with status {}", out.status),
    }
}

fn run_netsh(args: &[&str]) -> Result<(), String> {
    let out = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed executing netsh: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(netsh_error(&out))
    }
}

/// Spawns a background fail-safe timer that automatically unisolates the endpoint
/// if management communication is severed and no manual unisolate command arrives.
pub fn schedule_auto_rollback(timeout_secs: u64) {
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(timeout_secs));
        if ISOLATION_ACTIVE.load(Ordering::SeqCst) {
            eprintln!("[Failsafe] Auto-rollback timer expired ({timeout_secs}s). Restoring network to prevent lockout.");
            let _ = unisolate_host();
        }
    });
}

/// Call once at service start. A restart loses the release timer while the firewall rules stay,
/// which would leave the PC cut off for good.
pub fn resume_after_restart() {
    let isolated = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            "name=InsiEDR_Isolation_AllowServer",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|out| out.status.success());
    if isolated {
        eprintln!("[Failsafe] This PC is still isolated from before the restart; the release timer starts again");
        ISOLATION_ACTIVE.store(true, Ordering::SeqCst);
        schedule_auto_rollback(600);
    }
}

/// Isolates the endpoint network by setting default-drop outbound policy and allowing only InsiEDR server traffic.
pub fn isolate_host(server_target: &str) -> Result<(), String> {
    let target_ip = extract_ip_or_host(server_target);

    // netsh advfirewall strictly requires numerical IP or subnet; resolve hostnames/localhost
    let resolved_ip = if target_ip.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else if target_ip.parse::<std::net::IpAddr>().is_ok() {
        target_ip.to_string()
    } else {
        use std::net::ToSocketAddrs;
        format!("{target_ip}:443")
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .map(|sa| sa.ip().to_string())
            .ok_or_else(|| {
                format!("Cannot resolve server '{target_ip}'; isolating now would cut it off too")
            })?
    };

    // 1. Delete prior isolation rules if present
    let rules = [
        "InsiEDR_Isolation_AllowServer",
        "InsiEDR_Isolation_AllowServer_In",
        "InsiEDR_Isolation_AllowDHCP_Out",
        "InsiEDR_Isolation_AllowDHCP_In",
        "InsiEDR_Isolation_AllowDNS_Out",
        "InsiEDR_Isolation_AllowLoopback_Out",
        "InsiEDR_Isolation_AllowLoopback_In",
        "InsiEDR_Isolation_BlockAll",
    ];
    for rule in rules {
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule}"),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    // 2. Add Allow Rules for InsiEDR C2 server (Outbound + Inbound)
    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=InsiEDR_Isolation_AllowServer",
        "dir=out",
        "action=allow",
        "enable=yes",
        &format!("remoteip={resolved_ip}"),
    ])
    .map_err(|e| format!("Failed adding outbound server allow rule: {e}"))?;

    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=InsiEDR_Isolation_AllowServer_In",
        "dir=in",
        "action=allow",
        "enable=yes",
        &format!("remoteip={resolved_ip}"),
    ])
    .map_err(|e| format!("Failed adding inbound server allow rule: {e}"))?;

    // 3. Add Essential Network Rules (DHCP lease preservation + DNS resolution)
    for args in [
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=InsiEDR_Isolation_AllowDHCP_Out",
            "dir=out",
            "action=allow",
            "protocol=UDP",
            "remoteport=67,68",
            "enable=yes",
        ][..],
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=InsiEDR_Isolation_AllowDHCP_In",
            "dir=in",
            "action=allow",
            "protocol=UDP",
            "localport=67,68",
            "enable=yes",
        ][..],
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=InsiEDR_Isolation_AllowDNS_Out",
            "dir=out",
            "action=allow",
            "protocol=UDP",
            "remoteport=53",
            "enable=yes",
        ][..],
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=InsiEDR_Isolation_AllowLoopback_Out",
            "dir=out",
            "action=allow",
            "remoteip=127.0.0.1",
            "enable=yes",
        ][..],
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=InsiEDR_Isolation_AllowLoopback_In",
            "dir=in",
            "action=allow",
            "remoteip=127.0.0.1",
            "enable=yes",
        ][..],
    ] {
        run_netsh(args).map_err(|e| format!("Failed adding essential isolation rule: {e}"))?;
    }

    // 4. Set outbound policy to Block (default drop) across all firewall profiles
    run_netsh(&[
        "advfirewall",
        "set",
        "allprofiles",
        "firewallpolicy",
        "blockinbound,blockoutbound",
    ])
    .map_err(|e| format!("Failed to set isolation firewall policy: {e}"))?;

    ISOLATION_ACTIVE.store(true, Ordering::SeqCst);
    // Schedule 10-minute (600s) fail-safe rollback to prevent permanent lockout
    schedule_auto_rollback(600);

    Ok(())
}

/// Restores normal network connectivity by removing isolation rules and restoring default outbound policy.
pub fn unisolate_host() -> Result<(), String> {
    // 1. Restore standard Windows firewall policy (block inbound, allow outbound)
    run_netsh(&[
        "advfirewall",
        "set",
        "allprofiles",
        "firewallpolicy",
        "blockinbound,allowoutbound",
    ])
    .map_err(|e| format!("Failed restoring default firewall policy: {e}"))?;
    ISOLATION_ACTIVE.store(false, Ordering::SeqCst);

    // 2. Remove temporary isolation rules
    let rules = [
        "InsiEDR_Isolation_AllowServer",
        "InsiEDR_Isolation_AllowServer_In",
        "InsiEDR_Isolation_AllowDHCP_Out",
        "InsiEDR_Isolation_AllowDHCP_In",
        "InsiEDR_Isolation_AllowDNS_Out",
        "InsiEDR_Isolation_AllowLoopback_Out",
        "InsiEDR_Isolation_AllowLoopback_In",
        "InsiEDR_Isolation_BlockAll",
    ];
    for rule in rules {
        let _ = run_netsh(&[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule}"),
        ]);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ip_or_host() {
        assert_eq!(
            extract_ip_or_host("http://192.168.1.50:8080/api"),
            "192.168.1.50"
        );
        assert_eq!(
            extract_ip_or_host("https://edr.corp.internal:443"),
            "edr.corp.internal"
        );
        assert_eq!(extract_ip_or_host("http://[::1]:5000/api"), "::1");
        assert_eq!(extract_ip_or_host("10.0.0.1"), "10.0.0.1");
        assert_eq!(extract_ip_or_host("127.0.0.1:9000"), "127.0.0.1");
        assert_eq!(extract_ip_or_host(""), "127.0.0.1");
    }
}
