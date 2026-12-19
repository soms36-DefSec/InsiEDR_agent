use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEPLOY_BATCH_FILES: &[&str] = &["install.bat", "start.bat", "status.bat", "uninstall.bat"];

fn package_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy")
        .join("InsiEDR-Package")
}

fn read_batch_bytes(name: &str) -> Vec<u8> {
    let path = package_dir().join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()))
}

fn read_batch_text(name: &str) -> String {
    let path = package_dir().join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()))
}

/// Extracts every `powershell ... -Command "..."` payload from a Windows `.bat` script.
/// Handles `\"` escaping inside double-quoted `-Command` arguments as parsed by PowerShell's CLI.
fn extract_powershell_command_blocks(script: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    for (idx, line) in script.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with("::") || trimmed.to_ascii_lowercase().starts_with("rem ") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let mut search_from = 0usize;
        while let Some(ps_rel) = lower[search_from..].find("powershell") {
            let ps_idx = search_from + ps_rel;
            let after_ps = &lower[ps_idx..];
            if let Some(cmd_rel) = after_ps.find("-command") {
                let mut cursor = ps_idx + cmd_rel + "-command".len();
                let bytes = line.as_bytes();
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'"' {
                    cursor += 1;
                    let mut payload = String::new();
                    let mut closed = false;
                    while cursor < bytes.len() {
                        if bytes[cursor] == b'\\'
                            && cursor + 1 < bytes.len()
                            && bytes[cursor + 1] == b'"'
                        {
                            payload.push('"');
                            cursor += 2;
                            continue;
                        }
                        if bytes[cursor] == b'"' {
                            closed = true;
                            cursor += 1;
                            break;
                        }
                        let ch = line[cursor..].chars().next().unwrap();
                        payload.push(ch);
                        cursor += ch.len_utf8();
                    }
                    assert!(
                        closed,
                        "Unterminated powershell -Command \"...\" string on line {line_no}: {line}"
                    );
                    blocks.push((line_no, payload));
                    search_from = cursor;
                    continue;
                }
            }
            search_from = ps_idx + "powershell".len();
        }
    }
    blocks
}

fn is_valid_delayed_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Checks unescaped `!` characters on a single batch line in an `EnableDelayedExpansion` script.
/// Returns `Ok(())` if all paired unescaped `!` form valid `!VAR!` expansions.
fn validate_delayed_expansion_line(line: &str) -> Result<(), String> {
    let trimmed = line.trim_start();
    if trimmed.starts_with("::") || trimmed.to_ascii_lowercase().starts_with("rem ") {
        return Ok(());
    }

    let chars: Vec<char> = line.chars().collect();
    let mut unescaped_positions = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == '^' && chars[i + 1] == '^' && chars[i + 2] == '!' {
            // In EnableDelayedExpansion, `^^!` escapes a literal `!`:
            // Phase 1 parses `^^` -> `^`, leaving `^!` for Phase 3 -> literal `!`.
            i += 3;
            continue;
        }
        if chars[i] == '^' {
            // Caret escapes the next character (including `^`).
            i += 2;
            continue;
        }
        if chars[i] == '!' {
            unescaped_positions.push(i);
        }
        i += 1;
    }

    if unescaped_positions.len() < 2 {
        return Ok(());
    }
    if !unescaped_positions.len().is_multiple_of(2) {
        return Err(format!(
            "Odd number ({}) of unescaped '!' characters on EnableDelayedExpansion line: {line}",
            unescaped_positions.len()
        ));
    }

    for pair in unescaped_positions.as_chunks::<2>().0 {
        let start = pair[0] + 1;
        let end = pair[1];
        let inner: String = chars[start..end].iter().collect();
        if !is_valid_delayed_var_name(&inner) {
            return Err(format!(
                "Unintended paired unescaped '!' span '!{inner}!' on line: {line}"
            ));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Batch File Encoding & Syntax Integrity
// ---------------------------------------------------------------------------

#[test]
fn deploy_batch_files_use_crlf_with_zero_lf_only_lines() {
    for name in DEPLOY_BATCH_FILES {
        let bytes = read_batch_bytes(name);
        assert!(!bytes.is_empty(), "{name} must not be empty");

        let mut crlf_count = 0usize;
        let mut lf_only_lines = Vec::new();
        let mut line_no = 1usize;

        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                if idx > 0 && bytes[idx - 1] == b'\r' {
                    crlf_count += 1;
                } else {
                    lf_only_lines.push(line_no);
                }
                line_no += 1;
            }
        }

        assert!(crlf_count > 0, "{name} must contain CRLF line endings");
        assert!(
            lf_only_lines.is_empty(),
            "{name} has LF-only line endings at lines {lf_only_lines:?} (expected 0)"
        );
    }
}

#[test]
fn validate_delayed_expansion_line_handles_escaped_double_caret_bangs_and_rejects_unintended_bangs()
{
    assert!(
        validate_delayed_expansion_line(
            "echo [^^!] WARNING: sc delete InsiEDR returned code !SC_DEL_ERR! ^(service may be marked for deletion on reboot^)."
        )
        .is_ok(),
        "^^! must be treated as an escaped literal '!' alongside valid !VAR! expansions"
    );

    assert!(validate_delayed_expansion_line(
        "echo [-] ERROR: Administrator privileges required^^!"
    )
    .is_ok());

    assert!(
        validate_delayed_expansion_line("echo !oops invalid!").is_err(),
        "unintended paired bangs spanning non-identifier text must be rejected"
    );

    assert!(
        validate_delayed_expansion_line("echo [^^!] !SC_DEL_ERR! oops!").is_err(),
        "odd number of unescaped '!' characters after ^^! must be rejected"
    );

    assert!(
        validate_delayed_expansion_line("echo !!").is_err(),
        "empty paired '!!' must be rejected"
    );
}

#[test]
fn package_sha256sums_matches_existing_binaries() {
    let pkg_dir = package_dir();
    let sums_path = pkg_dir.join("SHA256SUMS.txt");
    if !sums_path.exists() {
        return;
    }

    let raw = fs::read_to_string(&sums_path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", sums_path.display()));
    let entries: Vec<(&str, &str)> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|line| {
            let mut parts = line.split_whitespace();
            let expected_hex = parts
                .next()
                .unwrap_or_else(|| panic!("Missing hash in SHA256SUMS.txt line: {line}"));
            let filename = parts
                .next()
                .unwrap_or_else(|| panic!("Missing filename in SHA256SUMS.txt line: {line}"));
            assert!(
                parts.next().is_none(),
                "Unexpected extra tokens in SHA256SUMS.txt line: {line}"
            );
            assert_eq!(
                expected_hex.len(),
                64,
                "Expected 64-char SHA-256 hex digest for {filename}, got {expected_hex:?}"
            );
            assert!(
                expected_hex.chars().all(|c| c.is_ascii_hexdigit()),
                "Non-hex SHA-256 digest for {filename}: {expected_hex:?}"
            );
            (expected_hex, filename)
        })
        .collect();

    assert!(
        !entries.is_empty(),
        "SHA256SUMS.txt must contain at least one entry when present"
    );

    let any_binary_present = entries
        .iter()
        .any(|(_, filename)| pkg_dir.join(filename).exists());
    if !any_binary_present {
        // CI source-only checkout without built binaries in deploy/InsiEDR-Package.
        return;
    }

    for (expected_hex, filename) in entries {
        let bin_path = pkg_dir.join(filename);
        let bytes = fs::read(&bin_path).unwrap_or_else(|e| {
            panic!(
                "SHA256SUMS.txt lists {} but reading it failed: {e}",
                bin_path.display()
            )
        });
        let digest = Sha256::digest(&bytes);
        let actual_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual_hex,
            expected_hex.to_ascii_lowercase(),
            "SHA-256 mismatch for {}: expected {expected_hex}, got {actual_hex}",
            bin_path.display()
        );
    }
}

#[test]
fn delayed_expansion_scripts_have_no_unintended_paired_bangs() {
    for name in ["install.bat", "uninstall.bat"] {
        let text = read_batch_text(name);
        assert!(
            text.to_ascii_lowercase()
                .contains("setlocal enabledelayedexpansion"),
            "{name} expected EnableDelayedExpansion"
        );
        for (idx, line) in text.lines().enumerate() {
            if let Err(err) = validate_delayed_expansion_line(line) {
                panic!("{name}:{}: {err}", idx + 1);
            }
        }
    }
}

#[test]
fn embedded_powershell_blocks_parse_cleanly_with_powershell_ast() {
    let expected_min_blocks = [
        ("install.bat", 7usize),
        ("start.bat", 2usize),
        ("status.bat", 1usize),
        ("uninstall.bat", 4usize),
    ];

    for (name, min_blocks) in expected_min_blocks {
        let text = read_batch_text(name);
        let blocks = extract_powershell_command_blocks(&text);
        assert!(
            blocks.len() >= min_blocks,
            "{name}: expected at least {min_blocks} embedded PowerShell blocks, found {}",
            blocks.len()
        );

        for (line_no, ps_snippet) in blocks {
            let ast_checker = "$script = [Console]::In.ReadToEnd(); \
                $tokens = $null; $errors = $null; \
                [void][System.Management.Automation.Language.Parser]::ParseInput($script, [ref]$tokens, [ref]$errors); \
                if ($errors -and $errors.Count -gt 0) { \
                    $errors | ForEach-Object { [Console]::Error.WriteLine($_.ToString()) }; \
                    exit 1 \
                }; \
                exit 0";

            let mut child = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", ast_checker])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| {
                    panic!("Failed to spawn powershell.exe for {name}:{line_no}: {e}")
                });

            child
                .stdin
                .as_mut()
                .expect("stdin pipe")
                .write_all(ps_snippet.as_bytes())
                .unwrap();

            let output = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "{name}:{line_no} PowerShell AST parse failed (exit {:?}):\nstderr: {stderr}\nsnippet: {ps_snippet}",
                output.status.code()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Lifecycle & Gap-Fix Contracts in .bat Scripts
// ---------------------------------------------------------------------------

fn strip_batch_comments(script: &str) -> String {
    script
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("::") && !trimmed.to_ascii_lowercase().starts_with("rem ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn install_bat_enforces_lifecycle_order_task_settings_and_sastra_invariants() {
    let install = read_batch_text("install.bat");
    let install_code_lower = strip_batch_comments(&install).to_ascii_lowercase();

    let reg_pos = install
        .find("Register-ScheduledTask -TaskName 'InsiEDR-Broker'")
        .expect("install.bat must register InsiEDR-Broker scheduled task");
    let sc_start_pos = install
        .find("sc start InsiEDR")
        .expect("install.bat must start InsiEDR service");
    assert!(
        reg_pos < sc_start_pos,
        "install.bat must register InsiEDR-Broker before 'sc start InsiEDR'"
    );

    assert!(
        !install_code_lower.contains("start-scheduledtask"),
        "install.bat must NOT invoke Start-ScheduledTask"
    );

    for required in [
        "-AtLogOn",
        "S-1-5-32-545",
        "Limited",
        "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)",
    ] {
        assert!(
            install.contains(required),
            "install.bat missing required InsiEDR-Broker task configuration: {required}"
        );
    }

    let pushd_sys32_pos = install
        .find("pushd \"%SystemRoot%\\System32\"")
        .expect("install.bat must pushd %SystemRoot%\\System32 before self-check");
    let self_check_pos = install
        .find("insiedr-service.exe\" --self-check")
        .expect("install.bat must run insiedr-service.exe --self-check");
    assert!(
        pushd_sys32_pos < self_check_pos && self_check_pos < sc_start_pos,
        "install.bat must run insiedr-service.exe --self-check from System32 before sc start InsiEDR"
    );

    assert!(
        install.contains("insiedr-updater.exe\" --check-brokers --service-name InsiEDR --wait-secs 15"),
        "install.bat must invoke insiedr-updater.exe --check-brokers --service-name InsiEDR --wait-secs 15"
    );

    // Verify sastraserver baseline invariants in deploy/InsiEDR-Package/agent_config.json
    let cfg_path = package_dir().join("agent_config.json");
    let cfg_raw = fs::read_to_string(&cfg_path).expect("read package agent_config.json");
    let cfg: Value = serde_json::from_str(&cfg_raw).expect("parse package agent_config.json");
    assert_eq!(
        cfg["server_url"].as_str(),
        Some("http://172.16.22.198:80"),
        "sastraserver server_url must be preserved"
    );
    assert_eq!(
        cfg["crypto_scheme"].as_str(),
        Some("aes-256-gcm"),
        "sastraserver crypto_scheme must be aes-256-gcm"
    );
    assert_eq!(
        cfg["egress_profile"].as_str(),
        Some("default"),
        "sastraserver egress_profile must remain default"
    );
    assert_eq!(cfg["aes_key_base64"].as_str(), Some(""));
    assert_eq!(cfg["agent_token"].as_str(), Some(""));
    assert_eq!(cfg["enrollment_token"].as_str(), Some(""));

    // Confirm install.bat still auto-loads site.key / tokens and merges egress_profile
    for key_token in [
        "site.key",
        "agent.token",
        "enrollment.token",
        "egress_profile",
    ] {
        assert!(
            install.contains(key_token),
            "install.bat must preserve sastraserver {key_token} handling"
        );
    }
}

#[test]
fn start_bat_enforces_check_order_missing_updater_fail_and_startname_check() {
    let start = read_batch_text("start.bat");
    let start_lower = strip_batch_comments(&start).to_ascii_lowercase();

    let svc_check_pos = start
        .find("insiedr-updater.exe\" --check-service")
        .expect("start.bat must run insiedr-updater.exe --check-service");
    let broker_check_pos = start
        .find("--check-brokers --service-name InsiEDR --wait-secs 15")
        .expect("start.bat must run --check-brokers --service-name InsiEDR --wait-secs 15");
    assert!(
        svc_check_pos < broker_check_pos,
        "start.bat must run --check-service BEFORE --check-brokers"
    );

    let missing_updater_pos = start
        .find("if not exist \"C:\\Program Files\\InsiEDR\\insiedr-updater.exe\"")
        .expect("start.bat must guard against missing insiedr-updater.exe");
    assert!(missing_updater_pos < svc_check_pos);
    let after_missing = &start[missing_updater_pos..svc_check_pos];
    assert!(
        after_missing.contains("exit /b 1"),
        "start.bat must exit /b 1 when insiedr-updater.exe is missing"
    );

    let after_svc_check = &start[svc_check_pos..broker_check_pos];
    assert!(
        after_svc_check.contains("if %errorlevel% neq 0") && after_svc_check.contains("exit /b 1"),
        "start.bat must exit /b 1 when --check-service fails"
    );

    assert!(
        !start_lower.contains("start-scheduledtask"),
        "start.bat must NOT invoke Start-ScheduledTask"
    );
    assert!(
        start.contains("^(NT AUTHORITY\\\\)?LocalSystem$"),
        "start.bat must check StartName using ^(NT AUTHORITY\\\\)?LocalSystem$ pattern"
    );
    assert!(
        start.contains("-notmatch '^(NT AUTHORITY\\\\)?LocalSystem$'"),
        "start.bat must use case-insensitive PowerShell -notmatch for StartName check"
    );
}

#[test]
fn status_bat_enforces_unprivileged_check_task_distinction_and_exit_contract() {
    let status = read_batch_text("status.bat");
    let status_lower = status.to_ascii_lowercase();

    assert!(
        !status_lower.contains("net session"),
        "status.bat must not require Administrator elevation (net session)"
    );

    assert!(
        status.contains("sc query InsiEDR"),
        "status.bat must run 'sc query InsiEDR'"
    );
    assert!(
        status.contains("set \"SC_ERR=%errorlevel%\"")
            && status.contains("if %SC_ERR% neq 0")
            && status.contains("exit /b 1"),
        "status.bat must capture sc query InsiEDR exit code and exit /b 1 on failure"
    );

    assert!(
        status.contains("Get-ScheduledTask -TaskName 'InsiEDR-Broker'")
            && (status.contains("UnauthorizedAccessException") || status.contains("PermissionDenied"))
            && status.contains("ObjectNotFound"),
        "status.bat must inspect InsiEDR-Broker task and distinguish AccessDenied from missing task"
    );

    assert!(
        status.contains("if not exist \"C:\\Program Files\\InsiEDR\\insiedr-updater.exe\"")
            && status.contains("Missing C:\\Program Files\\InsiEDR\\insiedr-updater.exe"),
        "status.bat must require insiedr-updater.exe"
    );

    assert!(
        status.contains("--check-brokers") && status.contains("--check-service"),
        "status.bat must invoke both --check-brokers and --check-service"
    );

    assert!(
        status.contains("if %SVC_ERR% neq 0 exit /b 1")
            && status.contains("if \"%BROKER_ERR%\"==\"4\" exit /b 1")
            && status.contains("if \"%BROKER_ERR%\"==\"5\" exit /b 1"),
        "status.bat must exit 1 on failed --check-service or Session 0 broker (BROKER_ERR == 4 or 5)"
    );
}

#[test]
fn uninstall_bat_deletes_broker_task_before_taskkill() {
    let uninstall = read_batch_text("uninstall.bat");
    let del_task_pos = uninstall
        .find("schtasks /delete /tn \"InsiEDR-Broker\"")
        .expect("uninstall.bat must delete InsiEDR-Broker scheduled task");
    let taskkill_pos = uninstall
        .find("taskkill /F /IM insiedr-broker.exe")
        .expect("uninstall.bat must terminate insiedr-broker.exe");
    assert!(
        del_task_pos < taskkill_pos,
        "uninstall.bat must delete InsiEDR-Broker scheduled task BEFORE taskkill /F /IM insiedr-broker.exe"
    );
}

#[test]
fn deploy_batch_files_do_not_depend_on_query_session_or_quser() {
    for name in DEPLOY_BATCH_FILES {
        let lower = read_batch_text(name).to_ascii_lowercase();
        assert!(
            !lower.contains("query session"),
            "{name} must not depend on 'query session'"
        );
        assert!(
            !lower.contains("quser"),
            "{name} must not depend on 'quser'"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Black-Box CLI Tests for insiedr-updater & insiedr-broker
// ---------------------------------------------------------------------------

#[test]
fn updater_check_brokers_rejects_invalid_and_out_of_range_wait_secs_with_exit_2() {
    let updater = env!("CARGO_BIN_EXE_insiedr-updater");

    let invalid = Command::new(updater)
        .args(["--check-brokers", "--wait-secs", "invalid"])
        .output()
        .expect("spawn insiedr-updater --check-brokers --wait-secs invalid");
    assert_eq!(
        invalid.status.code(),
        Some(2),
        "Expected exit 2 for --wait-secs invalid, got {:?}; stderr: {}",
        invalid.status.code(),
        String::from_utf8_lossy(&invalid.stderr)
    );

    let out_of_range = Command::new(updater)
        .args(["--check-brokers", "--wait-secs", "99"])
        .output()
        .expect("spawn insiedr-updater --check-brokers --wait-secs 99");
    assert_eq!(
        out_of_range.status.code(),
        Some(2),
        "Expected exit 2 for --wait-secs 99 (allowed range 0..60), got {:?}; stdout: {}; stderr: {}",
        out_of_range.status.code(),
        String::from_utf8_lossy(&out_of_range.stdout),
        String::from_utf8_lossy(&out_of_range.stderr)
    );
}

#[test]
fn updater_check_brokers_json_emits_single_valid_json_object_and_expected_exit_code() {
    let updater = env!("CARGO_BIN_EXE_insiedr-updater");

    let out = Command::new(updater)
        .args(["--check-brokers", "--json", "--wait-secs", "0"])
        .output()
        .expect("spawn insiedr-updater --check-brokers --json --wait-secs 0");

    let code = out.status.code().expect("exit code");
    let valid_codes: HashSet<i32> = [0, 3, 4, 5].into_iter().collect();
    assert!(
        valid_codes.contains(&code),
        "Expected exit code in {{0, 3, 4, 5}}, got {code}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).expect("UTF-8 stdout");
    let trimmed = stdout.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "Expected single JSON object on stdout, got: {stdout:?}"
    );
    assert_eq!(
        trimmed.lines().count(),
        1,
        "Expected single-line JSON output with no mixed status lines, got: {stdout:?}"
    );

    let parsed: Value = serde_json::from_str(trimmed)
        .unwrap_or_else(|e| panic!("stdout was not valid JSON ({e}): {stdout:?}"));
    assert!(parsed.is_object(), "Expected JSON object, got: {parsed}");
    assert_eq!(
        parsed["exit_code"].as_i64(),
        Some(i64::from(code)),
        "JSON exit_code field must match process exit code"
    );
}

#[test]
fn updater_rejects_help_and_unknown_flags_with_exit_2() {
    let updater = env!("CARGO_BIN_EXE_insiedr-updater");

    let help = Command::new(updater)
        .args(["--check-brokers", "--help"])
        .output()
        .expect("spawn insiedr-updater --check-brokers --help");
    assert_eq!(
        help.status.code(),
        Some(2),
        "Expected exit 2 for --check-brokers --help, got {:?}",
        help.status.code()
    );

    let bogus_sub = Command::new(updater)
        .args(["--check-brokers", "--bogus"])
        .output()
        .expect("spawn insiedr-updater --check-brokers --bogus");
    assert_eq!(
        bogus_sub.status.code(),
        Some(2),
        "Expected exit 2 for --check-brokers --bogus, got {:?}",
        bogus_sub.status.code()
    );

    let bogus_top = Command::new(updater)
        .args(["--bogus"])
        .output()
        .expect("spawn insiedr-updater --bogus");
    assert_eq!(
        bogus_top.status.code(),
        Some(2),
        "Expected exit 2 for --bogus, got {:?}",
        bogus_top.status.code()
    );
}

#[test]
fn broker_black_box_exits_cleanly_on_session_zero_or_mutex_contention() {
    use insiedr_core::core::session::get_current_process_session_id;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::CreateMutexW;

    struct MutexGuard(Option<HANDLE>);
    impl Drop for MutexGuard {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    let broker = env!("CARGO_BIN_EXE_insiedr-broker");
    let sid = get_current_process_session_id();

    let _guard = if sid > 0 {
        let name = format!("Local\\InsiEDR-Broker-Session-{sid}");
        let name_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let h = unsafe { CreateMutexW(None, false, PCWSTR(name_w.as_ptr())) }
            .expect("CreateMutexW for session broker guard");
        MutexGuard(Some(h))
    } else {
        MutexGuard(None)
    };

    let mut child = Command::new(broker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn insiedr-broker");

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait insiedr-broker") {
            break Some(st);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let st = status.expect(
        "insiedr-broker must exit promptly in Session 0 or under mutex contention (not hang)",
    );
    if sid == 0 {
        assert_eq!(
            st.code(),
            Some(1),
            "insiedr-broker must exit 1 in Session 0"
        );
    } else {
        assert_eq!(
            st.code(),
            Some(0),
            "insiedr-broker must exit 0 cleanly when session mutex is already held"
        );
    }
}
