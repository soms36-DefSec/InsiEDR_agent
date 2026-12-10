use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, GetLastError, LUID, ERROR_NOT_ALL_ASSIGNED};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Enables a specified Windows privilege (e.g. "SeDebugPrivilege", "SeSecurityPrivilege", "SeBackupPrivilege")
/// for the current process token.
pub fn enable_privilege(privilege_name: &str) -> Result<(), String> {
    let wide_name: Vec<u16> = privilege_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| format!("OpenProcessToken failed: {e}"))?;

        let mut luid = LUID::default();
        let lookup_ok = LookupPrivilegeValueW(
            PCWSTR::null(),
            PCWSTR::from_raw(wide_name.as_ptr()),
            &mut luid,
        );

        if lookup_ok.is_err() {
            let _ = CloseHandle(token);
            return Err(format!("LookupPrivilegeValueW failed for {privilege_name}: {:?}", GetLastError()));
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let adjust_res = AdjustTokenPrivileges(
            token,
            false,
            Some(&tp),
            0,
            None,
            None,
        );

        let last_err = GetLastError();
        let _ = CloseHandle(token);

        adjust_res.map_err(|e| format!("AdjustTokenPrivileges failed for {privilege_name}: {e}"))?;
        if last_err == ERROR_NOT_ALL_ASSIGNED {
            return Err(format!("Privilege {privilege_name} not assigned to calling process token"));
        }
        Ok(())
    }
}

/// Automatically enables all standard enterprise EDR privileges required for full kernel and process visibility.
/// Returns `(enabled, failed)` lists so startup logging reports real privilege state rather than assuming success.
pub fn enable_core_edr_privileges() -> (Vec<&'static str>, Vec<(&'static str, String)>) {
    let mut enabled = Vec::new();
    let mut failed = Vec::new();
    for priv_name in [
        "SeDebugPrivilege",
        "SeSecurityPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        // Lets the service open volume handles for USN change-journal reads.
        "SeManageVolumePrivilege",
    ] {
        match enable_privilege(priv_name) {
            Ok(()) => enabled.push(priv_name),
            Err(e) => failed.push((priv_name, e)),
        }
    }
    (enabled, failed)
}

/// Windows Audit Policy Subcategory GUID: Object Access -> Kernel Object
pub const AUDIT_SUBCATEGORY_KERNEL_OBJECT: GUID =
    GUID::from_u128(0x0cce921f_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Object Access -> Handle Manipulation
pub const AUDIT_SUBCATEGORY_HANDLE_MANIPULATION: GUID =
    GUID::from_u128(0x0cce9223_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Logon/Logoff -> Logon (4624, 4625)
pub const AUDIT_SUBCATEGORY_LOGON: GUID =
    GUID::from_u128(0x0cce9215_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Logon/Logoff -> Logoff (4634, 4647)
pub const AUDIT_SUBCATEGORY_LOGOFF: GUID =
    GUID::from_u128(0x0cce9216_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Logon/Logoff -> Account Lockout (4740)
pub const AUDIT_SUBCATEGORY_ACCOUNT_LOCKOUT: GUID =
    GUID::from_u128(0x0cce9217_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Logon/Logoff -> Other Logon/Logoff Events (4778, 4779)
pub const AUDIT_SUBCATEGORY_OTHER_LOGON_LOGOFF: GUID =
    GUID::from_u128(0x0cce921c_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Account Logon -> Credential Validation (4776)
pub const AUDIT_SUBCATEGORY_CREDENTIAL_VALIDATION: GUID =
    GUID::from_u128(0x0cce923f_69ae_11d9_bed3_505054503030);
/// Windows Audit Policy Subcategory GUID: Detailed Tracking -> Process Creation (4688)
pub const AUDIT_SUBCATEGORY_PROCESS_CREATION: GUID =
    GUID::from_u128(0x0cce922b_69ae_11d9_bed3_505054503030);

#[repr(C)]
struct AuditPolicyInformation {
    audit_sub_category_guid: GUID,
    auditing_information: u32,
    audit_category_guid: GUID,
}

const POLICY_AUDIT_EVENT_SUCCESS: u32 = 0x0000_0001;
const POLICY_AUDIT_EVENT_FAILURE: u32 = 0x0000_0002;

#[link(name = "advapi32")]
extern "system" {
    fn AuditQuerySystemPolicy(
        sub_category_guids: *const GUID,
        policy_count: u32,
        audit_policy: *mut *mut AuditPolicyInformation,
    ) -> u8;
    fn AuditSetSystemPolicy(
        audit_policy: *const AuditPolicyInformation,
        policy_count: u32,
    ) -> u8;
    fn AuditFree(buffer: *const std::ffi::c_void);
}

fn query_object_access_policies() -> Option<[u32; 2]> {
    let subcats = [
        AUDIT_SUBCATEGORY_KERNEL_OBJECT,
        AUDIT_SUBCATEGORY_HANDLE_MANIPULATION,
    ];
    unsafe {
        let mut policy_ptr: *mut AuditPolicyInformation = std::ptr::null_mut();
        let ok = AuditQuerySystemPolicy(
            subcats.as_ptr(),
            subcats.len() as u32,
            &mut policy_ptr,
        );
        if ok == 0 || policy_ptr.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(policy_ptr, subcats.len());
        let info = [slice[0].auditing_information, slice[1].auditing_information];
        AuditFree(policy_ptr as *const std::ffi::c_void);
        Some(info)
    }
}

/// Checks whether Windows Object Access auditing (Kernel Object or Handle Manipulation)
/// has at least Success or Failure auditing enabled on the host.
/// Requires `SeSecurityPrivilege`; returns `false` gracefully when unprivileged.
pub fn is_object_access_auditing_enabled() -> bool {
    let Some(info) = query_object_access_policies() else {
        return false;
    };
    let mask = POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE;
    info.iter().any(|&v| (v & mask) != 0)
}

/// Idempotently enables Success + Failure auditing for `Kernel Object` and `Handle Manipulation`
/// subcategories when running with `SeSecurityPrivilege`. Returns `Ok(())` if already enabled or
/// newly configured, or `Err` when unprivileged / blocked by policy.
pub fn ensure_object_access_auditing_enabled() -> Result<(), String> {
    let desired = POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE;
    if let Some(info) = query_object_access_policies() {
        if info.iter().all(|&v| (v & desired) == desired) {
            return Ok(());
        }
    }
    let policies = [
        AuditPolicyInformation {
            audit_sub_category_guid: AUDIT_SUBCATEGORY_KERNEL_OBJECT,
            auditing_information: desired,
            audit_category_guid: GUID::zeroed(),
        },
        AuditPolicyInformation {
            audit_sub_category_guid: AUDIT_SUBCATEGORY_HANDLE_MANIPULATION,
            auditing_information: desired,
            audit_category_guid: GUID::zeroed(),
        },
    ];
    unsafe {
        let ok = AuditSetSystemPolicy(policies.as_ptr(), policies.len() as u32);
        if ok == 0 {
            return Err(format!(
                "AuditSetSystemPolicy(Object Access) failed: {:?}",
                GetLastError()
            ));
        }
        Ok(())
    }
}

/// Idempotently ensures Success/Failure auditing for Logon, Logoff, Account Lockout,
/// Other Logon/Logoff Events, Credential Validation, and Process Creation subcategories
/// so Security EventLog events (4624, 4625, 4634, 4647, 4688, 4740, 4776, 4778, 4779)
/// are emitted by Windows. Requires `SeSecurityPrivilege`.
pub fn ensure_security_log_auditing_enabled() -> Result<(), String> {
    let both = POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE;
    let targets: [(GUID, u32); 6] = [
        (AUDIT_SUBCATEGORY_LOGON, both),
        (AUDIT_SUBCATEGORY_LOGOFF, POLICY_AUDIT_EVENT_SUCCESS),
        (AUDIT_SUBCATEGORY_ACCOUNT_LOCKOUT, both),
        (AUDIT_SUBCATEGORY_OTHER_LOGON_LOGOFF, both),
        (AUDIT_SUBCATEGORY_CREDENTIAL_VALIDATION, both),
        (AUDIT_SUBCATEGORY_PROCESS_CREATION, POLICY_AUDIT_EVENT_SUCCESS),
    ];
    let guids: Vec<GUID> = targets.iter().map(|(g, _)| *g).collect();
    let mut to_set: Vec<AuditPolicyInformation> = Vec::new();

    unsafe {
        let mut policy_ptr: *mut AuditPolicyInformation = std::ptr::null_mut();
        let ok = AuditQuerySystemPolicy(guids.as_ptr(), guids.len() as u32, &mut policy_ptr);
        if ok != 0 && !policy_ptr.is_null() {
            let slice = std::slice::from_raw_parts(policy_ptr, targets.len());
            for (idx, &(guid, desired)) in targets.iter().enumerate() {
                let current = slice[idx].auditing_information;
                if (current & desired) != desired {
                    to_set.push(AuditPolicyInformation {
                        audit_sub_category_guid: guid,
                        auditing_information: current | desired,
                        audit_category_guid: GUID::zeroed(),
                    });
                }
            }
            AuditFree(policy_ptr as *const std::ffi::c_void);
            if to_set.is_empty() {
                return Ok(());
            }
        } else {
            for &(guid, desired) in &targets {
                to_set.push(AuditPolicyInformation {
                    audit_sub_category_guid: guid,
                    auditing_information: desired,
                    audit_category_guid: GUID::zeroed(),
                });
            }
        }

        let ok = AuditSetSystemPolicy(to_set.as_ptr(), to_set.len() as u32);
        if ok == 0 {
            return Err(format!(
                "AuditSetSystemPolicy(Logon/ProcessCreation) failed: {:?}",
                GetLastError()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lookup_privilege() {
        // Will succeed or return error gracefully without panicking
        let _ = enable_privilege("SeDebugPrivilege");
    }

    #[test]
    fn audit_policy_struct_layout_and_unprivileged_graceful() {
        assert_eq!(std::mem::size_of::<AuditPolicyInformation>(), 36);
        let _ = is_object_access_auditing_enabled();
        let _ = ensure_object_access_auditing_enabled();
        let _ = ensure_security_log_auditing_enabled();
    }
}
