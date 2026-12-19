use std::ptr;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, BOOL, ERROR_MORE_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
    HLOCAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_CREATE_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerSessionId, WaitNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_MESSAGE, PIPE_WAIT,
};

pub const IPC_PIPE_NAME: &str = r"\\.\pipe\InsiEDR-Telemetry-IPC";

/// Server side of Named Pipe (Runs in Session 0 Windows Service)
pub struct NamedPipeServer {
    pipe_handle: HANDLE,
}

/// Read and write without FILE_CREATE_PIPE_INSTANCE, which the generic write right contains.
/// Whoever holds that right can add an instance and pose as the service.
const PIPE_CLIENT_ACCESS: u32 =
    (FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0) & !FILE_CREATE_PIPE_INSTANCE.0;
const MAX_PIPE_INSTANCES: u32 = 64;

impl NamedPipeServer {
    /// Adds an instance of the pipe.
    pub fn create(pipe_name: &str) -> Result<Self, String> {
        Self::create_instance(pipe_name, false)
    }

    /// Creates the pipe and fails if another program already owns the name.
    pub fn create_first(pipe_name: &str) -> Result<Self, String> {
        Self::create_instance(pipe_name, true)
    }

    fn create_instance(pipe_name: &str, first: bool) -> Result<Self, String> {
        let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
        unsafe {
            // Signed-in users may connect (0x12019b = PIPE_CLIENT_ACCESS). Only the account that runs
            // the service (OW), administrators and SYSTEM may add instances.
            let mut p_sd = PSECURITY_DESCRIPTOR::default();
            let sddl =
                windows::core::w!("D:(A;;0x12019b;;;AU)(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)");
            // Never fall back to the default permissions.
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut p_sd,
                None,
            )
            .map_err(|e| format!("Failed to build pipe permissions: {e}"))?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: p_sd.0,
                bInheritHandle: BOOL(0),
            };
            let open_mode = if first {
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                PIPE_ACCESS_DUPLEX
            };

            let handle = CreateNamedPipeW(
                PCWSTR::from_raw(wide_name.as_ptr()),
                open_mode,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_PIPE_INSTANCES, // one per signed-in user, plus short status queries
                65536,
                65536,
                5000,
                Some(&sa),
            );

            // Read the error before LocalFree can replace it.
            let error = windows::core::Error::from_win32();
            let _ = LocalFree(HLOCAL(p_sd.0));
            if handle == INVALID_HANDLE_VALUE {
                return Err(format!("Failed to create Named Pipe: {error}"));
            }

            Ok(Self {
                pipe_handle: handle,
            })
        }
    }

    pub fn wait_for_client(&self) -> bool {
        unsafe {
            let res = ConnectNamedPipe(self.pipe_handle, None);
            if res.is_ok() {
                return true;
            }
            // If client connected in the interval between CreateNamedPipe and ConnectNamedPipe,
            // ConnectNamedPipe returns ERROR_PIPE_CONNECTED. This is an active connection.
            if let Err(ref e) = res {
                if e.code() == ERROR_PIPE_CONNECTED.to_hresult() {
                    return true;
                }
            }
            false
        }
    }

    /// Queries the kernel-verified Process ID and Terminal Services Session ID
    /// of the client process connected to this pipe instance.
    pub fn get_client_credentials(&self) -> Result<(u32, u32), String> {
        unsafe {
            let mut client_pid = 0u32;
            GetNamedPipeClientProcessId(self.pipe_handle, &mut client_pid)
                .map_err(|e| format!("GetNamedPipeClientProcessId failed: {}", e))?;

            let mut client_session_id = 0u32;
            if crate::core::session::get_process_session_id(client_pid, &mut client_session_id) {
                Ok((client_pid, client_session_id))
            } else {
                Err(format!(
                    "ProcessIdToSessionId failed for client PID {}",
                    client_pid
                ))
            }
        }
    }

    pub fn read_message(&self) -> Result<Vec<u8>, String> {
        const MAX_IPC_MESSAGE_SIZE: usize = 10 * 1024 * 1024; // 10 MB ceiling to prevent memory DOS
        unsafe {
            let mut message = Vec::new();
            let mut chunk = vec![0u8; 65536];

            loop {
                let mut bytes_read = 0u32;
                let res = ReadFile(
                    self.pipe_handle,
                    Some(&mut chunk),
                    Some(&mut bytes_read),
                    None,
                );

                if bytes_read > 0 {
                    if message.len() + (bytes_read as usize) > MAX_IPC_MESSAGE_SIZE {
                        return Err(
                            "IPC message exceeds maximum allowed buffer size of 10 MB".into()
                        );
                    }
                    message.extend_from_slice(&chunk[..bytes_read as usize]);
                }

                if res.is_ok() {
                    // Complete message received
                    break;
                }

                // If ERROR_MORE_DATA, the message spans across multiple chunks
                if let Err(ref e) = res {
                    if e.code() == ERROR_MORE_DATA.to_hresult() {
                        continue;
                    }
                }

                if message.is_empty() {
                    return Err("Failed to read from named pipe".into());
                } else {
                    break;
                }
            }

            Ok(message)
        }
    }

    pub fn disconnect(&self) {
        unsafe {
            let _ = DisconnectNamedPipe(self.pipe_handle);
        }
    }

    pub fn write_message(&self, data: &[u8]) -> Result<(), String> {
        unsafe {
            let mut bytes_written = 0u32;
            WriteFile(self.pipe_handle, Some(data), Some(&mut bytes_written), None)
                .map_err(|e| format!("Failed to write to named pipe server: {e}"))?;
            Ok(())
        }
    }
}

impl Drop for NamedPipeServer {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.pipe_handle);
        }
    }
}

/// Client side of Named Pipe (Runs in Session 1+ User Broker)
pub struct NamedPipeClient {
    handle: HANDLE,
}

impl NamedPipeClient {
    pub fn connect(pipe_name: &str) -> Result<Self, String> {
        let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
        unsafe {
            for attempt in 0..3 {
                let handle = CreateFileW(
                    PCWSTR::from_raw(wide_name.as_ptr()),
                    PIPE_CLIENT_ACCESS,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    HANDLE(ptr::null_mut()),
                );

                match handle {
                    Ok(h) if h != INVALID_HANDLE_VALUE => {
                        let client = Self { handle: h };
                        if pipe_name == IPC_PIPE_NAME && !client.server_is_a_service() {
                            return Err("The InsiEDR pipe is not owned by a Windows service".into());
                        }
                        return Ok(client);
                    }
                    Err(e) if e.code() == ERROR_PIPE_BUSY.to_hresult() && attempt < 2 => {
                        let _ = WaitNamedPipeW(PCWSTR::from_raw(wide_name.as_ptr()), 2000);
                        continue;
                    }
                    Err(e) => {
                        if attempt == 2 {
                            return Err(format!("Failed to connect to Named Pipe: {e}"));
                        }
                    }
                    _ => {}
                }
            }
            Err("Named Pipe connection timed out".into())
        }
    }

    /// Services run in session 0, where no signed-in user can start a program. Debug builds also
    /// accept a service started in a console.
    fn server_is_a_service(&self) -> bool {
        let mut session = u32::MAX;
        let known = unsafe { GetNamedPipeServerSessionId(self.handle, &mut session) }.is_ok();
        cfg!(debug_assertions) || (known && session == 0)
    }

    pub fn send_message(&self, data: &[u8]) -> Result<(), String> {
        unsafe {
            let mut bytes_written = 0u32;
            WriteFile(self.handle, Some(data), Some(&mut bytes_written), None)
                .map_err(|e| format!("Failed to write to named pipe: {e}"))?;

            Ok(())
        }
    }

    pub fn read_message(&self) -> Result<Vec<u8>, String> {
        const MAX_IPC_RESPONSE: usize = 1024 * 1024;
        unsafe {
            let mut message = Vec::new();
            let mut chunk = vec![0u8; 8192];
            loop {
                let mut bytes_read = 0u32;
                let res = ReadFile(self.handle, Some(&mut chunk), Some(&mut bytes_read), None);
                if bytes_read > 0 {
                    if message.len() + (bytes_read as usize) > MAX_IPC_RESPONSE {
                        return Err("IPC response exceeds 1 MiB limit".into());
                    }
                    message.extend_from_slice(&chunk[..bytes_read as usize]);
                }
                if res.is_ok() {
                    break;
                }
                if let Err(ref e) = res {
                    if e.code() == ERROR_MORE_DATA.to_hresult() {
                        continue;
                    }
                }
                return Err("Failed to read response from named pipe".into());
            }
            Ok(message)
        }
    }
}

impl Drop for NamedPipeClient {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

unsafe impl Send for NamedPipeServer {}
unsafe impl Sync for NamedPipeServer {}
unsafe impl Send for NamedPipeClient {}
unsafe impl Sync for NamedPipeClient {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_named_pipe_creation_with_sddl() {
        let test_pipe_name = format!(r"\\.\pipe\InsiEDR-Test-Pipe-{}", uuid::Uuid::new_v4());
        let server = NamedPipeServer::create(&test_pipe_name);
        assert!(
            server.is_ok(),
            "NamedPipeServer should be successfully created with SDDL"
        );
    }
}
