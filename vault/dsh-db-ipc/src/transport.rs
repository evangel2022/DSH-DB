//! Windows named-pipe transport with client identity verification.
//!
//! ## Security model
//!
//! A named pipe alone is not authentication: any process on the machine that can
//! guess the name can open it. This transport therefore combines three facts:
//!
//! 1. **Unguessable pipe name.** The name embeds a random per-daemon instance
//!    token, so finding the pipe requires reading the daemon's runtime file.
//! 2. **Bearer session token.** Every request carries the session token from that
//!    same runtime file, compared in constant time.
//! 3. **Client process identity.** The daemon reads the connecting process's token
//!    SID with `GetNamedPipeClientProcessId` + `OpenProcessToken` +
//!    `GetTokenInformation(TokenUser)` and refuses any SID other than the recorded
//!    owner.
//!
//! ## What this does *not* provide
//!
//! It does not stop a process running as the *same* user from opening the pipe.
//! On a single-user desktop that is the same trust domain as the vault directory
//! itself, so the pipe adds no weakness beyond the filesystem permission the vault
//! already depends on. Stated plainly rather than overclaimed.

use std::io::{Read, Write};

use crate::protocol::{ProtocolError, MAX_FRAME_BYTES, validate_length};

/// Read one length-prefixed frame from any blocking reader.
///
/// The declared length is validated *before* allocating, so a hostile peer cannot
/// make the daemon allocate a huge buffer.
pub fn read_frame_from<R: Read>(reader: &mut R) -> Result<Vec<u8>, ProtocolError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => ProtocolError::Closed,
        _ => ProtocolError::Malformed(e.to_string()),
    })?;
    let len = validate_length(u32::from_le_bytes(len_buf))?;
    debug_assert!(len <= MAX_FRAME_BYTES);
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => ProtocolError::Closed,
        _ => ProtocolError::Malformed(e.to_string()),
    })?;
    Ok(body)
}

/// Write one framed message to any blocking writer.
pub fn write_frame_to<W: Write>(writer: &mut W, body: &[u8]) -> Result<(), ProtocolError> {
    if body.is_empty() || body.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::BadLength(body.len()));
    }
    writer
        .write_all(&(body.len() as u32).to_le_bytes())
        .and_then(|_| writer.write_all(body))
        .and_then(|_| writer.flush())
        .map_err(|e| ProtocolError::Malformed(e.to_string()))
}

/// Compare two tokens without an early exit.
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let a = left.as_bytes();
    let b = right.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for index in 0..a.len() {
        diff |= a[index] ^ b[index];
    }
    diff == 0
}

#[cfg(windows)]
pub use win_impl::*;

#[cfg(windows)]
mod win_impl {
    //! The actual Windows named-pipe implementation.

    use std::ffi::c_void;
    use std::io::{Read, Write};
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, ReadFile,
        WriteFile,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_ACCEPT_REMOTE_CLIENTS, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use crate::protocol::ProtocolError;

    /// Owns one named-pipe server instance.
    pub struct PipeServer {
        handle: HANDLE,
        name: String,
    }

    // The handle is owned exclusively by this struct and only touched by the
    // thread that owns it.
    unsafe impl Send for PipeServer {}

    impl PipeServer {
        /// Create a server instance for `pipe_path` (e.g. `\\.\pipe\dsh-db-abc`).
        pub fn create(pipe_path: &str) -> Result<Self, ProtocolError> {
            let wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    // PIPE_ACCESS_DUPLEX
                    0x0000_0003,
                    PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1, // one instance: the daemon serialises on this anyway
                    64 * 1024,
                    64 * 1024,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(ProtocolError::Malformed(format!(
                    "CreateNamedPipeW failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let _ = PIPE_ACCEPT_REMOTE_CLIENTS;
            Ok(Self {
                handle,
                name: pipe_path.to_string(),
            })
        }

        /// The pipe path.
        pub fn name(&self) -> &str {
            &self.name
        }

        /// Block until a client connects, returning the stream and its process id.
        pub fn accept(&self) -> Result<(PipeStream, u32), ProtocolError> {
            let ok = unsafe { ConnectNamedPipe(self.handle, ptr::null_mut()) };
            if ok == FALSE {
                let err = std::io::Error::last_os_error();
                // ERROR_PIPE_CONNECTED (535): the client connected between create
                // and connect. That is success, not failure.
                if err.raw_os_error() != Some(535) {
                    return Err(ProtocolError::Malformed(format!(
                        "ConnectNamedPipe failed: {err}"
                    )));
                }
            }
            let mut pid: u32 = 0;
            if unsafe { GetNamedPipeClientProcessId(self.handle, &mut pid) } == FALSE {
                return Err(ProtocolError::Malformed(
                    "GetNamedPipeClientProcessId failed".into(),
                ));
            }
            Ok((PipeStream { handle: self.handle }, pid))
        }

        /// Disconnect the current client so the instance can accept again.
        pub fn disconnect(&self) {
            unsafe {
                DisconnectNamedPipe(self.handle);
            }
        }
    }

    impl Drop for PipeServer {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }

    /// A connected server-side pipe handle.
    pub struct PipeStream {
        handle: HANDLE,
    }

    unsafe impl Send for PipeStream {}

    impl Read for PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == FALSE {
                let err = std::io::Error::last_os_error();
                // ERROR_BROKEN_PIPE (109) / ERROR_PIPE_NOT_CONNECTED (233): a
                // clean disconnect reads as EOF.
                if matches!(err.raw_os_error(), Some(109) | Some(233)) {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(read as usize)
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    buf.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == FALSE {
                return Err(std::io::Error::last_os_error());
            }
            Ok(written as usize)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The SID string of the current process's token.
    pub fn current_process_sid() -> Result<String, ProtocolError> {
        unsafe { sid_of_process(GetCurrentProcess()) }
    }

    /// The SID string of another process's token.
    pub fn process_sid(pid: u32) -> Result<String, ProtocolError> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if handle.is_null() {
                return Err(ProtocolError::Auth(format!(
                    "OpenProcess({pid}) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let result = sid_of_process(handle);
            CloseHandle(handle);
            result
        }
    }

    unsafe fn sid_of_process(process: HANDLE) -> Result<String, ProtocolError> {
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == FALSE {
            return Err(ProtocolError::Auth(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut size: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut size);
        }
        let mut buffer = vec![0u8; size as usize];
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buffer.as_mut_ptr().cast(), size, &mut size)
        };
        unsafe { CloseHandle(token) };
        if ok == FALSE {
            return Err(ProtocolError::Auth(
                "GetTokenInformation(TokenUser) failed".into(),
            ));
        }
        let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        unsafe { sid_to_string(token_user.User.Sid) }
    }

    unsafe fn sid_to_string(sid: *mut c_void) -> Result<String, ProtocolError> {
        let mut out: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut out) } == FALSE {
            return Err(ProtocolError::Auth("ConvertSidToStringSidW failed".into()));
        }
        let mut len = 0usize;
        while unsafe { *out.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(out, len) };
        Ok(String::from_utf16_lossy(slice))
    }

    /// Open an existing pipe as a client.
    pub fn connect_client(pipe_path: &str) -> Result<ClientStream, ProtocolError> {
        let wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_NONE,
                ptr::null_mut(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(ProtocolError::Malformed(format!(
                "CreateFileW on pipe failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(ClientStream { handle })
    }

    /// A client-side pipe handle.
    pub struct ClientStream {
        handle: HANDLE,
    }

    unsafe impl Send for ClientStream {}

    impl Drop for ClientStream {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }

    impl Read for ClientStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == FALSE {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(109) | Some(233)) {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(read as usize)
        }
    }

    impl Write for ClientStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    buf.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == FALSE {
                return Err(std::io::Error::last_os_error());
            }
            Ok(written as usize)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare_agrees_with_eq() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
    }

    #[test]
    fn framing_rejects_an_oversized_declared_length_before_allocating() {
        let mut cursor = std::io::Cursor::new(u32::MAX.to_le_bytes().to_vec());
        let err = read_frame_from(&mut cursor).unwrap_err();
        assert!(matches!(err, ProtocolError::BadLength(_)));
    }

    #[test]
    fn framing_reads_a_valid_message() {
        let mut wire = Vec::new();
        write_frame_to(&mut wire, b"hello").unwrap();
        let body = read_frame_from(&mut std::io::Cursor::new(wire)).unwrap();
        assert_eq!(body, b"hello");
    }
}
