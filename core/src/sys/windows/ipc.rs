//! Desktop-to-service requests over a local named pipe.
//!
//! Each request is one pipe message and each reply is one message. The
//! service identifies the caller by impersonating it and reading its token's
//! user SID, the Windows counterpart of SO_PEERCRED, and checks that its
//! program is the `mustela.exe` beside the service, in a folder that only
//! administrators can change. The desktop only talks
//! to a pipe owned by LocalSystem, so another process cannot squat the name
//! to collect requests: only SYSTEM (or an administrator, who could replace
//! the service anyway) can create a pipe with that owner. The server process
//! token itself cannot be opened by a standard user, so it is not checked.
use super::{token_sid, Handle};
use std::ffi::c_int;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{RevertToSelf, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY,
    SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenProcess, OpenThreadToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

const NAME: &str = r"\\.\pipe\MustelaVPN.service";
const LOCAL_SYSTEM: &str = "S-1-5-18";

/// Owned by SYSTEM, which has full access. Only the authorized user may connect, read and write, so no
/// other account can hold up its requests.
fn pipe_sddl(owner: &str) -> String { format!("O:SYD:P(A;;GA;;;SY)(A;;GRGW;;;{owner})") }

fn wide() -> Vec<u16> { super::net::wide(NAME) }

pub(crate) fn available() -> bool { (unsafe { WaitNamedPipeW(wide().as_ptr(), 1) } != 0) || last_error() == ERROR_SEM_TIMEOUT }

fn last_error() -> u32 { unsafe { GetLastError() } }
fn error() -> io::Error { io::Error::from_raw_os_error(last_error() as i32) }

/// Bytes waiting in the pipe, or None once the other side has closed it.
fn pending(pipe: HANDLE) -> Option<u32> {
    let mut available = 0;
    (unsafe { PeekNamedPipe(pipe, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut available, std::ptr::null_mut()) } != 0)
        .then_some(available)
}

/// Reads one message, polling so that a silent peer cannot block forever.
fn read_message(pipe: HANDLE, limit: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut message = Vec::new();
    loop {
        match pending(pipe) {
            None => return if message.is_empty() { Err(error()) } else { Ok(message) },
            Some(0) if Instant::now() < deadline => { std::thread::sleep(Duration::from_millis(10)); continue; }
            Some(0) => return Err(io::ErrorKind::TimedOut.into()),
            Some(_) => {}
        }
        let mut buffer = [0u8; 4096];
        let mut read = 0;
        let ok = unsafe { ReadFile(pipe, buffer.as_mut_ptr(), buffer.len() as u32, &mut read, std::ptr::null_mut()) } != 0;
        message.extend_from_slice(&buffer[..read as usize]);
        if message.len() > limit { return Err(io::ErrorKind::InvalidData.into()); }
        if ok { return Ok(message); }
        if last_error() != ERROR_MORE_DATA { return Err(error()); }
    }
}

fn write_message(pipe: HANDLE, message: &[u8]) -> io::Result<()> {
    let mut written = 0;
    if unsafe { WriteFile(pipe, message.as_ptr(), message.len() as u32, &mut written, std::ptr::null_mut()) } == 0 {
        return Err(error());
    }
    if written as usize != message.len() { return Err(io::ErrorKind::WriteZero.into()); }
    Ok(())
}

pub(crate) struct Client(Handle);
impl Client {
    pub(crate) fn connect() -> io::Result<Self> {
        let name = wide();
        let deadline = Instant::now() + Duration::from_secs(2);
        let pipe = loop {
            let pipe = unsafe { CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(),
                OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut()) };
            if pipe != INVALID_HANDLE_VALUE { break Handle(pipe); }
            if last_error() != ERROR_PIPE_BUSY || Instant::now() >= deadline { return Err(error()); }
            unsafe { WaitNamedPipeW(name.as_ptr(), 200) };
        };
        let trusted = owner_sid(pipe.0).as_deref() == Some(LOCAL_SYSTEM);
        if !trusted { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "The Mustela VPN pipe is not served by the Mustela VPN service.")); }
        let mode = PIPE_READMODE_MESSAGE;
        if unsafe { SetNamedPipeHandleState(pipe.0, &mode, std::ptr::null(), std::ptr::null()) } == 0 { return Err(error()); }
        Ok(Self(pipe))
    }
    pub(crate) fn send(&mut self, message: &[u8]) -> io::Result<()> { write_message(self.0 .0, message) }
    /// Returns WouldBlock after about 100 ms without data, and 0 at the end.
    pub(crate) fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let deadline = Instant::now() + Duration::from_millis(100);
        loop {
            match pending(self.0 .0) {
                None => return Ok(0),
                Some(0) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Some(0) => return Err(io::ErrorKind::WouldBlock.into()),
                Some(_) => break,
            }
        }
        let mut read = 0;
        let ok = unsafe { ReadFile(self.0 .0, buffer.as_mut_ptr(), buffer.len().min(u32::MAX as usize) as u32, &mut read, std::ptr::null_mut()) } != 0;
        if ok || last_error() == ERROR_MORE_DATA { Ok(read as usize) }
        else if last_error() == ERROR_BROKEN_PIPE { Ok(0) }
        else { Err(error()) }
    }
}

/// The owner of a kernel object, as a SID string.
fn owner_sid(object: HANDLE) -> Option<String> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe { GetSecurityInfo(object, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner,
        std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut descriptor) } != 0 { return None; }
    let descriptor = Descriptor(descriptor);
    let mut text = std::ptr::null_mut();
    let sid = (unsafe { ConvertSidToStringSidW(owner, &mut text) } != 0).then(|| {
        let sid = super::from_wide(text);
        unsafe { LocalFree(text.cast()) };
        sid
    });
    drop(descriptor);
    sid
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor { fn drop(&mut self) { unsafe { LocalFree(self.0.cast()) }; } }

pub(crate) struct Listener { next: std::sync::Mutex<Option<Handle>>, descriptor: Descriptor }
unsafe impl Send for Listener {}
unsafe impl Sync for Listener {}

impl Listener {
    fn instance(&self, first: bool) -> io::Result<Handle> {
        let attributes = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor.0, bInheritHandle: 0 };
        let flags = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let pipe = unsafe { CreateNamedPipeW(wide().as_ptr(), flags,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES, 65_544, 32_768, 0, &attributes) };
        if pipe == INVALID_HANDLE_VALUE { Err(error()) } else { Ok(Handle(pipe)) }
    }
    pub(crate) fn bind(owner: &str) -> Result<Self, String> {
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(super::net::wide(&pipe_sddl(owner)).as_ptr(),
            1, &mut descriptor, std::ptr::null_mut()) } == 0 {
            return Err(format!("Could not build the service pipe permissions: {}", error()));
        }
        let listener = Self { next: std::sync::Mutex::new(None), descriptor: Descriptor(descriptor) };
        // The first instance fails if another process already owns the name.
        let first = listener.instance(true).map_err(|e| format!("Could not create the Mustela VPN service pipe: {e}"))?;
        *listener.next.lock().unwrap() = Some(first);
        Ok(listener)
    }
    pub(crate) fn accept(&self) -> io::Result<Connection> {
        let pipe = self.next.lock().unwrap().take().map_or_else(|| self.instance(false), Ok)?;
        if unsafe { ConnectNamedPipe(pipe.0, std::ptr::null_mut()) } == 0 && last_error() != ERROR_PIPE_CONNECTED {
            let failure = error();
            // A client that left before the connection completed. Keep the name occupied.
            *self.next.lock().unwrap() = self.instance(false).ok();
            return Err(failure);
        }
        // Keep the name occupied while this connection is handled.
        *self.next.lock().unwrap() = Some(self.instance(false)?);
        Ok(Connection(pipe))
    }
}

/// Unblocks a pending accept so the listener thread can observe shutdown.
pub(crate) fn wake() {
    let pipe = unsafe { CreateFileW(wide().as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(),
        OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if pipe != INVALID_HANDLE_VALUE { drop(Handle(pipe)); }
}

pub(crate) struct Connection(Handle);
impl Connection {
    /// The caller's user SID, read while impersonating it.
    fn peer(&self) -> Option<String> {
        if unsafe { ImpersonateNamedPipeClient(self.0 .0) } == 0 { return None; }
        let mut token = std::ptr::null_mut();
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0;
        let reverted = unsafe { RevertToSelf() } != 0;
        if !reverted { std::process::abort(); }
        if !opened { return None; }
        token_sid(Handle(token).0)
    }
    /// The caller's program file.
    fn program(&self) -> Option<PathBuf> {
        let mut process = 0;
        if unsafe { GetNamedPipeClientProcessId(self.0 .0, &mut process) } == 0 { return None; }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process) };
        if process.is_null() { return None; }
        let process = Handle(process);
        let mut path = [0u16; 1024];
        let mut length = path.len() as u32;
        (unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length) } != 0)
            .then(|| PathBuf::from(String::from_utf16_lossy(&path[..length as usize])))
    }
    /// The request, or None when anything but the installed app, run by `owner`, sent it. Windows can impersonate a caller only
    /// after reading from it. The inner None is a malformed request.
    pub(crate) fn request_from(&mut self, owner: &str, limit: u64) -> Option<Option<String>> {
        let request = self.read_request(limit);
        let (user, program) = (self.peer(), self.program());
        // Canonical, as one of the two paths can have a short name in it.
        let app = std::env::current_exe().and_then(|service| service.with_file_name("mustela.exe").canonicalize()).ok();
        let installed = app.is_some() && program.as_ref().and_then(|program| program.canonicalize().ok()) == app;
        if installed && user.as_deref() == Some(owner) { return Some(request); }
        eprintln!("Mustela VPN: refused a request from {program:?}, user {user:?}, which is not the installed app");
        None
    }
    fn read_request(&mut self, limit: u64) -> Option<String> {
        let message = read_message(self.0 .0, limit as usize, Instant::now() + Duration::from_secs(2)).ok()?;
        String::from_utf8(message).ok()
    }
    /// Handles fit in 32 bits on Windows, so they can name a cancellation source.
    pub(crate) fn source(&self) -> c_int { self.0 .0 as isize as c_int }
    pub(crate) fn reply(self, response: &[u8]) {
        if write_message(self.0 .0, response).is_ok() { unsafe { FlushFileBuffers(self.0 .0) }; }
        unsafe { DisconnectNamedPipe(self.0 .0) };
    }
}

/// True when the desktop closed its end of a request and abandoned it.
pub(crate) fn abandoned(source: c_int) -> bool {
    pending(source as isize as HANDLE).is_none()
}
