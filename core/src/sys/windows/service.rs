//! The Mustela VPN Windows service: registration and the service control loop.
//!
//! On Linux, systemd runs `mustela-service --dns-router` as root. On Windows
//! the Service Control Manager runs the same mode as LocalSystem. The
//! installer registers it with `--install-service`, naming the desktop user
//! whose requests the service accepts, as dns-routing-install.sh does on Linux.
use super::net::wide;
use std::sync::OnceLock;
use windows_sys::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_SERVICE_DOES_NOT_EXIST};
use windows_sys::Win32::System::Services::*;

pub(crate) const NAME: &str = "MustelaVPN";
const DESCRIPTION: &str = "Manages Mustela VPN tunnels, encrypted DNS and the kill switch.";

struct Service(SC_HANDLE);
impl Drop for Service { fn drop(&mut self) { if !self.0.is_null() { unsafe { CloseServiceHandle(self.0) }; } } }

fn manager(access: u32) -> Result<Service, String> {
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle.is_null() { Err("Could not open the Windows service manager. Run as administrator.".into()) } else { Ok(Service(handle)) }
}

fn open(access: u32) -> Result<Option<Service>, String> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let handle = unsafe { OpenServiceW(scm.0, wide(NAME).as_ptr(), access) };
    if !handle.is_null() { return Ok(Some(Service(handle))); }
    if unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST { Ok(None) } else { Err("Could not open the Mustela VPN service.".into()) }
}

/// True when the Mustela VPN service is running.
pub(crate) fn running() -> bool {
    let Ok(Some(service)) = open(SERVICE_QUERY_STATUS) else { return false; };
    let mut status = SERVICE_STATUS::default();
    (unsafe { QueryServiceStatus(service.0, &mut status) } != 0) && status.dwCurrentState == SERVICE_RUNNING
}

/// Resolves an account name such as `DOMAIN\user` to its SID string.
fn account_sid(account: &str) -> Result<String, String> {
    let name = wide(account);
    let (mut sid_size, mut domain_size, mut kind) = (0u32, 0u32, SID_NAME_USE::default());
    unsafe { LookupAccountNameW(std::ptr::null(), name.as_ptr(), std::ptr::null_mut(), &mut sid_size,
        std::ptr::null_mut(), &mut domain_size, &mut kind) };
    if sid_size == 0 { return Err(format!("Unknown Windows account: {account}")); }
    let mut sid = vec![0u8; sid_size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe { LookupAccountNameW(std::ptr::null(), name.as_ptr(), sid.as_mut_ptr() as PSID, &mut sid_size,
        domain.as_mut_ptr(), &mut domain_size, &mut kind) } == 0 {
        return Err(format!("Unknown Windows account: {account}"));
    }
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid.as_mut_ptr() as PSID, &mut text) } == 0 { return Err("Invalid account SID".into()); }
    let value = super::from_wide(text);
    unsafe { LocalFree(text.cast()) };
    Ok(value)
}

/// Registers and starts the service, and authorizes `owner` (an account name
/// or SID) to send it requests.
pub(crate) fn install(owner: &str, owner_file: &std::path::Path) -> Result<(), String> {
    let sid = if owner.starts_with("S-1-") { owner.to_owned() } else { account_sid(owner)? };
    if sid == "S-1-5-18" || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("Name the desktop user account that will use Mustela VPN.".into());
    }
    super::secure_state_dirs()?;
    std::fs::write(owner_file, &sid).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let command = format!("\"{}\" --dns-router", exe.display());
    let service = match open(SERVICE_ALL_ACCESS)? {
        Some(service) => service,
        None => {
            let scm = manager(SC_MANAGER_ALL_ACCESS)?;
            let handle = unsafe { CreateServiceW(scm.0, wide(NAME).as_ptr(), wide("Mustela VPN Service").as_ptr(),
                SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                wide(&command).as_ptr(), std::ptr::null(), std::ptr::null_mut(), wide("BFE\0Dnscache\0").as_ptr(),
                std::ptr::null(), std::ptr::null()) };
            if handle.is_null() { return Err(format!("Could not register the Mustela VPN service (error {}).", unsafe { GetLastError() })); }
            Service(handle)
        }
    };
    let mut description = wide(DESCRIPTION);
    let info = SERVICE_DESCRIPTIONW { lpDescription: description.as_mut_ptr() };
    unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&info as *const SERVICE_DESCRIPTIONW).cast()) };
    let mut actions = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 2000 }, SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 }];
    let failure = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 86_400, cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(), ..Default::default() };
    unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&failure as *const SERVICE_FAILURE_ACTIONSW).cast()) };
    // Also restart after the service stops itself with an error, not only after a crash.
    let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast()) };
    let mut status = SERVICE_STATUS::default();
    if unsafe { QueryServiceStatus(service.0, &mut status) } != 0 && status.dwCurrentState == SERVICE_RUNNING {
        stop(&service);
    }
    if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
        return Err(format!("The Mustela VPN service did not start (error {}).", unsafe { GetLastError() }));
    }
    Ok(())
}

fn stop(service: &Service) {
    let mut status = SERVICE_STATUS::default();
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    for _ in 0..100 {
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 || status.dwCurrentState == SERVICE_STOPPED { return; }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Stops and removes the service. Its shutdown removes routes and DNS
/// policy, but keeps an enabled kill switch, which is turned off here.
pub(crate) fn uninstall() -> Result<(), String> {
    let service = open(SERVICE_ALL_ACCESS)?;
    if let Some(service) = &service { stop(service); }
    let unblocked = crate::kill_switch::apply(&crate::System, "unlock");
    let Some(service) = service else { return unblocked; };
    if unsafe { DeleteService(service.0) } == 0 { return Err("Could not remove the Mustela VPN service.".into()); }
    unblocked
}

struct Control { run: fn() -> Result<(), String>, stop: fn() }
static CONTROL: OnceLock<Control> = OnceLock::new();
static STATUS_HANDLE: std::sync::atomic::AtomicPtr<core::ffi::c_void> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static RESULT: std::sync::Mutex<Option<Result<(), String>>> = std::sync::Mutex::new(None);

fn report(state: u32, exit: u32) {
    let status = SERVICE_STATUS { dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: exit, dwServiceSpecificExitCode: 0, dwCheckPoint: 0, dwWaitHint: if state == SERVICE_RUNNING { 0 } else { 15_000 } };
    unsafe { SetServiceStatus(STATUS_HANDLE.load(std::sync::atomic::Ordering::Acquire), &status) };
}

unsafe extern "system" fn handler(control: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    if matches!(control, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING, 0);
        if let Some(control) = CONTROL.get() { (control.stop)(); }
    }
    0
}

/// Services have no console. Send the service's diagnostics, which Linux
/// leaves to the journal, to %ProgramData%\MustelaVPN\service.log instead.
/// Appends a timestamped line to service.log.
pub(crate) fn log(message: &str) {
    use std::io::Write;
    if super::secure_state_dirs().is_err() { return; }
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(super::state_dir().join("service.log")) {
        let _ = writeln!(file, "{} {message}", crate::warp::format_utc(seconds));
    }
}

fn redirect_stderr() {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
    if super::secure_state_dirs().is_err() { return; }
    let path = super::state_dir().join("service.log");
    if std::fs::metadata(&path).is_ok_and(|meta| meta.len() > 1024 * 1024) {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle()) };
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    redirect_stderr();
    let handle = RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(handler), std::ptr::null());
    if handle.is_null() { return; }
    STATUS_HANDLE.store(handle, std::sync::atomic::Ordering::Release);
    report(SERVICE_RUNNING, 0);
    log("service started");
    let result = CONTROL.get().map(|control| (control.run)()).unwrap_or(Err("Service not configured".into()));
    match &result { Ok(()) => log("service stopped"), Err(error) => log(&format!("service stopped: {error}")) }
    report(SERVICE_STOPPED, if result.is_ok() { 0 } else { 1 });
    if let Ok(mut slot) = RESULT.lock() { *slot = Some(result); }
}

/// Runs `run` under the Service Control Manager. `stop` is called when
/// Windows asks the service to stop and must make `run` return.
pub(crate) fn dispatch(run: fn() -> Result<(), String>, stop: fn()) -> Result<(), String> {
    let _ = CONTROL.set(Control { run, stop });
    let mut name = wide(NAME);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default()];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err("--dns-router runs only as the Mustela VPN Windows service.".into());
    }
    RESULT.lock().ok().and_then(|mut slot| slot.take()).unwrap_or(Ok(()))
}
