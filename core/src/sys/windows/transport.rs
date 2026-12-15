//! The Go WARP MASQUE transport on Windows.
//!
//! Linux links the Go code into the executable as a static archive. Go cannot
//! produce an archive that links with MSVC, so Windows builds it as
//! mustela-transport.dll and the service loads it from its own directory,
//! never from PATH. Strings the library returns are freed by the library,
//! which has its own C runtime.
use std::ffi::{c_char, c_int, CStr};
use std::sync::OnceLock;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32};

pub(crate) const LIBRARY: &str = "mustela-transport.dll";

struct Library {
    endpoint: unsafe extern "C" fn() -> *mut c_char,
    /// (cancel source, entry layer): a layer gets its own adapter.
    start: unsafe extern "C" fn(c_int, c_int) -> *mut c_char,
    cancel: unsafe extern "C" fn(),
    stop: unsafe extern "C" fn(),
    free: unsafe extern "C" fn(*mut c_char),
}

fn load() -> Result<Library, String> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(LIBRARY);
    if !path.is_file() { return Err(format!("{LIBRARY} is missing. Reinstall Mustela VPN.")); }
    // The full path selects the installed copy. The search flags keep its
    // own imports to the system directory.
    let module = unsafe { LoadLibraryExW(super::net::wide(&path.to_string_lossy()).as_ptr(), std::ptr::null_mut(),
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(format!("Could not load {LIBRARY}: {}", std::io::Error::last_os_error()));
    }
    macro_rules! symbol {
        ($name:literal) => {{
            let address = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }
                .ok_or_else(|| format!("{LIBRARY} has no {}. Reinstall Mustela VPN.", $name))?;
            // The Go exports have these C signatures (see transport/*.go).
            unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(address) }
        }};
    }
    // The library stays loaded for the life of the service: the Go runtime cannot be unloaded.
    Ok(Library {
        endpoint: symbol!("mustela_masque_endpoint"),
        start: symbol!("mustela_masque_start"),
        cancel: symbol!("mustela_masque_cancel"),
        stop: symbol!("mustela_masque_stop"),
        free: symbol!("mustela_transport_free"),
    })
}

fn library() -> Result<&'static Library, String> {
    static LOADED: OnceLock<Result<Library, String>> = OnceLock::new();
    LOADED.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn take(library: &Library, value: *mut c_char) -> Option<String> {
    if value.is_null() { return None; }
    let text = unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned();
    unsafe { (library.free)(value) };
    Some(text)
}

pub(crate) fn masque_endpoint() -> Result<String, String> {
    let library = library()?;
    take(library, unsafe { (library.endpoint)() }).ok_or_else(|| "Could not enroll WARP".to_owned())
}

/// Connects and creates the tunnel adapter. A cancelled desktop request
/// abandons the handshake, as the Linux transport does by polling its socket.
pub(crate) fn masque_start(source: c_int, layer: bool) -> Result<(), String> {
    let library = library()?;
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = (source >= 0).then(|| {
        let done = done.clone();
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Acquire) {
                if crate::attempt::mustela_stream_cancelled(source) != 0 {
                    unsafe { (library.cancel)() };
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
        })
    });
    let result = take(library, unsafe { (library.start)(source, c_int::from(layer)) });
    done.store(true, std::sync::atomic::Ordering::Release);
    if let Some(watcher) = watcher { let _ = watcher.join(); }
    result.map_or(Ok(()), Err)
}

pub(crate) fn masque_stop() {
    if let Ok(library) = library() { unsafe { (library.stop)() } }
}
