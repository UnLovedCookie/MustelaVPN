//! The JNI boundary with the app's Kotlin code.
//!
//! Kotlin calls the functions registered in `JNI_OnLoad` on
//! `net.mustela.vpn.Native`. The library calls back into the running
//! `MustelaVpnService` to protect sockets, to establish the VPN interface
//! and to report a tunnel that stopped on its own. Callbacks may come from
//! any thread: tunnel engines, the DNS workers, Go or OpenVPN threads.
#[cfg(not(target_os = "android"))]
use std::os::fd::RawFd;

#[cfg(target_os = "android")]
pub(crate) use android::{bind_to_tunnel, block, establish, protect, tunnel_down};

/// Builds without Android (unit tests and the Linux CI check) have no
/// service to call: sockets stay as they are and no interface is created.
#[cfg(not(target_os = "android"))]
pub(crate) fn protect(_: RawFd) -> bool { true }
#[cfg(not(target_os = "android"))]
pub(crate) fn establish(_: &str) -> Result<RawFd, String> { Err("No Android VPN service in this build.".into()) }
#[cfg(not(target_os = "android"))]
pub(crate) fn tunnel_down(_: &str) {}
#[cfg(not(target_os = "android"))]
pub(crate) fn block() -> bool { true }
#[cfg(not(target_os = "android"))]
pub(crate) fn bind_to_tunnel(_: RawFd) -> bool { false }

#[cfg(target_os = "android")]
mod android {
    use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
    use jni::sys::{jint, jstring, JNI_ERR, JNI_VERSION_1_6};
    use jni::{JNIEnv, JavaVM, NativeMethod};
    use std::ffi::c_void;
    use std::os::fd::RawFd;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::{Mutex, OnceLock};

    static VM: OnceLock<JavaVM> = OnceLock::new();
    static SERVICE: Mutex<Option<GlobalRef>> = Mutex::new(None);

    /// Runs `call` on the service with this thread attached to the VM. A Java
    /// exception is logged and cleared, and counts as a failure.
    fn with_service<T>(call: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>) -> Option<T> {
        let vm = VM.get()?;
        let service = SERVICE.lock().ok()?.clone()?;
        let mut env = vm.attach_current_thread().ok()?;
        let result = call(&mut env, service.as_obj());
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
            return None;
        }
        result.ok()
    }

    /// Excludes a socket from this app's VPN. Without a running service the
    /// app has no VPN interface, so the socket needs no exclusion; the
    /// service attaches itself as soon as it is created.
    pub(crate) fn protect(fd: RawFd) -> bool {
        if SERVICE.lock().map_or(true, |service| service.is_none()) { return true; }
        with_service(|env, service| env.call_method(service, "protect", "(I)Z", &[JValue::Int(fd)])?.z())
            .unwrap_or(false)
    }

    /// Asks the service to establish the VPN interface described by `config`
    /// (see tun::Config). Returns the interface's file descriptor, which the
    /// caller then owns.
    pub(crate) fn establish(config: &str) -> Result<RawFd, String> {
        let fd = with_service(|env, service| {
            let text = env.new_string(config)?;
            env.call_method(service, "establishTunnel", "(Ljava/lang/String;)I", &[JValue::Object(&text)])?.i()
        }).ok_or("The VPN service is not running.")?;
        if fd < 0 { return Err("Android refused to create the VPN interface. Check that no other VPN app is always-on.".into()); }
        Ok(fd)
    }

    /// Asks the service to bind a socket to the current tunnel's network,
    /// so it can reach the network only through the tunnel. False when
    /// there is no service or tunnel, or Android refused.
    pub(crate) fn bind_to_tunnel(fd: RawFd) -> bool {
        with_service(|env, service| env.call_method(service, "bindToTunnel", "(I)Z", &[JValue::Int(fd)])?.z())
            .unwrap_or(false)
    }

    /// Asks the service to put its blocking interface in place of the
    /// tunnel's, which stops all traffic until the next tunnel is up.
    pub(crate) fn block() -> bool {
        with_service(|env, service| env.call_method(service, "blockTraffic", "()Z", &[])?.z()).unwrap_or(false)
    }

    pub(crate) fn tunnel_down(reason: &str) {
        let _ = with_service(|env, service| {
            let text = env.new_string(reason)?;
            env.call_method(service, "onTunnelDown", "(Ljava/lang/String;)V", &[JValue::Object(&text)]).map(drop)
        });
    }

    fn text(env: &mut JNIEnv, value: &JString) -> String {
        if value.is_null() { return String::new(); }
        env.get_string(value).map(String::from).unwrap_or_default()
    }

    fn reply(env: &mut JNIEnv, value: String) -> jstring {
        env.new_string(value).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
    }

    /// Runs a native method body, turning a panic into an error reply so it
    /// never unwinds into the VM.
    fn guarded(body: impl FnOnce() -> String) -> String {
        catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| crate::failure("Internal error in the VPN library."))
    }

    extern "system" fn init(mut env: JNIEnv, _: JClass, files: JString) -> jstring {
        let files = text(&mut env, &files);
        let result = guarded(|| crate::api::init(&files));
        reply(&mut env, result)
    }

    extern "system" fn request(mut env: JNIEnv, _: JClass, action: JString, first: JString, second: JString) -> jstring {
        let (action, first, second) = (text(&mut env, &action), text(&mut env, &first), text(&mut env, &second));
        let result = guarded(|| crate::api::request(&action, &first, &second));
        reply(&mut env, result)
    }

    fn attach_service(env: &mut JNIEnv, service: &JObject) -> bool {
        match env.new_global_ref(service) {
            Ok(global) => SERVICE.lock().map(|mut current| *current = Some(global)).is_ok(),
            Err(_) => false,
        }
    }

    /// Called when the service is created, before it creates any interface.
    extern "system" fn attach(mut env: JNIEnv, _: JClass, service: JObject) {
        attach_service(&mut env, &service);
    }

    extern "system" fn connect(mut env: JNIEnv, _: JClass, service: JObject, provider: JString, options: JString) -> jstring {
        let (provider, options) = (text(&mut env, &provider), text(&mut env, &options));
        if !attach_service(&mut env, &service) {
            return reply(&mut env, crate::failure("Could not reach the VPN service."));
        }
        let result = guarded(|| crate::api::connect(&provider, &options));
        reply(&mut env, result)
    }

    extern "system" fn disconnect(mut env: JNIEnv, _: JClass) -> jstring {
        let result = guarded(crate::api::disconnect);
        reply(&mut env, result)
    }

    /// Forgets the service once it is destroyed.
    extern "system" fn detach(_: JNIEnv, _: JClass) {
        let _ = catch_unwind(|| { let _ = crate::api::disconnect(); });
        if let Ok(mut current) = SERVICE.lock() { *current = None; }
    }

    extern "system" fn cancel(_: JNIEnv, _: JClass) { let _ = catch_unwind(crate::api::cancel); }

    extern "system" fn network_changed(_: JNIEnv, _: JClass) { let _ = catch_unwind(crate::api::network_changed); }

    extern "system" fn status(mut env: JNIEnv, _: JClass) -> jstring {
        let result = guarded(crate::api::status);
        reply(&mut env, result)
    }

    extern "system" fn logs(mut env: JNIEnv, _: JClass) -> jstring {
        let result = guarded(crate::api::logs);
        reply(&mut env, result)
    }

    #[no_mangle]
    pub extern "system" fn JNI_OnLoad(vm: JavaVM, _: *mut c_void) -> jint {
        let registered = catch_unwind(AssertUnwindSafe(|| -> jni::errors::Result<()> {
            let mut env = vm.get_env()?;
            let class = env.find_class("net/mustela/vpn/Native")?;
            let method = |name: &str, signature: &str, pointer: *mut c_void| NativeMethod {
                name: name.into(), sig: signature.into(), fn_ptr: pointer,
            };
            const S: &str = "Ljava/lang/String;";
            env.register_native_methods(&class, &[
                method("init", &format!("({S}){S}"), init as *mut c_void),
                method("request", &format!("({S}{S}{S}){S}"), request as *mut c_void),
                method("attach", "(Ljava/lang/Object;)V", attach as *mut c_void),
                method("connect", &format!("(Ljava/lang/Object;{S}{S}){S}"), connect as *mut c_void),
                method("disconnect", &format!("(){S}"), disconnect as *mut c_void),
                method("detach", "()V", detach as *mut c_void),
                method("cancel", "()V", cancel as *mut c_void),
                method("networkChanged", "()V", network_changed as *mut c_void),
                method("status", &format!("(){S}"), status as *mut c_void),
                method("logs", &format!("(){S}"), logs as *mut c_void),
            ])
        }));
        match registered {
            Ok(Ok(())) => { let _ = VM.set(vm); JNI_VERSION_1_6 }
            _ => JNI_ERR,
        }
    }
}
