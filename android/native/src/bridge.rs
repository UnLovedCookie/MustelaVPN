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
pub(crate) use android::{bind_to_tunnel, block, establish, protect, status_changed, tunnel_down};

/// Builds without Android (unit tests and the Linux CI check) have no
/// service to call: sockets stay as they are and no interface is created.
#[cfg(not(target_os = "android"))]
pub(crate) fn protect(_: RawFd) -> bool { true }
#[cfg(not(target_os = "android"))]
pub(crate) fn establish(_: &str) -> Result<RawFd, String> { Err("No Android VPN service in this build.".into()) }
#[cfg(not(target_os = "android"))]
pub(crate) fn tunnel_down(_: &str) {}
#[cfg(not(target_os = "android"))]
pub(crate) fn status_changed() {}
#[cfg(not(target_os = "android"))]
pub(crate) fn block() -> bool { true }
#[cfg(not(target_os = "android"))]
pub(crate) fn bind_to_tunnel(_: RawFd) -> bool { false }

#[cfg(target_os = "android")]
mod android {
    use jni::objects::{JClass, JObject, JString};
    use jni::sys::{jint, JNI_ERR, JNI_VERSION_1_6};
    use jni::errors::Result as JniResult;
    use jni::refs::Global;
    use jni::{jni_sig, jni_str, native_method, Env, JavaVM, JValue, NativeMethod};
    use std::ffi::c_void;
    use std::os::fd::RawFd;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::{Arc, Mutex, OnceLock};

    static VM: OnceLock<JavaVM> = OnceLock::new();
    static SERVICE: Mutex<Option<Arc<Global<JObject<'static>>>>> = Mutex::new(None);

    /// Runs `call` on the service with this thread attached to the VM. A Java
    /// exception is logged and cleared, and counts as a failure.
    fn with_service<T>(call: impl FnOnce(&mut Env, &JObject) -> jni::errors::Result<T>) -> Option<T> {
        let vm = VM.get()?;
        let service = SERVICE.lock().ok()?.clone()?;
        // Release the mutex before calling Kotlin. The Arc keeps the service
        // alive if detach races with a callback on another thread.
        vm.attach_current_thread_for_scope(|env| {
            let result = call(env, service.as_obj());
            if env.exception_check() {
                env.exception_describe();
                env.exception_clear();
                return Err(jni::errors::Error::JavaException);
            }
            result
        }).ok()
    }

    /// Excludes a socket from this app's VPN. Without a running service the
    /// app has no VPN interface, so the socket needs no exclusion; the
    /// service attaches itself as soon as it is created.
    pub(crate) fn protect(fd: RawFd) -> bool {
        if SERVICE.lock().map_or(true, |service| service.is_none()) { return true; }
        with_service(|env, service| env.call_method(service, jni_str!("protect"), jni_sig!("(I)Z"), &[JValue::Int(fd)])?.z())
            .unwrap_or(false)
    }

    /// Asks the service to establish the VPN interface described by `config`
    /// (see tun::Config). Returns the interface's file descriptor, which the
    /// caller then owns.
    pub(crate) fn establish(config: &str) -> Result<RawFd, String> {
        let fd = with_service(|env, service| {
            let text = env.new_string(config)?;
            env.call_method(service, jni_str!("establishTunnel"), jni_sig!("(Ljava/lang/String;)I"), &[JValue::Object(&text)])?.i()
        }).ok_or("The VPN service is not running.")?;
        if fd < 0 { return Err("Android refused to create the VPN interface. Check that no other VPN app is always-on.".into()); }
        Ok(fd)
    }

    /// Asks the service to bind a socket to the current tunnel's network,
    /// so it can reach the network only through the tunnel. False when
    /// there is no service or tunnel, or Android refused.
    pub(crate) fn bind_to_tunnel(fd: RawFd) -> bool {
        with_service(|env, service| env.call_method(service, jni_str!("bindToTunnel"), jni_sig!("(I)Z"), &[JValue::Int(fd)])?.z())
            .unwrap_or(false)
    }

    /// Asks the service to put its blocking interface in place of the
    /// tunnel's, which stops all traffic until the next tunnel is up.
    pub(crate) fn block() -> bool {
        with_service(|env, service| env.call_method(service, jni_str!("blockTraffic"), jni_sig!("()Z"), &[])?.z()).unwrap_or(false)
    }

    /// Tells the service that the tunnel started reconnecting or is connected again.
    pub(crate) fn status_changed() {
        let _ = with_service(|env, service| env.call_method(service, jni_str!("onStatusChanged"), jni_sig!("()V"), &[]).map(drop));
    }

    pub(crate) fn tunnel_down(reason: &str) {
        let _ = with_service(|env, service| {
            let text = env.new_string(reason)?;
            env.call_method(service, jni_str!("onTunnelDown"), jni_sig!("(Ljava/lang/String;)V"), &[JValue::Object(&text)]).map(drop)
        });
    }

    // Preserve the JSON error contract for panics from the core. The JNI
    // wrappers also catch panics during argument and return value conversion.
    fn reply<'a>(env: &mut Env<'a>, body: impl FnOnce() -> String) -> JniResult<JString<'a>> {
        let value = catch_unwind(AssertUnwindSafe(body))
            .unwrap_or_else(|_| crate::failure("Internal error in the VPN library."));
        env.new_string(value)
    }

    fn init<'a>(env: &mut Env<'a>, _: JClass, files: JString) -> JniResult<JString<'a>> {
        let files = files.try_to_string(env)?;
        reply(env, || crate::api::init(&files))
    }

    fn request<'a>(env: &mut Env<'a>, _: JClass, action: JString, first: JString, second: JString) -> JniResult<JString<'a>> {
        let action = action.try_to_string(env)?;
        let first = first.try_to_string(env)?;
        let second = second.try_to_string(env)?;
        reply(env, || crate::api::request(&action, &first, &second))
    }

    fn attach(env: &mut Env, _: JClass, service: JObject) -> JniResult<()> {
        let global = env.new_global_ref(service)?;
        *SERVICE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(global));
        Ok(())
    }

    fn connect<'a>(env: &mut Env<'a>, class: JClass, service: JObject, provider: JString, options: JString) -> JniResult<JString<'a>> {
        let provider = provider.try_to_string(env)?;
        let options = options.try_to_string(env)?;
        attach(env, class, service)?;
        reply(env, || crate::api::connect(&provider, &options))
    }

    fn disconnect<'a>(env: &mut Env<'a>, _: JClass) -> JniResult<JString<'a>> {
        reply(env, crate::api::disconnect)
    }

    fn detach(_: &mut Env, _: JClass) -> JniResult<()> {
        let _ = catch_unwind(|| { let _ = crate::api::disconnect(); });
        *SERVICE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }

    fn cancel(_: &mut Env, _: JClass) -> JniResult<()> {
        crate::api::cancel();
        Ok(())
    }

    fn network_changed(_: &mut Env, _: JClass) -> JniResult<()> {
        crate::api::network_changed();
        Ok(())
    }

    fn status<'a>(env: &mut Env<'a>, _: JClass) -> JniResult<JString<'a>> {
        reply(env, crate::api::status)
    }

    fn logs<'a>(env: &mut Env<'a>, _: JClass) -> JniResult<JString<'a>> {
        reply(env, crate::api::logs)
    }

    const METHODS: &[NativeMethod] = &[
        native_method! { static fn init(files: JString) -> JString, },
        native_method! { static fn request(action: JString, first: JString, second: JString) -> JString, },
        native_method! { static fn attach(service: JObject), },
        native_method! { static fn connect(service: JObject, provider: JString, options: JString) -> JString, },
        native_method! { static fn disconnect() -> JString, },
        native_method! { static fn detach(), },
        native_method! { static fn cancel(), },
        native_method! { static fn network_changed(), },
        native_method! { static fn status() -> JString, },
        native_method! { static fn logs() -> JString, },
    ];

    #[no_mangle]
    pub extern "system" fn JNI_OnLoad(raw: *mut jni::sys::JavaVM, _: *mut c_void) -> jint {
        let registered = catch_unwind(AssertUnwindSafe(|| -> JniResult<()> {
            // SAFETY: Android supplies its live VM when loading the library.
            let vm = unsafe { JavaVM::from_raw(raw) };
            vm.attach_current_thread(|env| -> JniResult<()> {
                let class = env.find_class(jni_str!("net/mustela/vpn/Native"))?;
                // SAFETY: All methods match Native.kt's @JvmStatic declarations.
                // native_method! generates the ABI wrappers and their descriptors.
                unsafe { env.register_native_methods(class, METHODS) }
            })?;
            let _ = VM.set(vm);
            Ok(())
        }));
        match registered {
            Ok(Ok(())) => JNI_VERSION_1_6,
            _ => JNI_ERR,
        }
    }
}
