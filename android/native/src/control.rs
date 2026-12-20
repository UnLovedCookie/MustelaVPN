//! The desktop's requests to its service, answered in this process: Android
//! has no service, so provider lists, accounts and timings come from the
//! same functions the desktop's service runs (core/src/service_api.rs).
pub(crate) fn read_service_data(request: &str) -> Result<String, String> {
    let reply = crate::service_api::handle(request).ok_or_else(|| format!("Unsupported request: {request}"))??;
    Ok(reply.strip_prefix("data\n").unwrap_or(&reply).to_owned())
}
