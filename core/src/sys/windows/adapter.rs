//! Removes a Wintun adapter that outlived the tunnel that created it.
//!
//! Wintun deletes an adapter when its handle is closed. When the process that
//! owned it exits first, for example a service that an installer stopped
//! during an upgrade, Windows can keep the adapter and its name for many
//! seconds, and the next tunnel cannot take the name. Only an adapter that
//! Wintun created and that carries the given name is removed, the same way
//! Wintun removes its own orphaned adapters.
use super::net::{luid, wide};
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToGuid;
use windows_sys::Win32::System::Registry::{RegCloseKey, RegQueryValueExW, KEY_QUERY_VALUE, REG_SZ};

/// Wintun's device enumerators: software devices on Windows 10 and later,
/// root devices on older systems.
const ENUMERATORS: [&str; 2] = ["SWD\\Wintun", "ROOT\\Wintun"];

struct DeviceList(HDEVINFO);
impl Drop for DeviceList {
    fn drop(&mut self) { unsafe { SetupDiDestroyDeviceInfoList(self.0) }; }
}

/// Formats a GUID the way the registry stores NetCfgInstanceId.
pub(crate) fn guid_text(guid: &GUID) -> String {
    format!("{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}", guid.data1, guid.data2, guid.data3,
        guid.data4[0], guid.data4[1], guid.data4[2], guid.data4[3], guid.data4[4], guid.data4[5], guid.data4[6], guid.data4[7])
}

fn instance_id(devices: &DeviceList, device: &SP_DEVINFO_DATA) -> Option<String> {
    let key = unsafe { SetupDiOpenDevRegKey(devices.0, device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE) };
    if key.is_null() || key == INVALID_HANDLE_VALUE { return None; }
    let mut value = [0u16; 64];
    let mut size = std::mem::size_of_val(&value) as u32;
    let mut kind = 0;
    let code = unsafe { RegQueryValueExW(key, wide("NetCfgInstanceId").as_ptr(), std::ptr::null(), &mut kind,
        value.as_mut_ptr().cast(), &mut size) };
    unsafe { RegCloseKey(key) };
    if code != ERROR_SUCCESS || kind != REG_SZ { return None; }
    let length = (size as usize / 2).min(value.len());
    let text = String::from_utf16_lossy(&value[..length]);
    Some(text.trim_end_matches('\0').to_owned())
}

fn remove(devices: &DeviceList, device: &SP_DEVINFO_DATA) -> Result<(), String> {
    let params = SP_REMOVEDEVICE_PARAMS {
        ClassInstallHeader: SP_CLASSINSTALL_HEADER { cbSize: std::mem::size_of::<SP_CLASSINSTALL_HEADER>() as u32, InstallFunction: DIF_REMOVE },
        Scope: DI_REMOVEDEVICE_GLOBAL,
        HwProfile: 0,
    };
    let removed = unsafe {
        SetupDiSetClassInstallParamsW(devices.0, device, &params.ClassInstallHeader, std::mem::size_of_val(&params) as u32) != 0
            && SetupDiCallClassInstaller(DIF_REMOVE, devices.0, device) != 0
    };
    if removed { Ok(()) } else { Err(format!("Windows refused to remove the adapter (error {}).", unsafe { GetLastError() })) }
}

/// Creates a Wintun adapter named `alias` with the signed wintun.dll installed
/// next to the service. Dropping the last reference removes the adapter. When
/// a stale adapter still holds the name, Wintun renames that one aside.
pub(crate) fn create_wintun(alias: &str) -> Result<std::sync::Arc<wintun_bindings::Adapter>, String> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("wintun.dll");
    let wintun = unsafe { wintun_bindings::load_from_path(&path) }
        .map_err(|error| format!("Could not load {}: {error}", path.display()))?;
    // Windows can keep a just-deleted adapter's name reserved for a moment,
    // and then names the new adapter "MustelaVPN 1". Tunnels find their
    // adapter by name, so drop such an adapter and try again.
    let mut last = String::new();
    for attempt in 0..6 {
        if attempt != 0 { std::thread::sleep(std::time::Duration::from_secs(1)); }
        let adapter = wintun_bindings::Adapter::create(&wintun, alias, "MustelaVPN", None)
            .map_err(|error| format!("Could not create the {alias} adapter: {error}"))?;
        match adapter.get_name() {
            Ok(name) if name == alias => return Ok(adapter),
            Ok(name) => last = name,
            Err(error) => return Err(format!("Could not read the new adapter's name: {error}")),
        }
    }
    Err(format!("Windows named the new adapter {last} because {alias} is still in use. Try again in a few seconds."))
}

/// Removes the Wintun adapter named `alias`. Returns false when no adapter
/// has that name, and an error when the adapter is not a Wintun adapter or
/// Windows refuses to remove it.
pub(crate) fn remove_wintun(alias: &str) -> Result<bool, String> {
    let Some(interface) = luid(alias) else { return Ok(false); };
    let mut guid = GUID::default();
    if unsafe { ConvertInterfaceLuidToGuid(&interface, &mut guid) } != ERROR_SUCCESS {
        // The adapter disappeared while we looked it up.
        return Ok(false);
    }
    let wanted = guid_text(&guid);
    let mut seen = Vec::new();
    for enumerator in ENUMERATORS {
        let handle = unsafe { SetupDiGetClassDevsExW(&GUID_DEVCLASS_NET, wide(enumerator).as_ptr(), std::ptr::null_mut(), 0,
            0, std::ptr::null(), std::ptr::null()) };
        if handle == -1 {
            seen.push(format!("{enumerator}: error {}", unsafe { GetLastError() }));
            continue;
        }
        let devices = DeviceList(handle);
        for index in 0.. {
            let mut device = SP_DEVINFO_DATA { cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
            if unsafe { SetupDiEnumDeviceInfo(devices.0, index, &mut device) } == 0 {
                if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS { break; }
                continue;
            }
            match instance_id(&devices, &device) {
                Some(id) if id.eq_ignore_ascii_case(&wanted) => {
                    remove(&devices, &device)?;
                    return Ok(true);
                }
                Some(id) => seen.push(id),
                None => seen.push(format!("{enumerator} #{index}: no NetCfgInstanceId")),
            }
        }
    }
    if luid(alias).is_none() { return Ok(false); }
    Err(format!("no Wintun device has the interface GUID {wanted} of {alias} (found: {})",
        if seen.is_empty() { "none".to_owned() } else { seen.join(", ") }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_guids_like_net_cfg_instance_id() {
        let guid = GUID::from_u128(0x4d36e972_e325_11ce_bfc1_08002be10318);
        assert_eq!(guid_text(&guid), "{4D36E972-E325-11CE-BFC1-08002BE10318}");
    }
}
