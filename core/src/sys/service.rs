//! Installs and removes Mustela VPN on Linux: the app and the system service, side by side.
//!
//! `mustela-service --install-service UID keep|disconnect` installs the copy it is
//! run from, with the app and the `lib` folder beside it, for the desktop user UID. It keeps the
//! service's state, and puts the previous installation back if the new one doesn't
//! start. `keep` refuses to cut a connection that is up. `--uninstall-service`
//! undoes it. The Windows counterpart is `sys/windows/service.rs`.
use super::{app_group, lock_file, owned_by_user, set_mode, shared_writable, O_NOFOLLOW};
use crate::{checked, Runner, System};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{chown, symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const DIRECTORY: &str = "/usr/local/mustela";
const UNIT: &str = "/etc/systemd/system/mustela.service";
const UNIT_TEXT: &str = include_str!("../../../packaging/mustela.service");
/// The line that identifies the unit as Mustela VPN's.
const EXEC_START: &str = "ExecStart=/usr/local/mustela/mustela-service --dns-router";
const NAME: &str = "mustela.service";
/// Also taken by the shell installer of 1.18.1 and earlier.
const LOCK: &str = "/run/mustela-dns-install.lock";
/// The app's menu entry, a link like the unit.
const ENTRY: &str = "/usr/local/share/applications/mustela.desktop";
const ENTRY_TEXT: &str = include_str!("../../../packaging/mustela.desktop");
/// What the installation holds, then what only earlier versions put there.
/// Anything else stops the installer, which replaces the whole folder.
const CONTENTS: [&str; 11] = ["mustela-service", "mustela", "lib", "mustela.service", "mustela.desktop", "mustela.png", "owner", "state",
    "install-service", "MustelaVPN.AppImage", "app"];
/// Where a running service unpacks its next version, inside `state`: the one folder of
/// the installation that its sandbox lets it write.
pub(super) const UPDATE: &str = "update";
/// systemd stops the service within 30 s, then runs its network recovery.
const SYSTEMD: u64 = 90;

pub(crate) fn install(owner: &str, approval: &str) -> Result<(), String> {
    if std::env::var("PKEXEC_UID").is_ok_and(|uid| uid != owner) {
        return Err("The desktop user does not match the user who approved the installation.".into());
    }
    let program = std::env::current_exe().map_err(|error| error.to_string())?;
    let package = program.parent().ok_or("Invalid service package path.")?;
    Root::default().install(&System, package, owner, approval)
}

pub(crate) fn uninstall() -> Result<(), String> {
    Root::default().uninstall(&System, || {
        crate::route_guard::forget_closed();
        crate::routing_service::recover_network()
    })
}

/// The file system that is changed: `/`, or a temporary folder in tests.
struct Root(PathBuf);
impl Default for Root { fn default() -> Self { Self("/".into()) } }

/// The installer's working folder, on the same file system as the installation.
struct Stage(PathBuf);
impl Drop for Stage { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

impl Root {
    fn at(&self, path: &str) -> PathBuf { self.0.join(path.trim_start_matches('/')) }

    fn install<R: Runner>(&self, runner: &R, package: &Path, owner: &str, approval: &str) -> Result<(), String> {
        if owner.parse::<u32>().map_or(true, |uid| uid == 0) { return Err("Invalid desktop user.".into()); }
        if !["keep", "disconnect"].contains(&approval) { return Err("Invalid service update choice.".into()); }
        let systemd = checked(runner, "systemctl", &["--version"], crate::SHORT)?;
        if systemd.split_whitespace().nth(1).and_then(|version| version.parse::<u32>().ok()).unwrap_or(0) < 252 {
            return Err("Mustela VPN encrypted DNS requires systemd 252 or newer.".into());
        }
        if !active(runner, "systemd-resolved") { return Err("Start systemd-resolved before installing Mustela VPN.".into()); }
        let _lock = lock_file(&self.at(LOCK))?;
        self.check()?;

        let group = self.app_group(runner)?;

        println!("Copying the app and the service from {}", package.display());
        let stage = Stage(self.at(&format!("/usr/local/.mustela-install.{}", crate::sys::random_uuid()?)));
        super::create_private_dir(&stage.0).map_err(|error| failed("create", &stage.0, error))?;
        let new = stage.0.join("new");
        let (program, app) = (new.join("mustela-service"), new.join("mustela"));
        fs::create_dir(&new).and_then(|()| set_mode(&new, 0o755)).map_err(|error| failed("create", &new, error))?;
        copy_file(&package.join("mustela-service"), &program, 0o755)?;
        copy_file(&package.join("mustela"), &app, 0o755)?;
        copy_file(&package.join("mustela.png"), &new.join("mustela.png"), 0o644)?;
        let libraries = package.join("lib");
        if exists(&libraries) { copy_tree(&libraries, &new.join("lib"), false, None)?; }
        for (name, text) in [(NAME, UNIT_TEXT), ("mustela.desktop", ENTRY_TEXT), ("owner", &format!("{owner}\n"))] {
            let path = new.join(name);
            fs::write(&path, text).and_then(|()| set_mode(&path, 0o644)).map_err(|error| failed("write", &path, error))?;
        }
        let version = version_of(&program)?;
        if version_of(&app)? != version { return Err("The app and the service in this package are of different versions.".into()); }
        // Only now, as changing the group clears the set-group-ID bit.
        chown(&app, None, Some(group)).and_then(|()| set_mode(&app, app_group::MODE)).map_err(|error| failed("change", &app, error))?;

        let was_active = active(runner, NAME);
        if was_active {
            if approval == "keep" && self.at("/sys/class/net").join(crate::TUNNEL).exists() {
                return Err("The VPN is connected. Disconnect it or approve disconnecting before installing.".into());
            }
            println!("Stopping the previous service");
            stop(runner, "stop")?;
        }
        // Copied once the service has stopped, so its credentials cannot change meanwhile.
        if let Err(error) = self.copy_state(&new.join("state")) {
            if was_active { checked(runner, "systemctl", &["start", NAME], SYSTEMD)?; }
            return Err(format!("Could not copy the service data. {error}"));
        }

        println!("Installing Mustela VPN {version} in {DIRECTORY}");
        // Versions before the unit was a link wrote the file itself.
        let unit = self.at(UNIT);
        let unit_file = if unit.is_symlink() { None } else { fs::read(&unit).ok() };
        let had_unit = exists(&unit);
        let Err(error) = self.replace(runner, &new, &stage.0.join("previous")) else {
            println!("The service is running");
            return self.link_entry();
        };
        eprintln!("{error} Its last messages:");
        if let Ok(log) = runner.run("journalctl", &["--unit", NAME, "--lines", "20", "--no-pager", "--output", "cat"], crate::SHORT) {
            eprintln!("{}", log.out.trim());
        }
        println!("Restoring the previous installation");
        if let Err(error) = self.restore(runner, &stage.0, unit_file.as_deref(), had_unit) {
            // The working folder may now hold the only copy of the service's data.
            let kept = stage.0.display().to_string();
            std::mem::forget(stage);
            return Err(format!("The upgrade failed, and so did restoring the previous installation: {error} Its files are in {kept}."));
        }
        Err(if had_unit { "The upgrade failed. The previous installation was restored." }
            else { "The Mustela VPN service could not start." }.into())
    }

    /// Refuses to touch anything that isn't a Mustela VPN installation, or that another user could change.
    fn check(&self) -> Result<(), String> {
        for path in ["/usr/local", "/etc/systemd", "/etc/systemd/system", DIRECTORY] {
            let path = self.at(path);
            match fs::symlink_metadata(&path) {
                Ok(found) if found.is_dir() && owned_by_user(&found) && !shared_writable(&found) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound && path == self.at(DIRECTORY) => {}
                _ => return Err(format!("Unsafe directory: {}", path.display())),
            }
        }
        for entry in fs::read_dir(self.at(DIRECTORY)).into_iter().flatten() {
            let entry = entry.map_err(|error| error.to_string())?;
            let (name, path) = (entry.file_name(), entry.path());
            let name = name.to_string_lossy();
            if !CONTENTS.contains(&&*name) && !name.starts_with(".mustela-service.") {
                return Err(format!("Unexpected file in the Mustela VPN installation: {}", path.display()));
            }
            let found = fs::symlink_metadata(&path).map_err(|error| failed("read", &path, error))?;
            if found.is_symlink() || !owned_by_user(&found) || shared_writable(&found) {
                return Err(format!("Unsafe file in the Mustela VPN installation: {}", path.display()));
            }
        }
        let unit = self.at(UNIT);
        let ours = match fs::read_link(&unit) {
            Ok(target) => target == self.at(DIRECTORY).join(NAME),
            Err(_) => !exists(&unit) || fs::read_to_string(&unit).is_ok_and(|text| text.lines().any(|line| line == EXEC_START)),
        };
        if ours { Ok(()) } else { Err(format!("This is not Mustela VPN's service: {}", unit.display())) }
    }

    /// The group that only the installed app gets (`app_group.rs`), created if it isn't there.
    fn app_group<R: Runner>(&self, runner: &R) -> Result<u32, String> {
        checked(runner, "systemd-sysusers", &["--inline", &format!("g {} -", app_group::NAME)], crate::SHORT)?;
        let groups = self.at("/etc/group");
        let groups = fs::read_to_string(&groups).map_err(|error| failed("read", &groups, error))?;
        let fields = groups.lines().map(|line| line.split(':').collect::<Vec<_>>()).find(|fields| fields[0] == app_group::NAME);
        match fields.as_deref() {
            Some([_, _, id, ""]) => id.parse().ok().filter(|id| *id != 0).ok_or_else(|| format!("Invalid ID of the group {}: {id}", app_group::NAME)),
            Some(_) => Err(format!("The group {} has members, who could all control the VPN. Remove them first.", app_group::NAME)),
            None => Err(format!("The group {} was not created.", app_group::NAME)),
        }
    }

    fn copy_state(&self, new: &Path) -> Result<(), String> {
        let state = self.at(DIRECTORY).join("state");
        if !exists(&state) { return super::create_private_dir(new).map_err(|error| failed("create", new, error)); }
        // An update runs from this folder, and has already been copied.
        copy_tree(&state, new, true, Some(UPDATE))
    }

    fn replace<R: Runner>(&self, runner: &R, new: &Path, previous: &Path) -> Result<(), String> {
        let directory = self.at(DIRECTORY);
        if exists(&directory) { rename(&directory, previous)?; }
        rename(new, &directory)?;
        self.link_unit()?;
        self.start(runner)
    }

    fn restore<R: Runner>(&self, runner: &R, stage: &Path, unit_file: Option<&[u8]>, had_unit: bool) -> Result<(), String> {
        let _ = runner.run("systemctl", &["disable", "--now", NAME], SYSTEMD);
        // systemd refuses to start a service that has just failed too often.
        let _ = runner.run("systemctl", &["reset-failed", NAME], crate::SHORT);
        let (directory, unit, previous) = (self.at(DIRECTORY), self.at(UNIT), stage.join("previous"));
        if !exists(&stage.join("new")) { fs::remove_dir_all(&directory).map_err(|error| failed("remove", &directory, error))?; }
        if exists(&previous) { rename(&previous, &directory)?; }
        remove(&unit)?;
        if !had_unit { return checked(runner, "systemctl", &["daemon-reload"], SYSTEMD).map(drop); }
        match unit_file {
            Some(text) => fs::write(&unit, text).and_then(|()| set_mode(&unit, 0o644)).map_err(|error| failed("write", &unit, error))?,
            None => self.link_unit()?,
        }
        self.start(runner)
    }

    fn link_unit(&self) -> Result<(), String> {
        let unit = self.at(UNIT);
        remove(&unit)?;
        symlink(self.at(DIRECTORY).join(NAME), &unit).map_err(|error| failed("create", &unit, error))
    }

    fn link_entry(&self) -> Result<(), String> {
        let entry = self.at(ENTRY);
        let folder = entry.parent().expect("a file's path");
        fs::create_dir_all(folder).map_err(|error| failed("create", folder, error))?;
        remove(&entry)?;
        symlink(self.at(DIRECTORY).join("mustela.desktop"), &entry).map_err(|error| failed("create", &entry, error))
    }

    /// Starts the installed service, now and at boot, and waits until it reports its version.
    fn start<R: Runner>(&self, runner: &R) -> Result<(), String> {
        let (unit, version) = (self.at(UNIT), self.at(crate::routing_service::VERSION));
        remove(&version)?;
        // systemctl enables a linked unit only by its path.
        let target = fs::read_link(&unit).unwrap_or(unit);
        checked(runner, "systemctl", &["daemon-reload"], SYSTEMD)?;
        checked(runner, "systemctl", &["enable", "--now", &target.to_string_lossy()], SYSTEMD)?;
        println!("Waiting for the service to start");
        for _ in 0..80 {
            if fs::metadata(&version).is_ok_and(|file| file.len() > 0) && active(runner, NAME) { return Ok(()); }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err("The service did not start.".into())
    }

    fn uninstall<R: Runner>(&self, runner: &R, recover_network: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let _lock = lock_file(&self.at(LOCK))?;
        self.check()?;
        let (directory, unit) = (self.at(DIRECTORY), self.at(UNIT));
        // Without this the kill switch would stay on when the service stops.
        remove(&directory.join("state/block-offline"))?;
        if exists(&unit) {
            println!("Stopping {NAME}");
            stop(runner, "disable")?;
        }
        println!("Restoring DNS, routes and firewall settings");
        recover_network()?;
        println!("Removing {DIRECTORY}, {UNIT} and {ENTRY}");
        remove(&unit)?;
        remove(&self.at(ENTRY))?;
        for path in fs::read_dir(self.at("/run")).into_iter().flatten().flatten().map(|entry| entry.path()) {
            let ours = path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("mustela-"));
            if ours && path != self.at(LOCK) { remove(&path)?; }
        }
        remove(&directory)?;
        // Missing after an old version, and harmless if it stays.
        let _ = runner.run("groupdel", &[app_group::NAME], crate::SHORT);
        checked(runner, "systemctl", &["daemon-reload"], SYSTEMD).map(drop)
    }
}

/// What `program --version` prints, which also shows that its libraries load on this system.
fn version_of(program: &Path) -> Result<String, String> {
    let failed = |reason: String| format!("{} cannot run on this system: {reason}", program.file_name().unwrap_or_default().to_string_lossy());
    let output = Command::new(program).arg("--version").env_remove("LD_LIBRARY_PATH").output().map_err(|error| failed(error.to_string()))?;
    if !output.status.success() { return Err(failed(String::from_utf8_lossy(&output.stderr).trim().to_owned())); }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn failed(action: &str, path: &Path, error: io::Error) -> String { format!("Could not {action} {}: {error}", path.display()) }
/// Counts a dangling link as existing.
fn exists(path: &Path) -> bool { fs::symlink_metadata(path).is_ok() }
fn rename(from: &Path, to: &Path) -> Result<(), String> { fs::rename(from, to).map_err(|error| failed("move", from, error)) }

/// Removes a file, a link or a whole folder, if it is there.
fn remove(path: &Path) -> Result<(), String> {
    let folder = fs::symlink_metadata(path).is_ok_and(|found| found.is_dir());
    match if folder { fs::remove_dir_all(path) } else { fs::remove_file(path) } {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(failed("remove", path, error)),
        _ => Ok(()),
    }
}

fn active<R: Runner>(runner: &R, unit: &str) -> bool {
    runner.run("systemctl", &["is-active", "--quiet", unit], crate::SHORT).is_ok_and(|reply| reply.success)
}

/// Stops the service with `stop`, or with `disable` for good.
fn stop<R: Runner>(runner: &R, command: &str) -> Result<(), String> {
    let args: &[&str] = if command == "disable" { &["disable", "--now", NAME] } else { &["stop", NAME] };
    let result = checked(runner, "systemctl", args, SYSTEMD);
    if active(runner, NAME) {
        return Err(format!("The Mustela VPN service could not be stopped. {}", result.err().unwrap_or_default()));
    }
    Ok(())
}

/// Copies a file with its modification time. A link is refused, not followed.
fn copy_file(from: &Path, to: &Path, mode: u32) -> Result<(), String> {
    let copy = || {
        if !fs::symlink_metadata(from)?.is_file() { return Err(io::Error::other("it is not a regular file")); }
        let mut source = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(from)?;
        let mut target: File = super::create_private_file(to)?;
        io::copy(&mut source, &mut target)?;
        target.set_modified(source.metadata()?.modified()?)?;
        target.set_permissions(fs::Permissions::from_mode(mode))
    };
    copy().map_err(|error| failed("copy", from, error))
}

/// Copies a folder of plain files and folders, leaving out `except`. A `private` one must be
/// this user's own, and only this user can read the copy. Everyone can read any other copy.
fn copy_tree(from: &Path, to: &Path, private: bool, except: Option<&str>) -> Result<(), String> {
    super::create_private_dir(to).map_err(|error| failed("create", to, error))?;
    for entry in fs::read_dir(from).map_err(|error| failed("read", from, error))? {
        let entry = entry.map_err(|error| failed("read", from, error))?;
        if except.is_some_and(|name| entry.file_name() == name) { continue; }
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let found = entry.metadata().map_err(|error| failed("read", &source, error))?;
        if private && !owned_by_user(&found) { return Err(format!("{} belongs to another user.", source.display())); }
        if found.is_dir() { copy_tree(&source, &target, private, None)?; }
        else { copy_file(&source, &target, if private { 0o600 } else { 0o644 })?; }
    }
    set_mode(to, if private { 0o700 } else { 0o755 }).map_err(|error| failed("change", to, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reply;
    use std::cell::{Cell, RefCell};

    /// systemd, as far as the installer uses it.
    struct Systemd<'a> { root: &'a Root, running: Cell<bool>, broken: RefCell<&'static str>, calls: RefCell<Vec<String>> }
    impl Runner for Systemd<'_> {
        fn run(&self, program: &str, args: &[&str], _: u64) -> Result<Reply, String> {
            self.calls.borrow_mut().push(format!("{program} {}", args.join(" ")));
            let mut success = true;
            match args {
                ["is-active", _, "mustela.service"] => success = self.running.get(),
                ["stop" | "disable", ..] => self.running.set(false),
                ["start" | "enable", ..] => {
                    // A version whose program names `broken` does not start.
                    let program = fs::read_to_string(self.root.at(DIRECTORY).join("mustela-service")).unwrap();
                    success = !program.contains(*self.broken.borrow());
                    self.running.set(success);
                    if success { fs::write(self.root.at(crate::routing_service::VERSION), "1").unwrap(); }
                }
                _ => {}
            }
            Ok(Reply { success, out: "systemd 257 (257)".into(), err: String::new() })
        }
    }

    fn package(root: &Root, version: &str) -> PathBuf {
        let package = root.at(&format!("/tmp/{version}"));
        fs::create_dir_all(package.join("lib")).unwrap();
        fs::write(package.join("lib/libx.so"), version).unwrap();
        for program in ["mustela-service", "mustela"] { fs::write(package.join(program), format!("#!/bin/sh\necho {version}\n")).unwrap(); }
        fs::write(package.join("mustela.png"), "").unwrap();
        package
    }

    fn installed(root: &Root) -> String { fs::read_to_string(root.at(DIRECTORY).join("lib/libx.so")).unwrap() }

    /// One installation's whole life. The steps build on each other.
    #[test]
    fn installs_upgrades_rolls_back_and_uninstalls() {
        let stage = Stage(std::env::temp_dir().join(format!("mustela-service-{}", std::process::id())));
        let root = Root(stage.0.clone());
        for path in ["/usr/local", "/etc/systemd/system", "/run", "/sys/class/net"] { fs::create_dir_all(root.at(path)).unwrap(); }
        // Only root can give a file to a group it isn't in.
        let group = match rustix::process::getegid().as_raw() { 0 => 4242, group => group };
        let groups = |members: &str| fs::write(root.at("/etc/group"), format!("root:x:0:\nmustela-vpn:!:{group}:{members}\n")).unwrap();
        groups("");
        for path in ["/usr/local", "/etc/systemd", "/etc/systemd/system"] { set_mode(&root.at(path), 0o755).unwrap(); }
        let systemd = Systemd { root: &root, running: Cell::new(false), broken: RefCell::new("2.0.0"), calls: RefCell::default() };
        let install = |version: &str, approval: &str| root.install(&systemd, &package(&root, version), "1000", approval);
        let (directory, unit) = (root.at(DIRECTORY), root.at(UNIT));
        let mode = |path: &str| fs::metadata(directory.join(path)).unwrap().permissions().mode() & 0o7777;

        // A version that doesn't start leaves nothing behind.
        assert_eq!(install("2.0.0", "keep").unwrap_err(), "The Mustela VPN service could not start.");
        assert!(!exists(&directory) && !exists(&unit));

        install("1.0.0", "keep").unwrap();
        assert_eq!(fs::read_link(&unit).unwrap(), directory.join(NAME));
        assert_eq!(fs::read_to_string(directory.join("owner")).unwrap(), "1000\n");
        assert_eq!([mode("mustela-service"), mode("lib"), mode("lib/libx.so"), mode("owner"), mode("state")], [0o755, 0o755, 0o644, 0o644, 0o700]);

        // Only the app gets the group, and the menu finds it.
        let app = fs::metadata(directory.join("mustela")).unwrap();
        assert_eq!((mode("mustela"), std::os::unix::fs::MetadataExt::gid(&app)), (app_group::MODE, group));
        assert_eq!(fs::read_to_string(root.at(ENTRY)).unwrap(), ENTRY_TEXT);
        groups("someone");
        assert!(install("1.1.0", "disconnect").unwrap_err().contains("has members"));
        groups("");

        // An update keeps the state, but not the folder it was unpacked in.
        fs::create_dir_all(directory.join("state/tor")).unwrap();
        fs::create_dir_all(directory.join("state/update")).unwrap();
        fs::write(directory.join("state/tor/key"), "secret").unwrap();
        fs::write(directory.join("install-service"), "from 1.18.1").unwrap();
        install("1.1.0", "disconnect").unwrap();
        assert_eq!(installed(&root), "1.1.0");
        assert_eq!((fs::read_to_string(directory.join("state/tor/key")).unwrap().as_str(), mode("state/tor/key")), ("secret", 0o600));
        assert!(!exists(&directory.join("state/update")) && !exists(&directory.join("install-service")));

        // One that doesn't start puts the previous version and its state back.
        assert_eq!(install("2.0.0", "disconnect").unwrap_err(), "The upgrade failed. The previous installation was restored.");
        assert_eq!(installed(&root), "1.1.0");
        assert!(systemd.running.get() && exists(&directory.join("state/tor/key")) && exists(&unit));

        // Nothing is touched while connected, or when a file is out of place.
        fs::create_dir(root.at("/sys/class/net/mustela0")).unwrap();
        assert!(install("1.2.0", "keep").unwrap_err().starts_with("The VPN is connected."));
        symlink("/etc/passwd", directory.join("state/link")).unwrap();
        assert!(install("1.2.0", "disconnect").unwrap_err().starts_with("Could not copy the service data."));
        assert!(systemd.running.get());
        fs::write(directory.join("photo.jpg"), "").unwrap();
        for result in [install("1.2.0", "disconnect"), root.uninstall(&systemd, || Ok(()))] {
            assert!(result.unwrap_err().starts_with("Unexpected file"));
        }
        fs::remove_file(directory.join("photo.jpg")).unwrap();
        set_mode(&directory.join("owner"), 0o666).unwrap();
        assert!(install("1.2.0", "disconnect").unwrap_err().starts_with("Unsafe file"));
        set_mode(&directory.join("owner"), 0o644).unwrap();
        assert_eq!(root.install(&systemd, &package(&root, "1.2.0"), "0", "keep").unwrap_err(), "Invalid desktop user.");
        assert_eq!(installed(&root), "1.1.0");

        // Uninstalling takes the kill switch off first, and stops if the network isn't restored.
        fs::write(directory.join("state/block-offline"), "1").unwrap();
        fs::write(root.at("/run/other"), "").unwrap();
        assert_eq!(root.uninstall(&systemd, || Err("no".into())).unwrap_err(), "no");
        assert!(exists(&directory) && !exists(&directory.join("state/block-offline")));
        root.uninstall(&systemd, || Ok(())).unwrap();
        assert!(!exists(&directory) && !exists(&unit) && !exists(&root.at(ENTRY)) && !systemd.running.get());
        let mut left: Vec<_> = fs::read_dir(root.at("/run")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, ["mustela-dns-install.lock", "other"]);
        assert_eq!(fs::read_dir(root.at("/usr/local")).unwrap().count(), 1, "only the share folder is left");
        // Again, with nothing installed.
        root.uninstall(&systemd, || Ok(())).unwrap();
    }

    #[test]
    fn the_packaged_files_name_the_installed_ones() {
        assert!(UNIT_TEXT.lines().any(|line| line == EXEC_START));
        assert!(ENTRY_TEXT.contains(&format!("\nExec={}\nIcon={DIRECTORY}/mustela.png\n", app_group::APP)));
    }
}
