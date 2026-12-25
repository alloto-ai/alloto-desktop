//! Replacing the app on a Mac: copy the new version out of the disk image,
//! check that it comes from the same developer, swap the two, and open the new
//! one as soon as this one has ended.

use std::{
    ffi::{CString, OsStr},
    io,
    os::unix::{ffi::OsStrExt as _, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use alloto_updater::{Os, OsVersion, Target};

use super::{ARCH, io_issue};
use crate::ui::{
    contract::{ErrorCode, Issue},
    preferences::platform_path::current_account_home,
};

/// The app this process runs from. An app opened from the disk image, or one
/// macOS runs from a temporary copy, has no place of its own to update.
pub(super) fn installed() -> Option<PathBuf> {
    bundle_of(&std::env::current_exe().ok()?.canonicalize().ok()?)
}

fn bundle_of(executable: &Path) -> Option<PathBuf> {
    let app = executable.ancestors().nth(3)?;
    let own_place = executable.strip_prefix(app).ok()?.parent()? == Path::new("Contents/MacOS")
        && app.extension() == Some(OsStr::new("app"))
        && !app.starts_with("/Volumes")
        && !app
            .components()
            .any(|part| part.as_os_str() == "AppTranslocation");
    own_place.then(|| app.to_path_buf())
}

pub(super) fn folder() -> Option<PathBuf> {
    let home = current_account_home().ok()?;
    Some(home.join("Library/Application Support/Alloto/updater"))
}

pub(super) fn target() -> Option<Target> {
    let version = run("/usr/bin/sw_vers", ["-productVersion"]).ok()?;
    Some(Target::new(Os::Macos, ARCH, os_version(&version)?))
}

fn os_version(text: &str) -> Option<OsVersion> {
    let mut parts = [0; 3];
    let mut numbers = text.trim().split('.');
    for part in &mut parts {
        match numbers.next() {
            Some(number) => *part = number.parse().ok()?,
            None => break,
        }
    }
    (parts[0] > 0 && numbers.next().is_none())
        .then(|| OsVersion::new(parts[0], parts[1], parts[2], 0))
}

pub(super) fn install(app: &Path, package: &Path, version: &str) -> Result<(), Issue> {
    replace(app, package, version)?;
    let open = [
        OsStr::new("/usr/bin/open"),
        OsStr::new("-n"),
        app.as_os_str(),
    ];
    if let Err(error) = once_ended(std::process::id(), open) {
        let _ = swap(&package.with_file_name("Alloto.app"), app);
        return Err(io_issue(error));
    }
    Ok(())
}

/// Run `command` when the process `old` has ended. The Dock keeps two icons for
/// an app that ran twice at the same time, even after both have closed.
///
/// `old` is about to quit by itself. A window that waits for the graphics card
/// can hold that up, so after three seconds it is told to end.
fn once_ended<'a>(old: u32, command: impl IntoIterator<Item = &'a OsStr>) -> io::Result<()> {
    Command::new("/bin/sh")
        .arg("-c")
        .arg(
            r#"n=0
            while kill -0 "$0" 2>/dev/null; do
                n=$((n + 1)); [ $n -ne 30 ] || kill "$0"; sleep 0.1
            done
            exec "$@""#,
        )
        .arg(old.to_string())
        .args(command)
        // macOS ends what is left in an app's process group when the app quits.
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

/// Put the version inside `package` at `app`. The one it replaces stays beside
/// the package until the next update check clears the folder.
fn replace(app: &Path, package: &Path, version: &str) -> Result<(), Issue> {
    let fresh = package.with_file_name("Alloto.app");
    let mount = package.with_file_name("mount");
    match std::fs::remove_dir_all(&fresh) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(io_issue(error)),
        _ => {}
    }
    run(
        "/usr/bin/hdiutil",
        [
            OsStr::new("attach"),
            OsStr::new("-nobrowse"),
            OsStr::new("-readonly"),
            OsStr::new("-noautoopen"),
            OsStr::new("-mountpoint"),
            mount.as_os_str(),
            package.as_os_str(),
        ],
    )?;
    let copied = run(
        "/usr/bin/ditto",
        [mount.join("Alloto.app").as_os_str(), fresh.as_os_str()],
    );
    let _ = run(
        "/usr/bin/hdiutil",
        [
            OsStr::new("detach"),
            OsStr::new("-force"),
            mount.as_os_str(),
        ],
    );
    copied?;

    let refused = || Issue::new(ErrorCode::Conflict);
    run(
        "/usr/bin/codesign",
        [
            OsStr::new("--verify"),
            OsStr::new("--deep"),
            OsStr::new("--strict"),
            OsStr::new(&format!("-R={}", requirement(app)?)),
            fresh.as_os_str(),
        ],
    )
    .map_err(|_| refused())?;
    let found = run(
        "/usr/bin/plutil",
        [
            OsStr::new("-extract"),
            OsStr::new("CFBundleShortVersionString"),
            OsStr::new("raw"),
            OsStr::new("-o"),
            OsStr::new("-"),
            fresh.join("Contents/Info.plist").as_os_str(),
        ],
    )?;
    if found.trim() != version {
        return Err(refused());
    }
    swap(&fresh, app).map_err(io_issue)
}

/// What macOS itself uses to recognise the installed app: its identifier and
/// the developer who signed it.
fn requirement(app: &Path) -> Result<String, Issue> {
    let text = run(
        "/usr/bin/codesign",
        [OsStr::new("-d"), OsStr::new("-r-"), app.as_os_str()],
    )?;
    text.lines()
        .find_map(|line| line.split_once("designated => "))
        .map(|(_, requirement)| requirement.trim().to_owned())
        .ok_or_else(|| Issue::new(ErrorCode::Conflict))
}

/// Exchange two folders in one step, so there is never a moment without the app.
fn swap(from: &Path, to: &Path) -> io::Result<()> {
    let [from, to] = [from, to].map(|path| CString::new(path.as_os_str().as_bytes()));
    let (from, to) = (from?, to?);
    // SAFETY: both arguments are live, NUL-terminated strings.
    match unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_SWAP) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn run<A: AsRef<OsStr>>(
    program: &str,
    arguments: impl IntoIterator<Item = A>,
) -> Result<String, Issue> {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .map_err(io_issue)?;
    if !output.status.success() {
        return Err(Issue::new(ErrorCode::Unknown));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::{fs::MetadataExt as _, process::ExitStatusExt as _},
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn only_an_app_in_its_own_place_can_be_replaced() {
        let app = |executable: &str| bundle_of(Path::new(executable));
        assert_eq!(
            app("/Applications/Alloto.app/Contents/MacOS/alloto-desktop"),
            Some("/Applications/Alloto.app".into())
        );
        for elsewhere in [
            "/Volumes/Alloto/Alloto.app/Contents/MacOS/alloto-desktop",
            "/private/var/folders/x/AppTranslocation/A/d/Alloto.app/Contents/MacOS/alloto-desktop",
            "/Users/me/alloto/target/debug/alloto-desktop",
            "/alloto-desktop",
        ] {
            assert_eq!(app(elsewhere), None, "{elsewhere}");
        }
    }

    #[test]
    fn os_versions_parse_like_sw_vers_prints_them() {
        assert_eq!(os_version("14.5\n"), Some(OsVersion::new(14, 5, 0, 0)));
        assert_eq!(os_version("26"), Some(OsVersion::new(26, 0, 0, 0)));
        assert_eq!(os_version("15.6.1"), Some(OsVersion::new(15, 6, 1, 0)));
        for bad in ["", "x", "15.x", "1.2.3.4"] {
            assert_eq!(os_version(bad), None, "{bad}");
        }
    }

    /// Start something that stays open, and what is to follow it.
    fn old_and_new(name: &str) -> (std::process::Child, PathBuf) {
        let opened = std::env::temp_dir().join(format!("alloto-{name}-{}", std::process::id()));
        let old = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        once_ended(old.id(), [OsStr::new("/usr/bin/touch"), opened.as_os_str()]).unwrap();
        (old, opened)
    }

    fn opens(opened: &Path) {
        let end = Instant::now() + Duration::from_secs(10);
        while !opened.exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::remove_file(opened).expect("the new version never opened");
    }

    #[test]
    fn the_new_version_waits_until_the_old_one_has_ended() {
        let (mut old, opened) = old_and_new("ends");
        std::thread::sleep(Duration::from_millis(500));
        let early = opened.exists();
        old.kill().unwrap();
        old.wait().unwrap();
        assert!(!early, "both would run at the same time");
        opens(&opened);
    }

    #[test]
    fn an_old_version_that_does_not_quit_is_ended() {
        let (mut old, opened) = old_and_new("stuck");
        let start = Instant::now();
        assert_eq!(old.wait().unwrap().signal(), Some(libc::SIGTERM));
        assert!(start.elapsed() > Duration::from_secs(2), "no time to quit");
        opens(&opened);
    }

    fn make_app(at: &Path, version: &str) {
        fs::create_dir_all(at.join("Contents/MacOS")).unwrap();
        fs::copy("/usr/bin/true", at.join("Contents/MacOS/alloto-desktop")).unwrap();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>ai.alloto.desktop.test</string>
            <key>CFBundleExecutable</key><string>alloto-desktop</string>
            <key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"#
        );
        fs::write(at.join("Contents/Info.plist"), plist).unwrap();
        run(
            "/usr/bin/codesign",
            [
                OsStr::new("--force"),
                OsStr::new("--sign"),
                OsStr::new("-"),
                at.as_os_str(),
            ],
        )
        .unwrap();
    }

    fn package(folder: &Path, name: &str) -> PathBuf {
        let package = folder.join(format!("{name}.dmg"));
        run(
            "/usr/bin/hdiutil",
            [
                OsStr::new("create"),
                OsStr::new("-srcfolder"),
                folder.join(name).as_os_str(),
                OsStr::new("-format"),
                OsStr::new("UDZO"),
                package.as_os_str(),
            ],
        )
        .unwrap();
        package
    }

    /// Signed without an identity, macOS recognises exactly this one build:
    /// the same build may take its place, any other one may not.
    #[test]
    fn only_a_build_the_installed_one_vouches_for_takes_its_place() {
        let temp = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("alloto-replace-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let app = temp.join("installed/Alloto.app");
        make_app(&app, "0.3.0");
        run(
            "/usr/bin/ditto",
            [app.as_os_str(), temp.join("same/Alloto.app").as_os_str()],
        )
        .unwrap();
        make_app(&temp.join("other/Alloto.app"), "0.3.1");
        let inode = || fs::metadata(&app).unwrap().ino();
        let before = inode();

        let other = replace(&app, &package(&temp, "other"), "0.3.1").unwrap_err();
        assert_eq!(other.code, ErrorCode::Conflict);
        let same = package(&temp, "same");
        let version = replace(&app, &same, "0.3.1").unwrap_err();
        assert_eq!(version.code, ErrorCode::Conflict);
        assert_eq!(inode(), before);

        replace(&app, &same, "0.3.0").unwrap();
        assert_ne!(inode(), before);
        assert_eq!(fs::metadata(temp.join("Alloto.app")).unwrap().ino(), before);
        assert!(!temp.join("mount").join("Alloto.app").exists());
        fs::remove_dir_all(&temp).unwrap();
    }
}
