use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_DIRECTORY_INFORMATION, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, FileDirectoryInformation, NtOpenFile,
    NtQueryDirectoryFile,
};
use windows_sys::Win32::Foundation::{
    NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_REPARSE_POINT_ENCOUNTERED,
    STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileAttributeTagInfo, GetFileInformationByHandleEx, QueryDosDeviceW,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::super::{EvidenceError, ExecutableKind};

pub(in crate::install) struct Directory(File);

impl Directory {
    pub(in crate::install) fn open(path: &Path) -> Result<Option<Self>, EvidenceError> {
        let Some((letter, relative)) = disk_path(path) else {
            return Ok(None);
        };
        let Some(device) = local_volume(letter) else {
            return Ok(None);
        };
        // Use the mapping we checked, not the mutable DOS drive alias.
        let Some(directory) = open_entry(None, OsStr::new(&device), true)?.map(Self) else {
            return Ok(None);
        };
        if relative.as_os_str().is_empty() {
            return Ok(Some(directory));
        }
        directory.below(relative)
    }

    pub(in crate::install) fn below(
        &self,
        relative: impl AsRef<Path>,
    ) -> Result<Option<Self>, EvidenceError> {
        let relative = relative.as_ref();
        if !normal_components(relative.components()) {
            return Ok(None);
        }
        let mut directory: Option<Self> = None;
        for component in relative.components() {
            let parent = directory.as_ref().unwrap_or(self);
            let Some(child) = open_entry(Some(&parent.0), component.as_os_str(), true)? else {
                return Ok(None);
            };
            directory = Some(Self(child));
        }
        Ok(directory)
    }

    pub(in crate::install) fn real_dir_names(&self) -> Result<Vec<String>, EvidenceError> {
        // One entry at a time, from the checked handle (never a path lookup).
        // The buffer is aligned for FILE_DIRECTORY_INFORMATION and fits any
        // single name on a Windows disk.
        let mut names = Vec::new();
        let mut buffer = [0u64; 128];
        let mut restart = true;
        loop {
            let mut iosb = IO_STATUS_BLOCK::default();
            // SAFETY: the synchronous directory handle and writable buffers
            // remain valid until the call returns.
            let status = unsafe {
                NtQueryDirectoryFile(
                    self.0.as_raw_handle(),
                    null_mut(),
                    None,
                    null(),
                    &mut iosb,
                    buffer.as_mut_ptr().cast(),
                    size_of_val(&buffer) as u32,
                    FileDirectoryInformation,
                    true,
                    null(),
                    restart,
                )
            };
            match status {
                STATUS_NO_MORE_FILES | STATUS_NO_SUCH_FILE => return Ok(names),
                STATUS_SUCCESS => restart = false,
                _ => return Err(status_error(status)),
            }
            const NAME_OFFSET: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
            if !(NAME_OFFSET..=size_of_val(&buffer)).contains(&iosb.Information) {
                return Err(EvidenceError::Unavailable);
            }
            // SAFETY: the aligned, zero-initialized buffer is large enough for
            // the fixed header, which contains only integers and a WCHAR.
            let entry = unsafe { &*buffer.as_ptr().cast::<FILE_DIRECTORY_INFORMATION>() };
            if entry.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                != FILE_ATTRIBUTE_DIRECTORY
            {
                continue;
            }
            let bytes = entry.FileNameLength as usize;
            if !bytes.is_multiple_of(2) || bytes > iosb.Information - NAME_OFFSET {
                return Err(EvidenceError::Unavailable);
            }
            // SAFETY: NAME_OFFSET is WCHAR-aligned and the returned size was
            // checked against the initialized buffer above.
            let name = unsafe {
                std::slice::from_raw_parts(
                    buffer.as_ptr().cast::<u8>().add(NAME_OFFSET).cast(),
                    bytes / 2,
                )
            };
            if let Ok(name) = String::from_utf16(name)
                && !matches!(name.as_str(), "." | "..")
            {
                names.push(name);
            }
        }
    }

    pub(in crate::install) fn command(
        &self,
        name: &OsStr,
        kind: ExecutableKind,
        _trusted: Option<&Path>,
    ) -> Result<bool, EvidenceError> {
        if kind == ExecutableKind::UnixMode {
            return Ok(false);
        }
        // Skip all reparse points, including launcher links. No client file
        // content is read: this opens the entry for attributes only.
        Ok(open_entry(Some(&self.0), name, false)?.is_some())
    }
}

fn disk_path(path: &Path) -> Option<(u8, &Path)> {
    let mut parts = path.components();
    let Component::Prefix(prefix) = parts.next()? else {
        return None;
    };
    let letter = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
        _ => return None,
    };
    if parts.next()? != Component::RootDir || !normal_components(parts.clone()) {
        return None;
    }
    Some((letter, parts.as_path()))
}

fn normal_components(parts: std::path::Components<'_>) -> bool {
    parts.into_iter().all(|part| match part {
        Component::Normal(name) => {
            // Don't pass a stream, an embedded separator (verbatim '/'),
            // or a spelling that Win32 would normalize before lookup.
            !name
                .encode_wide()
                .any(|c| c == 0 || c == b':' as u16 || c == b'/' as u16)
                && !matches!(name.encode_wide().last(), Some(32 | 46))
        }
        _ => false,
    })
}

fn local_volume(letter: u8) -> Option<String> {
    let drive = [u16::from(letter), u16::from(b':'), 0];
    let mut buf = [0u16; 1024];
    // SAFETY: the drive name is NUL-terminated and buf has the stated size.
    let len = unsafe { QueryDosDeviceW(drive.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    let mapping = buf.get(..len as usize)?;
    let end = mapping.iter().position(|c| *c == 0)?;
    volume_root(&String::from_utf16(&mapping[..end]).ok()?)
}

fn volume_root(mapping: &str) -> Option<String> {
    // Accept only a directly mapped local disk volume. Unknown devices,
    // SUBST, remote-drive redirectors and UNC roots never get opened.
    let number = mapping.strip_prefix(r"\Device\HarddiskVolume")?;
    (!number.is_empty() && number.bytes().all(|c| c.is_ascii_digit()))
        .then(|| format!("{mapping}\\"))
}

fn open_entry(
    parent: Option<&File>,
    name: &OsStr,
    directory: bool,
) -> Result<Option<File>, EvidenceError> {
    let mut name: Vec<u16> = name.encode_wide().collect();
    let bytes =
        u16::try_from(size_of_val(name.as_slice())).map_err(|_| EvidenceError::Unavailable)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.map_or(null_mut(), File::as_raw_handle),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let (access, entry_type) = if directory {
        (
            FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            FILE_DIRECTORY_FILE,
        )
    } else {
        (FILE_READ_ATTRIBUTES, FILE_NON_DIRECTORY_FILE)
    };
    let mut handle = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: the name, attributes, parent and output storage outlive the
    // synchronous call. The final entry can be opened but never reparsed.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attrs,
            &mut iosb,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            entry_type | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        )
    };
    match status {
        STATUS_NO_SUCH_FILE
        | STATUS_OBJECT_NAME_NOT_FOUND
        | STATUS_OBJECT_PATH_NOT_FOUND
        | STATUS_NOT_A_DIRECTORY
        | STATUS_FILE_IS_A_DIRECTORY
        | STATUS_REPARSE_POINT_ENCOUNTERED => return Ok(None),
        STATUS_SUCCESS => {}
        _ => return Err(status_error(status)),
    }
    // SAFETY: successful NtOpenFile transfers a newly owned file handle.
    let file = unsafe { File::from_raw_handle(handle) };
    let mut attributes = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the file handle is live and the writable output has the right
    // layout and size for FileAttributeTagInfo.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&mut attributes as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    } == 0
    {
        return Err(EvidenceError::from_io(&io::Error::last_os_error()));
    }
    Ok((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some(file))
}

fn status_error(status: NTSTATUS) -> EvidenceError {
    // SAFETY: the converter accepts NTSTATUS by value.
    EvidenceError::from_io(&io::Error::from_raw_os_error(
        unsafe { RtlNtStatusToDosError(status) } as i32,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_volume_requires_an_absolute_disk_path_and_a_direct_mapping() {
        for path in [
            r"\\test\share\bin",
            r"\\?\UNC\test\share",
            r"\\.\C:\bin",
            r"C:bin",
            r"\bin",
            r"C:\Windows\..\bin",
        ] {
            assert!(disk_path(Path::new(path)).is_none(), "{path}");
        }
        assert_eq!(
            disk_path(Path::new(r"C:\Windows")),
            Some((b'C', Path::new("Windows")))
        );
        assert_eq!(
            volume_root(r"\Device\HarddiskVolume3").as_deref(),
            Some(r"\Device\HarddiskVolume3\")
        );
        for mapping in [r"\Device\Mup\test\share", r"\??\C:\directory"] {
            assert_eq!(volume_root(mapping), None);
        }
    }
}
