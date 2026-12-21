use std::fs::File;
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle},
};
use std::path::{Component, Path, Prefix};
use std::ptr::null_mut;

use windows_sys::Win32::{
    Foundation::{CloseHandle, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    },
    Security::{
        ACCESS_ALLOWED_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetSecurityDescriptorControl, GetTokenInformation, OWNER_SECURITY_INFORMATION,
        SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, GetDriveTypeW,
        GetVolumeInformationByHandleW, READ_CONTROL,
    },
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, FILE_PERSISTENT_ACLS},
        Threading::{GetCurrentProcess, OpenProcessToken},
        WindowsProgramming::DRIVE_FIXED,
    },
};

use super::{ErrorCode, Issue};

struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

pub(super) fn create(path: &Path) -> Result<File, Issue> {
    let denied = || {
        Issue::new(
            ErrorCode::PermissionDenied,
            "Cannot prove owner-only ACLs on this filesystem.",
        )
        .at_path(path.display().to_string())
    };
    let mut components = path.components();
    let root = match components.next() {
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) =>
        {
            let mut root: Vec<_> = prefix.as_os_str().encode_wide().collect();
            root.extend([b'\\' as u16, 0]);
            root
        }
        _ => return Err(denied()),
    };
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(denied());
    }

    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(denied());
    }
    // Pointer-aligned storage for TOKEN_USER and its maximum-size SID.
    let mut buffer = [0usize; 32];
    let mut needed = 0;
    let queried = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut needed,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if queried == 0 {
        return Err(denied());
    }
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut sid_string = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_string) } == 0 {
        return Err(denied());
    }
    let _sid_string = Local(sid_string.cast());
    let len = (0..)
        .find(|&i| unsafe { *sid_string.add(i) } == 0)
        .expect("terminated SID");
    let sid_text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_string, len) });
    let sddl: Vec<_> = format!("O:{sid_text}D:P(A;;FA;;;{sid_text})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = Local(null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            null_mut(),
        )
    } == 0
    {
        return Err(denied());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Issue::io(path, &std::io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_handle(handle) };

    let mut flags = 0;
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut actual = Local(null_mut());
    let mut control = 0;
    let mut revision = 0;
    let mut ace = null_mut();
    let valid = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        ) != 0
            && flags & FILE_PERSISTENT_ACLS != 0
            && GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut actual.0,
            ) == 0
            && !owner.is_null()
            && EqualSid(owner, sid) != 0
            && GetSecurityDescriptorControl(actual.0, &mut control, &mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && !dacl.is_null()
            && (*dacl).AceCount == 1
            && GetAce(dacl, 0, &mut ace) != 0
            && !ace.is_null()
            && {
                let ace: &ACCESS_ALLOWED_ACE = &*ace.cast();
                u32::from(ace.Header.AceType) == ACCESS_ALLOWED_ACE_TYPE
                    && ace.Header.AceFlags == 0
                    && ace.Mask == FILE_ALL_ACCESS
                    && EqualSid((&raw const ace.SidStart).cast_mut().cast(), sid) != 0
            }
    };
    if !valid {
        // Closing the handle no longer proves the pathname still names this file.
        return Err(denied());
    }
    Ok(file)
}
