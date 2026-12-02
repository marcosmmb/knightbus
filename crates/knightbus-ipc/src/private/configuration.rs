//! Validate Windows configuration authority on the same handle used for reading.
use super::{windows, *};
use std::{
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    ptr,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_ALL, GENERIC_WRITE},
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::SystemServices::ACCESS_ALLOWED_ACE_TYPE,
};

/// Open a regular configuration owned by this account, SYSTEM, or Administrators.
/// Other accounts may read it, but only these trusted principals may modify it.
/// Denying write/delete sharing preserves validation through the caller's read.
pub fn open(path: &Path) -> Result<File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(super::file_error)?;
    let metadata = file.metadata().map_err(|_| Error::Denied)?;
    // SAFETY: File owns the live handle while its type is queried.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(Error::Denied);
    }
    let mut sd = ptr::null_mut();
    // SAFETY: The API queries the open object and returns an allocated descriptor.
    if unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    } != 0
    {
        return Err(Error::Denied);
    }
    let _descriptor = windows::Local(sd);
    // SAFETY: The OS-owned descriptor remains live while its owner and ACL are inspected.
    unsafe {
        verify(sd, &windows::user()?)?;
    }
    Ok(file)
}
fn trusted(sid: &str, user: &str) -> bool {
    sid == user || sid == "S-1-5-18" || sid == "S-1-5-32-544"
}
// Include both generic and mapped write rights, ownership/DACL changes and deletion.
const MODIFY: u32 = GENERIC_ALL
    | GENERIC_WRITE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;
unsafe fn verify(sd: PSECURITY_DESCRIPTOR, user: &str) -> Result<()> {
    let mut owner = ptr::null_mut();
    let mut defaulted = 0;
    // SAFETY: The caller retains a valid descriptor and all outputs are initialized storage.
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) } == 0 || owner.is_null()
    {
        return Err(Error::Denied);
    }
    // SAFETY: The owner SID refers into the retained descriptor.
    if !trusted(&unsafe { windows::sid_string(owner)? }, user) {
        return Err(Error::Denied);
    }
    let mut present = 0;
    let mut acl = ptr::null_mut();
    // SAFETY: The caller retains the descriptor; outputs are writable.
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) } == 0
        || present == 0 || acl.is_null()
        // SAFETY: Short-circuit checks reject null before validating the ACL.
        || unsafe { IsValidAcl(acl) } == 0
    {
        return Err(Error::Denied);
    }
    // SAFETY: The validated ACL remains in the retained descriptor.
    for index in 0..unsafe { (*acl).AceCount } {
        let mut raw = ptr::null_mut();
        // SAFETY: The index is bounded by the validated ACL's entry count.
        if unsafe { GetAce(acl, index.into(), &mut raw) } == 0 {
            return Err(Error::Denied);
        }
        // SAFETY: GetAce returned a readable header in the retained ACL.
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        // Conservatively reject complex/object/callback ACEs instead of assuming
        // their conditions make an otherwise writable file safe.
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Err(Error::Denied);
        }
        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
            continue;
        }
        let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: The checked ACE has the common mask and SID layout.
        let sid = unsafe { ptr::addr_of_mut!((*ace).SidStart).cast() };
        // SAFETY: The SID lives within the validated ACL allocation.
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(Error::Denied);
        }
        // SAFETY: The checked ACE and its SID remain in the retained descriptor.
        let modifies = unsafe { (*ace).Mask } & MODIFY != 0;
        // SAFETY: The validated SID remains inside the retained security descriptor.
        let principal = unsafe { windows::sid_string(sid)? };
        if modifies && !trusted(&principal, user) {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use interprocess::os::windows::security_descriptor::{
        AsSecurityDescriptor, SecurityDescriptor,
    };
    fn policy(sddl: &str, user: &str) -> Result<()> {
        let sddl = widestring::U16CString::from_str(sddl).unwrap();
        let descriptor = SecurityDescriptor::deserialize(&sddl).unwrap();
        // SAFETY: The parsed descriptor owns the inspected owner and ACL.
        unsafe { verify(descriptor.as_sd().cast_mut(), user) }
    }
    #[test]
    fn ownership_and_every_modification_right_are_checked() {
        let user = windows::user().unwrap();
        for owner in [&user, "SY", "BA"] {
            assert_eq!(
                policy(
                    &format!("O:{owner}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)(A;;FA;;;{user})"),
                    &user
                ),
                Ok(())
            );
        }
        assert_eq!(policy("O:BUD:P(A;;FR;;;WD)", &user), Err(Error::Denied));
        for right in [
            "GA", "GW", "WD", "WO", "SD", "DC", "0x2", "0x4", "0x10", "0x100",
        ] {
            assert_eq!(
                policy(
                    &format!("O:{user}D:P(A;;FA;;;{user})(A;;{right};;;WD)"),
                    &user
                ),
                Err(Error::Denied),
                "{right}"
            );
        }
        assert_eq!(
            policy(&format!("O:{user}D:NO_ACCESS_CONTROL"), &user),
            Err(Error::Denied)
        );
    }
    #[test]
    fn read_handle_prevents_replacement_or_new_writers() {
        let root = std::env::temp_dir().join(format!("kb-config-handle-{}", std::process::id()));
        let directory = Directory::open(&root).unwrap();
        directory.create("config", b"original").unwrap();
        let path = root.join("config");
        let file = open(&path).unwrap();
        assert!(std::fs::write(&path, b"replacement").is_err());
        assert!(std::fs::remove_file(&path).is_err());
        let mut text = String::new();
        (&file).read_to_string(&mut text).unwrap();
        assert_eq!(text, "original");
        drop(file);
        drop(directory);
        std::fs::remove_dir_all(root).unwrap();
    }
}
