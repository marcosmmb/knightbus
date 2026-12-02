use knightbus_core::{Error, Result};
use std::{
    ffi::OsStr,
    fs::File,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::System::SystemServices::{
    SE_GROUP_ENABLED, SE_GROUP_INTEGRITY, SE_GROUP_LOGON_ID, SE_GROUP_USE_FOR_DENY_ONLY,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    System::{Pipes::CreatePipe, Threading::*},
};

const TOKEN_BUFFER_WORDS: usize = 4096;
const INHERITED_HANDLES: usize = 3;
const ATTRIBUTE_COUNT: u32 = 1;
const MEDIUM_RID: u32 = 0x2000;
const WORLD_SID: &str = "S-1-1-0";
const AUTHENTICATED_SID: &str = "S-1-5-11";
const INTERACTIVE_SID: &str = "S-1-5-4";
const USERS_SID: &str = "S-1-5-32-545";
const MEDIUM_SID: &str = "S-1-16-8192";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const BUILTIN_ADMINISTRATOR_RID: &str = "500";
mod desktop;

fn user_sid(token: &OwnedHandle) -> Result<String> {
    let storage = information(token, TokenUser)?;
    // SAFETY: GetTokenInformation initialized TOKEN_USER and its SID in storage.
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    // SAFETY: this OS-provided SID remains live throughout conversion.
    unsafe { crate::private::windows::sid_string(user.User.Sid) }
}
fn ordinary_user_sid(sid: &str) -> bool {
    let parts: Vec<_> = sid.split('-').collect();
    match parts.as_slice() {
        ["S", "1", "5", "21", _, _, _, rid] => *rid != BUILTIN_ADMINISTRATOR_RID,
        ["S", "1", "12", "1", _, _, _, _] => true, // Microsoft Entra account.
        _ => false,
    }
}

fn handle(value: HANDLE) -> Result<OwnedHandle> {
    if value.is_null() || value == INVALID_HANDLE_VALUE {
        return Err(Error::Unavailable);
    }
    // SAFETY: callers transfer a unique successful Win32-owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(value) })
}
fn current_token() -> Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: valid process pseudo handle and output storage; no handle escapes on failure.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
            &mut token,
        )
    } == 0
    {
        return Err(Error::Denied);
    }
    handle(token)
}
fn information(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<usize>> {
    let mut words = vec![0usize; TOKEN_BUFFER_WORDS];
    let mut used = 0;
    // SAFETY: pointer-aligned storage is writable for its declared byte length.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            words.as_mut_ptr().cast(),
            (words.len() * size_of::<usize>()) as u32,
            &mut used,
        )
    } == 0
    {
        return Err(Error::Denied);
    }
    if used as usize > words.len() * size_of::<usize>() {
        return Err(Error::Invalid);
    }
    Ok(words)
}
fn integrity(token: &OwnedHandle) -> Result<u32> {
    let storage = information(token, TokenIntegrityLevel)?;
    // SAFETY: GetTokenInformation initialized a TOKEN_MANDATORY_LABEL and its SID in storage.
    let label = unsafe { &*storage.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    // SAFETY: SID is supplied by the OS and remains backed by storage.
    unsafe {
        if IsValidSid(label.Label.Sid) == 0 {
            return Err(Error::Denied);
        }
        let count = *GetSidSubAuthorityCount(label.Label.Sid);
        if count == 0 {
            return Err(Error::Denied);
        }
        Ok(*GetSidSubAuthority(label.Label.Sid, u32::from(count - 1)))
    }
}
pub(super) fn privileged() -> Result<bool> {
    let token = current_token()?;
    if !ordinary_user_sid(&user_sid(&token)?) {
        return Ok(true);
    }
    if integrity(&token)? > MEDIUM_RID {
        return Ok(true);
    }
    let storage = information(&token, TokenGroups)?;
    // SAFETY: aligned storage contains the initialized OS group list.
    let groups = unsafe { &*storage.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = groups.GroupCount as usize;
    if count
        > (storage.len() * size_of::<usize>() - size_of::<TOKEN_GROUPS>())
            / size_of::<SID_AND_ATTRIBUTES>()
    {
        return Err(Error::Invalid);
    }
    // SAFETY: the group count is bounded by the allocated OS-filled storage.
    let groups = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    let administrators = Sid::parse(ADMINISTRATORS_SID)?;
    Ok(groups.iter().any(|group| {
        group.Attributes & SE_GROUP_ENABLED as u32 != 0
            && group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY as u32 == 0
            && administrators.equal(group.Sid)
    }))
}

/// Keep a new broker out while an earlier supervisor still owns native cleanup.
pub fn broker_guard() -> Result<OwnedHandle> {
    let name: Vec<u16> = OsStr::new("Local\\KnightBusNativeBroker")
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: terminated fixed local-session name; no handle inheritance requested.
    let guard = handle(unsafe { CreateMutexW(null(), 0, name.as_ptr()) })?;
    // SAFETY: the live mutex handle is retained until the supervisor finishes.
    let result = unsafe { WaitForSingleObject(guard.as_raw_handle(), 0) };
    if result != WAIT_OBJECT_0 && result != WAIT_ABANDONED {
        return Err(Error::State);
    }
    Ok(guard)
}

struct Sid(PSID);
impl Sid {
    fn parse(value: &str) -> Result<Self> {
        let value: Vec<u16> = OsStr::new(value).encode_wide().chain(Some(0)).collect();
        let mut sid = null_mut();
        // SAFETY: the input is terminated and the successful result is LocalFree-owned.
        if unsafe { Authorization::ConvertStringSidToSidW(value.as_ptr(), &mut sid) } == 0 {
            return Err(Error::Denied);
        }
        Ok(Self(sid))
    }
    fn equal(&self, other: PSID) -> bool {
        // SAFETY: both SIDs are OS validated and live for this comparison.
        unsafe { EqualSid(self.0, other) != 0 }
    }
}
impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSidToSidW allocated this unique SID with LocalAlloc.
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct Descriptor(*mut std::ffi::c_void);
impl Descriptor {
    fn user(sid: &str) -> Result<Self> {
        let text: Vec<u16> = OsStr::new(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)S:(ML;;NW;;;ME)"))
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut value = null_mut();
        // SAFETY: terminated SDDL contains only an OS-validated numeric SID.
        if unsafe {
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                Authorization::SDDL_REVISION_1,
                &mut value,
                null_mut(),
            )
        } == 0
        {
            return Err(Error::Denied);
        }
        Ok(Self(value))
    }
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: conversion returned this uniquely owned LocalAlloc descriptor.
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn restricted_token() -> Result<OwnedHandle> {
    let original = current_token()?;
    if !ordinary_user_sid(&user_sid(&original)?) {
        return Err(Error::Denied);
    }
    if integrity(&original)? <= MEDIUM_RID {
        return Err(Error::Denied);
    }
    let storage = information(&original, TokenGroups)?;
    // SAFETY: aligned storage contains the OS-provided TOKEN_GROUPS followed by its array.
    let groups = unsafe { &*storage.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = groups.GroupCount as usize;
    if count
        > (storage.len() * size_of::<usize>() - size_of::<TOKEN_GROUPS>())
            / size_of::<SID_AND_ATTRIBUTES>()
    {
        return Err(Error::Invalid);
    }
    // SAFETY: count was bounded by the allocated storage; SID targets also live in that storage.
    let groups = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    let allowed = [
        Sid::parse(WORLD_SID)?,
        Sid::parse(AUTHENTICATED_SID)?,
        Sid::parse(INTERACTIVE_SID)?,
        Sid::parse(USERS_SID)?,
    ];
    // Keep only ordinary user-access groups and the login SID. Every other group,
    // including Administrators and custom privileged groups, becomes deny-only.
    let disabled: Vec<SID_AND_ATTRIBUTES> = groups
        .iter()
        .filter(|group| {
            group.Attributes & SE_GROUP_LOGON_ID as u32 != SE_GROUP_LOGON_ID as u32
                && group.Attributes & SE_GROUP_INTEGRITY as u32 == 0
                && !allowed.iter().any(|sid| sid.equal(group.Sid))
        })
        .map(|group| SID_AND_ATTRIBUTES {
            Sid: group.Sid,
            Attributes: 0,
        })
        .collect();
    let mut token = null_mut();
    // SAFETY: all SID arrays remain live through the call; output is uniquely owned.
    if unsafe {
        CreateRestrictedToken(
            original.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            disabled.len() as u32,
            disabled.as_ptr(),
            0,
            null(),
            0,
            null(),
            &mut token,
        )
    } == 0
    {
        return Err(Error::Denied);
    }
    let token = handle(token)?;
    // An elevated token's default object DACL/owner may grant only Administrators.
    // Such defaults prevent the filtered child from accessing its own loader and
    // synchronization objects. Give its new objects the account's own authority.
    let user = user_sid(&original)?;
    let owner = Sid::parse(&user)?;
    let owner_info = TOKEN_OWNER { Owner: owner.0 };
    let security = Descriptor::user(&user)?;
    let mut dacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: descriptor and SID live through both copying token updates.
    unsafe {
        if SetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            (&owner_info as *const TOKEN_OWNER).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        ) == 0
            || GetSecurityDescriptorDacl(security.0, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(Error::Denied);
        }
        let defaults = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        if SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&defaults as *const TOKEN_DEFAULT_DACL).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        ) == 0
        {
            return Err(Error::Denied);
        }
    }
    let medium = Sid::parse(MEDIUM_SID)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: medium.0,
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    // SAFETY: label and its SID are initialized and alive for the call.
    if unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            (&label as *const TOKEN_MANDATORY_LABEL).cast(),
            (size_of::<TOKEN_MANDATORY_LABEL>() + GetLengthSid(medium.0) as usize) as u32,
        )
    } == 0
    {
        return Err(Error::Denied);
    }
    if integrity(&token)? != MEDIUM_RID {
        return Err(Error::Denied);
    }
    Ok(token)
}

fn pipe() -> Result<(File, File)> {
    let mut read = null_mut();
    let mut write = null_mut();
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: valid writable outputs and initialized inheritance-only attributes.
    if unsafe { CreatePipe(&mut read, &mut write, &security, 0) } == 0 {
        return Err(Error::Unavailable);
    }
    Ok((File::from(handle(read)?), File::from(handle(write)?)))
}
fn private(file: &File) -> Result<()> {
    // SAFETY: this live owned handle is made non-inheritable before process creation.
    if unsafe { SetHandleInformation(file.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}
fn quoted(value: &OsStr) -> Result<Vec<u16>> {
    let input: Vec<u16> = value.encode_wide().collect();
    if input.contains(&0) {
        return Err(Error::Invalid);
    }
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    let mut output = vec![QUOTE];
    let mut slashes = 0;
    for c in input {
        if c == SLASH {
            slashes += 1;
            continue;
        }
        output.extend(std::iter::repeat_n(
            SLASH,
            if c == QUOTE { slashes * 2 + 1 } else { slashes },
        ));
        slashes = 0;
        output.push(c);
    }
    output.extend(std::iter::repeat_n(SLASH, slashes * 2));
    output.push(QUOTE);
    Ok(output)
}

/// Child with only private pipe handles inherited from the native supervisor.
pub struct Child {
    process: OwnedHandle,
    _desktop: desktop::Desktop,
    /// Supervisor-to-child native events.
    pub stdin: Option<File>,
    /// Child-to-supervisor native requests.
    pub stdout: Option<File>,
    /// Unprivileged diagnostics, kept separate from the protocol.
    pub stderr: Option<File>,
}
impl Child {
    /// Wait for process termination and obtain its exit code.
    pub fn wait(&mut self) -> Result<u32> {
        // SAFETY: process is a live synchronize/query handle.
        unsafe {
            if WaitForSingleObject(self.process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
                return Err(Error::Unavailable);
            }
            let mut code = 0;
            if GetExitCodeProcess(self.process.as_raw_handle(), &mut code) == 0 {
                return Err(Error::Unavailable);
            }
            Ok(code)
        }
    }
    /// Terminate a failed network worker; native owners stay in its supervisor.
    pub fn kill(&mut self) -> Result<()> {
        // SAFETY: process is the exact child handle returned by creation, never a reused PID.
        if unsafe { TerminateProcess(self.process.as_raw_handle(), 1) } == 0 {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}

/// Start a permanently filtered, medium-integrity child of the current account.
/// There is no fallback that starts an elevated network worker.
pub fn spawn(executable: &Path, arguments: &[String]) -> Result<Child> {
    let token = restricted_token()?;
    let security = Descriptor::user(&user_sid(&token)?)?;
    let process_attributes = security.attributes();
    let desktop = desktop::Desktop::new(&user_sid(&token)?)?;
    let application: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut command = quoted(executable.as_os_str())?;
    for arg in arguments {
        command.push(b' ' as u16);
        command.extend(quoted(OsStr::new(arg))?);
    }
    command.push(0);
    let (child_input, parent_output) = pipe()?;
    let (parent_input, child_output) = pipe()?;
    let (parent_error, child_error) = pipe()?;
    private(&parent_input)?;
    private(&parent_output)?;
    private(&parent_error)?;
    let handles: [HANDLE; INHERITED_HANDLES] = [
        child_input.as_raw_handle(),
        child_output.as_raw_handle(),
        child_error.as_raw_handle(),
    ];
    let mut bytes = 0;
    // SAFETY: null first call obtains the required attribute storage length.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), ATTRIBUTE_COUNT, 0, &mut bytes);
    }
    if bytes == 0 {
        return Err(Error::Unavailable);
    }
    let mut attributes = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let list = attributes.as_mut_ptr().cast();
    // SAFETY: aligned allocation has at least the requested byte capacity.
    if unsafe { InitializeProcThreadAttributeList(list, ATTRIBUTE_COUNT, 0, &mut bytes) } == 0 {
        return Err(Error::Unavailable);
    }
    let result = (|| {
        // SAFETY: explicit inherited-handle array lives through CreateProcessAsUserW.
        if unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(&handles),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(Error::Unavailable);
        }
        // SAFETY: zero is the documented default for unused STARTUPINFOEX fields.
        let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = handles[0];
        startup.StartupInfo.hStdOutput = handles[1];
        startup.StartupInfo.hStdError = handles[2];
        startup.StartupInfo.lpDesktop = desktop.name.as_ptr().cast_mut();
        startup.lpAttributeList = list;
        // SAFETY: zero initializes the process-information output fields.
        let mut process: PROCESS_INFORMATION = unsafe { zeroed() };
        // SAFETY: initialized outputs and terminated arguments; only the listed pipe
        // handles may cross into the filtered token. No controller/token handles inherit.
        if unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle(),
                application.as_ptr(),
                command.as_mut_ptr(),
                &process_attributes,
                &process_attributes,
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                null(),
                null(),
                &startup.StartupInfo,
                &mut process,
            )
        } == 0
        {
            return Err(Error::Denied);
        }
        drop(handle(process.hThread)?);
        Ok(Child {
            process: handle(process.hProcess)?,
            _desktop: desktop,
            stdin: Some(parent_output),
            stdout: Some(parent_input),
            stderr: Some(parent_error),
        })
    })();
    // SAFETY: list was successfully initialized and remains allocated until after deletion.
    unsafe {
        DeleteProcThreadAttributeList(list);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_and_builtin_administrator_sids_cannot_be_network_workers() {
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-21-1-2-3-500",
            "S-1-5-32-544",
        ] {
            assert!(!ordinary_user_sid(sid));
        }
        assert!(ordinary_user_sid("S-1-5-21-1-2-3-1001"));
        assert!(ordinary_user_sid("S-1-12-1-1-2-3-4"));
    }
    #[test]
    fn command_arguments_escape_quotes_trailing_slashes_and_spaces() {
        assert_eq!(
            String::from_utf16(&quoted(OsStr::new("a b")).unwrap()).unwrap(),
            "\"a b\""
        );
        assert_eq!(
            String::from_utf16(&quoted(OsStr::new("a\\\"b\\")).unwrap()).unwrap(),
            "\"a\\\\\\\"b\\\\\""
        );
        assert!(quoted(OsStr::new("a\0b")).is_err());
    }
}
