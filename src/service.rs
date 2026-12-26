use super::*;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetProcessTimes, OpenEventW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows_service::{
    define_windows_service,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::*,
};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
const NAME: &str = "KitsuneTunnel";
define_windows_service!(entry, worker);
pub fn run() {
    let _ = service_dispatcher::start(NAME, entry);
}
fn folder() -> R<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .ok_or("application directory")?
        .to_owned())
}
fn ensure_ready() -> R<()> {
    let dir = folder()?;
    if dir.join("update.pending").try_exists()? || dir.join("update.lock").try_exists()? {
        return Err("update".into());
    }
    Ok(())
}
fn created(process: RawHandle) -> R<u64> {
    let (mut birth, mut end, mut kernel, mut user) = Default::default();
    // Both caller-owned handles and the current-process pseudo handle are valid here.
    if unsafe { GetProcessTimes(process, &mut birth, &mut end, &mut kernel, &mut user) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime))
}

fn session_packet(c: &V, pid: u32, birth: u64) -> R<Vec<u8>> {
    let mut plain = format!("{{\"parent\":{pid},\"created\":{birth},\"config\":").into_bytes();
    serde_json::to_writer(&mut plain, c)?;
    plain.push(b'}');
    Ok(plain)
}

// Each encrypted packet gets a fresh event. Closing the client's session
// cannot stop another instance of the service, even after an SCM restart.
fn cancellation(packet: &[u8], create: bool) -> R<OwnedHandle> {
    use sha2::{Digest, Sha256};
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    let name = format!(r"Global\KitsuneCancel-{:x}", Sha256::digest(packet))
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    // Both calls return owned kernel handles. The service only waits.
    unsafe {
        let event = if create {
            CreateEventW(std::ptr::null(), 1, 0, name.as_ptr())
        } else {
            OpenEventW(0x100000, 0, name.as_ptr())
        };
        if event.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let handle = OwnedHandle::from_raw_handle(event);
        if create && GetLastError() == ERROR_ALREADY_EXISTS {
            return Err("duplicate launch".into());
        }
        Ok(handle)
    }
}

fn worker(args: Vec<std::ffi::OsString>) {
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return;
    }
    // A private manual-reset event works even if Stop arrives before the wait.
    let stop = Arc::new(unsafe { OwnedHandle::from_raw_handle(event) });
    let signal = Arc::clone(&stop);
    let Ok(h) = service_control_handler::register(NAME, move |c| match c {
        ServiceControl::Stop => {
            unsafe { SetEvent(signal.as_raw_handle()); }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let status = |state, code| {
        h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: u32::from(state == ServiceState::StopPending),
            wait_hint: if state == ServiceState::StopPending {
                Duration::from_secs(5)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
    };
    let result = (|| -> R<()> {
        ensure_ready()?;
        if args.len() != 2 {
            return Err("invalid service launch".into());
        }
        let path = folder()?.join("private/session.bin");
        let mut b = Vec::new();
        {
            use std::io::Read;
            fs::File::open(&path)?.take(40 * 1024 * 1024 + 1).read_to_end(&mut b)?;
        }
        if b.len() > 40 * 1024 * 1024 { return Err("session packet too large".into()); }
        fs::remove_file(path)?;
        let cancel = cancellation(&b, false)?;
        let v: V = serde_json::from_slice(&store::dp(&b, false, false)?)?;
        drop(b);
        let pid = u32::try_from(v["parent"].as_u64().ok_or("parent")?)?;
        let handle = unsafe { OpenProcess(0x100000 | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err("missing client".into());
        }
        let parent = unsafe { OwnedHandle::from_raw_handle(handle) };
        let birth = created(parent.as_raw_handle())?;
        if v["created"].as_u64() != Some(birth)
            || args[1].to_str() != Some(birth.to_string().as_str())
            || unsafe { WaitForSingleObject(parent.as_raw_handle(), 0) } != 258
            || unsafe { WaitForSingleObject(cancel.as_raw_handle(), 0) } != 258
        {
            return Err("stale session".into());
        }
        let mut child = engine::start(&v["config"], false)?;
        drop(v);
        status(ServiceState::Running, 0)?;
        let handles = [
            stop.as_raw_handle(), parent.as_raw_handle(),
            cancel.as_raw_handle(), child.as_raw_handle(),
        ];
        // All handles stay owned until the wait completes.
        let reason = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, u32::MAX) };
        let _ = status(ServiceState::StopPending, 0);
        let _ = child.kill();
        let _ = child.wait();
        if reason > 2 {
            return Err("sidecar stopped".into());
        }
        Ok(())
    })();
    let _ = status(ServiceState::Stopped, if result.is_err() { 1067 } else { 0 });
}
pub fn elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

pub enum Session {
    Local(engine::Sidecar),
    // SCM handles stay on the launch thread. This process handle identifies
    // exactly the service instance that accepted the packet.
    Installed { process: OwnedHandle, pid: u32, cancel: OwnedHandle },
}
impl Session {
    pub fn new(c: &V) -> R<Self> {
        if cfg!(test) {
            return Err("live sessions disabled in tests".into());
        }
        ensure_ready()?;
        if !elevated() {
            return Err("administrator".into());
        }
        let dir = folder()?;
        if !dir.join("private").try_exists()? {
            return Ok(Self::Local(engine::start(c, false)?));
        }
        let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let svc = scm.open_service(
            NAME,
            ServiceAccess::START | ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
        )?;
        let expected = format!("\"{}\" --service", std::env::current_exe()?.display());
        if !svc.query_config()?.executable_path.to_string_lossy().eq_ignore_ascii_case(&expected) {
            return Err("another installation".into());
        }
        if svc.query_status()?.current_state != ServiceState::Stopped {
            return Err("active".into());
        }
        let path = dir.join("private/session.bin");
        let birth = created(unsafe { GetCurrentProcess() })?;
        let bytes = store::dp(&session_packet(c, std::process::id(), birth)?, true, true)?;
        if bytes.len() > 40 * 1024 * 1024 { return Err("session packet too large".into()); }
        let cancel = cancellation(&bytes, true)?;
        // The installer restricts this directory to Administrators and SYSTEM.
        // Publish only a complete encrypted packet and clean up failed launches.
        let tmp = path.with_extension("tmp");
        let result = (|| -> R<()> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &path)?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(tmp);
            return Err(e);
        }
        if let Err(e) = svc.start(&[birth.to_string()]) {
            let _ = fs::remove_file(path);
            return Err(e.into());
        }
        let result = wait_for_service(&svc);
        match result {
            Ok((process, pid)) => Ok(Self::Installed { process, pid, cancel }),
            Err(e) => {
                // A failed observation must not leave the tunnel active.
                unsafe { SetEvent(cancel.as_raw_handle()); }
                Err(e)
            }
        }
    }
    pub fn pid(&self) -> Option<u32> {
        match self {
            Self::Local(c) => Some(c.id()),
            Self::Installed { pid, .. } => native::child_pid(*pid),
        }
    }
    pub fn running(&mut self) -> bool {
        match self {
            Self::Local(c) => matches!(c.try_wait(), Ok(None)),
            Self::Installed { process, .. } => unsafe {
                WaitForSingleObject(process.as_raw_handle(), 0) == 258
            },
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        match self {
            Self::Local(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            Self::Installed { process, cancel, .. } => {
                // Stop is normally handled by the worker. Wait only for this service
                // instance so that a retry does not race its adapter teardown.
                unsafe {
                    if SetEvent(cancel.as_raw_handle()) != 0 {
                        WaitForSingleObject(process.as_raw_handle(), 5000);
                    }
                }
            }
        }
    }
}
// Copy only derived data. No references into the OS allocation may escape.
pub(crate) fn interfaces<T>(read: impl FnOnce(&[MIB_IF_ROW2]) -> T) -> R<T> {
    struct Table(*mut MIB_IF_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()); }
        }
    }
    let mut raw = std::ptr::null_mut();
    let status = unsafe { GetIfTable2(&mut raw) };
    if status != 0 || raw.is_null() { return Err("interface table".into()); }
    let table = Table(raw);
    // Windows allocates a trailing array of NumEntries, possibly empty.
    let rows = unsafe {
        std::slice::from_raw_parts(std::ptr::addr_of!((*table.0).Table).cast::<MIB_IF_ROW2>(),
            (*table.0).NumEntries as usize)
    };
    Ok(read(rows))
}

pub fn adapter_exists() -> R<bool> {
    interfaces(|rows| rows.iter().any(|row| {
        let name = row.Alias.split(|&c| c == 0).next().unwrap_or_default();
        name.len() == 7 && name.iter().zip(b"KITSUNE")
            .all(|(&c, b)| c <= 127 && (c as u8).eq_ignore_ascii_case(b))
    }))
}

pub fn traffic() -> Option<(u64, u64)> {
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(windows_sys::w!("KITSUNE"), &mut row.InterfaceLuid) != 0
            || GetIfEntry2(&mut row) != 0 || row.OperStatus != IfOperStatusUp
        {
            return None;
        }
        Some((row.InOctets, row.OutOctets))
    }
}
fn percentage(line: &str) -> Option<i32> {
    let n = line.strip_prefix("K04-DOWNLOAD ")?.parse::<u8>().ok()?;
    (n <= 100).then_some(i32::from(n))
}

pub fn update(what: &str, ui: slint::Weak<App>) -> R<String> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    if cfg!(test) { return Err("updates disabled in tests".into()); }
    let ps = include_str!("../update.ps1").replace(
        "__CHANNEL__",
        match what {
            "xray" => "xray",
            "geo" => "geo",
            _ => "check",
        },
    );
    let mut child = engine::cmd(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .current_dir(folder()?)
        .args(["-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference='Stop'; & ([scriptblock]::Create([Console]::In.ReadToEnd()))"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let result = (|| -> R<String> {
        child.stdin.take().ok_or("stdin")?.write_all(ps.as_bytes())?;
        let mut versions = String::new();
        for line in BufReader::new(child.stdout.take().ok_or("stdout")?).lines() {
            let line = line?;
            if let Some(percent) = percentage(&line) {
                let _ = ui.upgrade_in_event_loop(move |app| app.set_download_percent(percent));
            } else if line.starts_with("Xray ") && line.len() <= 256 {
                versions = line;
            }
        }
        Ok(versions)
    })();
    if !child.wait()?.success() { return Err("update".into()); }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_packet_preserves_large_creation_time_and_nested_json() {
        let c = json!({"routing":{"rules":[]},"remarks":"demo · \"quotes\""});
        let b = session_packet(&c, 123, u64::MAX).unwrap();
        let packet: V = serde_json::from_slice(&b).unwrap();
        assert_eq!(packet["config"], c);
        assert_eq!(packet["created"].as_u64(), Some(u64::MAX));
        assert_eq!(packet["parent"], 123);
    }
}

fn wait_for_service(svc: &Service) -> R<(OwnedHandle, u32)> {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let status = svc.query_status()?;
        match status.current_state {
            ServiceState::Running => {
                let pid = status.process_id.ok_or("service pid")?;
                let raw = unsafe { OpenProcess(0x100000, 0, pid) };
                if raw.is_null() {
                    return Err(std::io::Error::last_os_error().into());
                }
                let process = unsafe { OwnedHandle::from_raw_handle(raw) };
                let latest = svc.query_status()?;
                if latest.current_state != ServiceState::Running || latest.process_id != Some(pid) {
                    return Err("service changed".into());
                }
                return Ok((process, pid));
            }
            ServiceState::StartPending if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => return Err("service startup".into()),
        }
    }
}

#[cfg(test)]
#[test]
fn download_messages_are_bounded() {
    assert_eq!(percentage("K04-DOWNLOAD 42"), Some(42));
    for text in ["K04-DOWNLOAD 101", "K04-DOWNLOAD -1", "K04-DOWNLOAD 10%", "42"] {
        assert!(percentage(text).is_none());
    }
}
