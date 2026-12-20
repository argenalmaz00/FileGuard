//! Safe wrapper around `fltlib.dll` (FilterConnectCommunicationPort /
//! FilterSendMessage) for talking to the FileGuard minifilter.

use std::ffi::c_void;
use std::mem::size_of;

use fileguard_protocol::*;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

#[link(name = "fltlib")]
extern "system" {
    fn FilterConnectCommunicationPort(
        lpPortName: *const u16,
        dwOptions: u32,
        lpContext: *const c_void,
        wSizeOfContext: u16,
        lpSecurityAttributes: *const c_void,
        hPort: *mut HANDLE,
    ) -> i32;

    fn FilterSendMessage(
        hPort: HANDLE,
        lpInBuffer: *const c_void,
        dwInBufferSize: u32,
        lpOutBuffer: *mut c_void,
        dwOutBufferSize: u32,
        lpBytesReturned: *mut u32,
    ) -> i32;
}

const PORT_NAME: &str = r"\FileGuardFilterPort";

fn as_bytes<T>(v: &T) -> &[u8] {
    // SAFETY: callers pass `#[repr(C)]` plain-old-data structures.
    unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }
}

/// Connection to the minifilter communication port.
pub struct DriverPort {
    port: HANDLE,
}

// The handle is only used behind the service's `Mutex<Core>`.
unsafe impl Send for DriverPort {}

impl DriverPort {
    pub fn connect() -> Result<Self, String> {
        let name: Vec<u16> = PORT_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        let magic: u32 = FG_CONNECT_MAGIC;
        let mut port: HANDLE = unsafe { std::mem::zeroed() };
        // SAFETY: all pointers are valid for the duration of the call.
        let hr = unsafe {
            FilterConnectCommunicationPort(
                name.as_ptr(),
                0,
                &magic as *const u32 as *const c_void,
                size_of::<u32>() as u16,
                std::ptr::null(),
                &mut port,
            )
        };
        if hr < 0 {
            return Err(format!("Нет связи с драйвером FileGuardFilter (HRESULT 0x{:08X})", hr as u32));
        }
        Ok(Self { port })
    }

    fn send(&self, input: &[u8], out: &mut [u8]) -> Result<usize, String> {
        let mut ret: u32 = 0;
        // SAFETY: buffers are valid and lengths match.
        let hr = unsafe {
            FilterSendMessage(
                self.port,
                input.as_ptr() as *const c_void,
                input.len() as u32,
                out.as_mut_ptr() as *mut c_void,
                out.len() as u32,
                &mut ret,
            )
        };
        if hr < 0 {
            return Err(format!("Ошибка обмена с драйвером (HRESULT 0x{:08X})", hr as u32));
        }
        Ok(ret as usize)
    }

    fn command(&self, input: &[u8], out_size: usize) -> Result<(FgReply, Vec<u8>), String> {
        let out_len = out_size.max(size_of::<FgReply>());
        let mut out = vec![0u8; out_len];
        self.send(input, &mut out)?;
        // SAFETY: `out` has at least `size_of::<FgReply>()` bytes.
        let reply: FgReply = unsafe { std::ptr::read_unaligned(out.as_ptr() as *const FgReply) };
        if reply.status != 0 {
            return Err(format!("Драйвер отклонил команду (NTSTATUS 0x{:08X})", reply.status));
        }
        Ok((reply, out))
    }

    fn simple(&self, command: u32) -> Result<FgReply, String> {
        let req = FgHeader { size: size_of::<FgHeader>() as u32, command };
        let (reply, _) = self.command(as_bytes(&req), size_of::<FgReply>())?;
        Ok(reply)
    }

    /// PING / GET_STATS: connectivity check and counters.
    pub fn ping(&self) -> Result<FgReply, String> {
        self.simple(FG_CMD_PING)
    }

    pub fn stats(&self) -> Result<FgReply, String> {
        self.simple(FG_CMD_GET_STATS)
    }

    pub fn clear_all(&self) -> Result<FgReply, String> {
        self.simple(FG_CMD_CLEAR_ALL)
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<FgReply, String> {
        let req = FgSetEnabled {
            hdr: FgHeader { size: size_of::<FgSetEnabled>() as u32, command: FG_CMD_SET_ENABLED },
            enabled: enabled as u32,
        };
        let (reply, _) = self.command(as_bytes(&req), size_of::<FgReply>())?;
        Ok(reply)
    }

    pub fn set_rule(&self, req: &FgSetRule) -> Result<FgReply, String> {
        let (reply, _) = self.command(as_bytes(req), size_of::<FgReply>())?;
        Ok(reply)
    }

    pub fn delete_rule(&self, rule_id: u32) -> Result<FgReply, String> {
        let req = FgDelRule {
            hdr: FgHeader { size: size_of::<FgDelRule>() as u32, command: FG_CMD_DEL_RULE },
            rule_id,
        };
        let (reply, _) = self.command(as_bytes(&req), size_of::<FgReply>())?;
        Ok(reply)
    }

    pub fn set_rule_procs(&self, req: &FgSetProcs) -> Result<FgReply, String> {
        let (reply, _) = self.command(as_bytes(req), size_of::<FgReply>())?;
        Ok(reply)
    }

    pub fn set_rule_deny_procs(&self, req: &FgSetDenyProcs) -> Result<FgReply, String> {
        let (reply, _) = self.command(as_bytes(req), size_of::<FgReply>())?;
        Ok(reply)
    }

    /// Clears exceptions of one rule (`rule_id != 0`) or all (`rule_id == 0`).
    pub fn clear_exceptions(&self, rule_id: u32) -> Result<FgReply, String> {
        let req = FgClearExceptions {
            hdr: FgHeader {
                size: size_of::<FgClearExceptions>() as u32,
                command: FG_CMD_CLEAR_EXCEPTIONS,
            },
            rule_id,
        };
        let (reply, _) = self.command(as_bytes(&req), size_of::<FgReply>())?;
        Ok(reply)
    }

    /// Adds (or refreshes) one per-object exception.
    pub fn add_exception(&self, req: &FgAddException) -> Result<FgReply, String> {
        let (reply, _) = self.command(as_bytes(req), size_of::<FgReply>())?;
        Ok(reply)
    }

    /// Drains up to `max` events from the driver's in-kernel ring buffer.
    pub fn get_events(&self, max: u32) -> Result<(FgReply, Vec<FgEvent>), String> {
        let max = max.min(FG_EVENT_RING_SIZE);
        let req = FgGetEvents {
            hdr: FgHeader { size: size_of::<FgGetEvents>() as u32, command: FG_CMD_GET_EVENTS },
            max_events: max,
        };
        let out_size = size_of::<FgReply>() + max as usize * size_of::<FgEvent>();
        let (reply, out) = self.command(as_bytes(&req), out_size)?;
        let capacity = (out.len() - size_of::<FgReply>()) / size_of::<FgEvent>();
        let count = (reply.event_count as usize).min(max as usize).min(capacity);
        let mut events = Vec::with_capacity(count);
        let base = out.as_ptr() as usize + size_of::<FgReply>();
        for i in 0..count {
            // SAFETY: bounds checked by `count`; FgEvent is plain-old-data and
            // the reply buffer is 8-byte aligned (Vec<u8> alignment is 1, so
            // use read_unaligned).
            let ev = unsafe { std::ptr::read_unaligned((base + i * size_of::<FgEvent>()) as *const FgEvent) };
            events.push(ev);
        }
        Ok((reply, events))
    }
}

impl Drop for DriverPort {
    fn drop(&mut self) {
        // SAFETY: handle was returned by FilterConnectCommunicationPort.
        unsafe {
            CloseHandle(self.port);
        }
    }
}
