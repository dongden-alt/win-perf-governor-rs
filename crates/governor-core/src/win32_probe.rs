//! Low-overhead Win32 Process, Memory, CPU, Window, TCP Port, EcoQoS & Working-Set FFI Layer.
//!
//! Scans 350+ processes in < 10 ms (plus a configurable CPU delta sample window) with zero WMI or
//! PowerShell overhead, providing deterministic inputs to the 4-Tier Anti-Overkill Classifier.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SystemMemorySnapshot {
    pub memory_load_pct: u32,
    pub total_phys_mb: f64,
    pub avail_phys_mb: f64,
    pub used_phys_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessLiveProbe {
    pub pid: u32,
    pub parent_pid: u32,
    pub parent_alive: bool,
    pub name: String,
    pub exe_path: String,
    pub command_line: String,
    pub working_set_bytes: u64,
    pub working_set_mb: f64,
    pub cpu_pct: f64,
    pub is_foreground: bool,
    pub has_visible_window: bool,
    pub listening_ports: Vec<u16>,
    pub established_tcp_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrimExecutionReceipt {
    pub pid: u32,
    pub name: String,
    pub before_mb: f64,
    pub after_mb: f64,
    pub freed_mb: f64,
    pub ecoqos_applied: bool,
    pub working_set_trimmed: bool,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::Duration;

    type HANDLE = *mut c_void;
    type HWND = *mut c_void;
    type BOOL = i32;

    const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_SET_INFORMATION: u32 = 0x0200;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;

    const PROCESS_POWER_THROTTLING: u32 = 4;
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const MIB_TCP_STATE_LISTEN: u32 = 2;
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    struct MEMORYSTATUSEX {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct PROCESSENTRY32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct PROCESS_MEMORY_COUNTERS {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct FILETIME {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct PROCESS_POWER_THROTTLING_STATE {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }

    #[repr(C)]
    struct UNICODE_STRING {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct MIB_TCPROW_OWNER_PID {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct MIB_TCP6ROW_OWNER_PID {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    type WndEnumProc = unsafe extern "system" fn(HWND, isize) -> BOOL;

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MEMORYSTATUSEX) -> BOOL;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> HANDLE;
        fn Process32FirstW(h_snapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
        fn Process32NextW(h_snapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: BOOL, dw_process_id: u32) -> HANDLE;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn QueryFullProcessImageNameW(
            h_process: HANDLE,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> BOOL;
        fn K32GetProcessMemoryInfo(
            process: HANDLE,
            ppsmem_counters: *mut PROCESS_MEMORY_COUNTERS,
            cb: u32,
        ) -> BOOL;
        fn K32EmptyWorkingSet(h_process: HANDLE) -> BOOL;
        fn GetProcessTimes(
            h_process: HANDLE,
            lp_creation_time: *mut FILETIME,
            lp_exit_time: *mut FILETIME,
            lp_kernel_time: *mut FILETIME,
            lp_user_time: *mut FILETIME,
        ) -> BOOL;
        fn GetSystemTimes(
            lp_idle_time: *mut FILETIME,
            lp_kernel_time: *mut FILETIME,
            lp_user_time: *mut FILETIME,
        ) -> BOOL;
        fn SetProcessInformation(
            h_process: HANDLE,
            process_information_class: u32,
            process_information: *const c_void,
            process_information_size: u32,
        ) -> BOOL;
        fn SetPriorityClass(h_process: HANDLE, dw_priority_class: u32) -> BOOL;
        fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> BOOL;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> HWND;
        fn GetWindowThreadProcessId(h_wnd: HWND, lpdw_process_id: *mut u32) -> u32;
        fn EnumWindows(lp_enum_func: WndEnumProc, l_param: isize) -> BOOL;
        fn IsWindowVisible(h_wnd: HWND) -> BOOL;
        fn GetWindowTextLengthW(h_wnd: HWND) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: BOOL,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64)
    }

    fn utf16_nul_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn bytes_to_mb(bytes: u64) -> f64 {
        ((bytes as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0
    }

    pub fn query_system_memory() -> SystemMemorySnapshot {
        unsafe {
            let mut st: MEMORYSTATUSEX = zeroed();
            st.dw_length = size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut st) == 0 {
                return SystemMemorySnapshot::default();
            }
            let total_mb = bytes_to_mb(st.ull_total_phys);
            let avail_mb = bytes_to_mb(st.ull_avail_phys);
            let used_mb = ((total_mb - avail_mb).max(0.0) * 10.0).round() / 10.0;
            SystemMemorySnapshot {
                memory_load_pct: st.dw_memory_load,
                total_phys_mb: total_mb,
                avail_phys_mb: avail_mb,
                used_phys_mb: used_mb,
            }
        }
    }

    unsafe extern "system" fn enum_visible_windows_cb(hwnd: HWND, lparam: isize) -> BOOL {
        if IsWindowVisible(hwnd) != 0 && GetWindowTextLengthW(hwnd) > 0 {
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                let set = &mut *(lparam as *mut HashSet<u32>);
                set.insert(pid);
            }
        }
        1
    }

    fn collect_window_ownership() -> (u32, HashSet<u32>) {
        unsafe {
            let mut fg_pid: u32 = 0;
            let fg_hwnd = GetForegroundWindow();
            if !fg_hwnd.is_null() {
                GetWindowThreadProcessId(fg_hwnd, &mut fg_pid);
            }
            let mut visible_pids: HashSet<u32> = HashSet::new();
            let ptr = (&mut visible_pids as *mut HashSet<u32>) as isize;
            let _ = EnumWindows(enum_visible_windows_cb, ptr);
            if fg_pid != 0 {
                visible_pids.insert(fg_pid);
            }
            (fg_pid, visible_pids)
        }
    }

    fn collect_tcp_port_map() -> (HashMap<u32, Vec<u16>>, HashMap<u32, usize>) {
        let mut listening: HashMap<u32, Vec<u16>> = HashMap::new();
        let mut estab: HashMap<u32, usize> = HashMap::new();

        unsafe {
            // IPv4 table
            let mut size: u32 = 0;
            let rc = GetExtendedTcpTable(
                null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == ERROR_INSUFFICIENT_BUFFER && size >= 4 {
                let cap_u32 = ((size as usize) + 256) / 4;
                let mut buf = vec![0u32; cap_u32];
                let mut actual_size = (buf.len() * 4) as u32;
                if GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut actual_size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0
                {
                    let count = buf[0] as usize;
                    let rows_ptr = (buf.as_ptr().add(1)) as *const MIB_TCPROW_OWNER_PID;
                    let max_rows =
                        (actual_size as usize).saturating_sub(4) / size_of::<MIB_TCPROW_OWNER_PID>();
                    for i in 0..count.min(max_rows) {
                        let row = *rows_ptr.add(i);
                        if row.dw_state == MIB_TCP_STATE_LISTEN {
                            let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                            let entry = listening.entry(row.dw_owning_pid).or_default();
                            if !entry.contains(&port) {
                                entry.push(port);
                            }
                        } else if row.dw_state == MIB_TCP_STATE_ESTAB {
                            *estab.entry(row.dw_owning_pid).or_insert(0) += 1;
                        }
                    }
                }
            }

            // IPv6 table
            let mut size6: u32 = 0;
            let rc6 = GetExtendedTcpTable(
                null_mut(),
                &mut size6,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc6 == ERROR_INSUFFICIENT_BUFFER && size6 >= 4 {
                let cap_u32 = ((size6 as usize) + 256) / 4;
                let mut buf = vec![0u32; cap_u32];
                let mut actual_size = (buf.len() * 4) as u32;
                if GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut actual_size,
                    0,
                    AF_INET6,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0
                {
                    let count = buf[0] as usize;
                    let rows_ptr = (buf.as_ptr().add(1)) as *const MIB_TCP6ROW_OWNER_PID;
                    let max_rows = (actual_size as usize).saturating_sub(4)
                        / size_of::<MIB_TCP6ROW_OWNER_PID>();
                    for i in 0..count.min(max_rows) {
                        let row = *rows_ptr.add(i);
                        if row.dw_state == MIB_TCP_STATE_LISTEN {
                            let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                            let entry = listening.entry(row.dw_owning_pid).or_default();
                            if !entry.contains(&port) {
                                entry.push(port);
                            }
                        } else if row.dw_state == MIB_TCP_STATE_ESTAB {
                            *estab.entry(row.dw_owning_pid).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        for ports in listening.values_mut() {
            ports.sort_unstable();
        }
        (listening, estab)
    }

    unsafe fn query_process_exe_path(handle: HANDLE) -> String {
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0 {
            String::from_utf16_lossy(&buf[..(len as usize)])
        } else {
            String::new()
        }
    }

    unsafe fn query_process_command_line(handle: HANDLE) -> String {
        let mut ret_len: u32 = 0;
        let _ = NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            null_mut(),
            0,
            &mut ret_len,
        );
        if ret_len == 0 || ret_len > 131_072 {
            return String::new();
        }
        let words = ((ret_len as usize) + 15) / 8;
        let mut aligned = vec![0u64; words];
        let byte_len = (aligned.len() * 8) as u32;
        let status = NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            aligned.as_mut_ptr() as *mut c_void,
            byte_len,
            &mut ret_len,
        );
        if status < 0 || (byte_len as usize) < size_of::<UNICODE_STRING>() {
            return String::new();
        }
        let us = &*(aligned.as_ptr() as *const UNICODE_STRING);
        if us.length == 0 || us.buffer.is_null() {
            return String::new();
        }
        let start = aligned.as_ptr() as usize;
        let end = start + (aligned.len() * 8);
        let ptr_addr = us.buffer as usize;
        let byte_count = us.length as usize;
        if ptr_addr < start || ptr_addr.saturating_add(byte_count) > end || byte_count % 2 != 0 {
            return String::new();
        }
        let slice = std::slice::from_raw_parts(us.buffer, byte_count / 2);
        String::from_utf16_lossy(slice)
    }

    unsafe fn query_working_set_bytes(handle: HANDLE) -> u64 {
        let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb) != 0 {
            pmc.working_set_size as u64
        } else {
            0
        }
    }

    unsafe fn query_cpu_ticks(handle: HANDLE) -> Option<u64> {
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        if GetProcessTimes(handle, &mut c, &mut e, &mut k, &mut u) != 0 {
            Some(filetime_to_u64(k).saturating_add(filetime_to_u64(u)))
        } else {
            None
        }
    }

    unsafe fn query_system_total_ticks() -> u64 {
        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if GetSystemTimes(&mut idle, &mut kernel, &mut user) != 0 {
            filetime_to_u64(kernel).saturating_add(filetime_to_u64(user))
        } else {
            0
        }
    }

    struct RawProcRow {
        pid: u32,
        parent_pid: u32,
        name: String,
    }

    fn snapshot_process_rows() -> Vec<RawProcRow> {
        let mut rows = Vec::with_capacity(384);
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return rows;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dw_size = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    rows.push(RawProcRow {
                        pid: entry.th32_process_id,
                        parent_pid: entry.th32_parent_process_id,
                        name: utf16_nul_to_string(&entry.sz_exe_file),
                    });
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        rows
    }

    pub fn collect_live_process_probes(cpu_sample_ms: u64) -> Vec<ProcessLiveProbe> {
        let rows = snapshot_process_rows();
        let all_pids: HashSet<u32> = rows.iter().map(|r| r.pid).collect();
        let (fg_pid, visible_pids) = collect_window_ownership();
        let (mut listening_map, estab_map) = collect_tcp_port_map();

        let mut cpu_t0: HashMap<u32, u64> = HashMap::with_capacity(rows.len());
        let sys_t0 = unsafe { query_system_total_ticks() };

        if cpu_sample_ms > 0 {
            unsafe {
                for r in &rows {
                    if r.pid <= 4 {
                        continue;
                    }
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, r.pid);
                    if !h.is_null() {
                        if let Some(t) = query_cpu_ticks(h) {
                            cpu_t0.insert(r.pid, t);
                        }
                        let _ = CloseHandle(h);
                    }
                }
            }
            thread::sleep(Duration::from_millis(cpu_sample_ms));
        }

        let sys_t1 = unsafe { query_system_total_ticks() };
        let sys_delta = sys_t1.saturating_sub(sys_t0).max(1);

        // Propagate foreground immunity to direct parent & children of foreground PID
        let fg_parent = rows
            .iter()
            .find(|r| r.pid == fg_pid)
            .map(|r| r.parent_pid)
            .unwrap_or(0);

        let mut probes = Vec::with_capacity(rows.len());
        unsafe {
            for r in rows {
                let mut exe_path = String::new();
                let mut command_line = String::new();
                let mut ws_bytes = 0u64;
                let mut cpu_pct = 0.0f64;

                if r.pid > 4 {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, r.pid);
                    if !h.is_null() {
                        exe_path = query_process_exe_path(h);
                        ws_bytes = query_working_set_bytes(h);
                        // Query command line only for relevant runtime binaries to stay ultra-fast
                        let lower = r.name.to_ascii_lowercase();
                        if lower == "chrome.exe"
                            || lower == "node.exe"
                            || lower == "python.exe"
                            || lower == "msedgewebview2.exe"
                            || lower == "powershell.exe"
                            || lower == "pwsh.exe"
                            || lower == "cmd.exe"
                        {
                            command_line = query_process_command_line(h);
                        }
                        if cpu_sample_ms > 0 {
                            if let (Some(&t0), Some(t1)) = (cpu_t0.get(&r.pid), query_cpu_ticks(h))
                            {
                                let p_delta = t1.saturating_sub(t0);
                                cpu_pct =
                                    (((p_delta as f64) / (sys_delta as f64)) * 100.0 * 100.0)
                                        .round()
                                        / 100.0;
                            }
                        }
                        let _ = CloseHandle(h);
                    }
                }

                let is_fg = fg_pid != 0
                    && (r.pid == fg_pid
                        || (fg_parent > 4 && r.pid == fg_parent)
                        || r.parent_pid == fg_pid);

                probes.push(ProcessLiveProbe {
                    pid: r.pid,
                    parent_pid: r.parent_pid,
                    parent_alive: r.parent_pid == 0 || all_pids.contains(&r.parent_pid),
                    name: r.name,
                    exe_path,
                    command_line,
                    working_set_bytes: ws_bytes,
                    working_set_mb: bytes_to_mb(ws_bytes),
                    cpu_pct,
                    is_foreground: is_fg,
                    has_visible_window: visible_pids.contains(&r.pid),
                    listening_ports: listening_map.remove(&r.pid).unwrap_or_default(),
                    established_tcp_count: estab_map.get(&r.pid).copied().unwrap_or(0),
                });
            }
        }
        probes
    }

    pub fn apply_safe_trim_and_ecoqos(
        pid: u32,
        name: &str,
        enable_ecoqos: bool,
    ) -> Option<TrimExecutionReceipt> {
        if pid <= 4 {
            return None;
        }
        unsafe {
            let access =
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION;
            let h = OpenProcess(access, 0, pid);
            if h.is_null() {
                return None;
            }
            let before_bytes = query_working_set_bytes(h);
            let mut eco_ok = false;
            if enable_ecoqos {
                let state = PROCESS_POWER_THROTTLING_STATE {
                    version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                    control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                    state_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                };
                eco_ok = SetProcessInformation(
                    h,
                    PROCESS_POWER_THROTTLING,
                    (&state as *const PROCESS_POWER_THROTTLING_STATE) as *const c_void,
                    size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                ) != 0;
                let _ = SetPriorityClass(h, BELOW_NORMAL_PRIORITY_CLASS);
            }
            let trim_ok = K32EmptyWorkingSet(h) != 0;
            let after_bytes = query_working_set_bytes(h);
            let _ = CloseHandle(h);

            let before_mb = bytes_to_mb(before_bytes);
            let after_mb = bytes_to_mb(after_bytes);
            let freed_mb = ((before_mb - after_mb).max(0.0) * 10.0).round() / 10.0;
            Some(TrimExecutionReceipt {
                pid,
                name: name.to_string(),
                before_mb,
                after_mb,
                freed_mb,
                ecoqos_applied: eco_ok,
                working_set_trimmed: trim_ok,
            })
        }
    }

    pub fn restore_normal_qos(pid: u32) -> bool {
        if pid <= 4 {
            return false;
        }
        unsafe {
            let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let state = PROCESS_POWER_THROTTLING_STATE {
                version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                state_mask: 0,
            };
            let ok1 = SetProcessInformation(
                h,
                PROCESS_POWER_THROTTLING,
                (&state as *const PROCESS_POWER_THROTTLING_STATE) as *const c_void,
                size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            ) != 0;
            let ok2 = SetPriorityClass(h, NORMAL_PRIORITY_CLASS) != 0;
            let _ = CloseHandle(h);
            ok1 || ok2
        }
    }

    pub fn terminate_verified_orphan(pid: u32) -> bool {
        if pid <= 4 || pid == std::process::id() {
            return false;
        }
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 0) != 0;
            let _ = CloseHandle(h);
            ok
        }
    }

    #[allow(dead_code)]
    const _PTR_CHECK: *const c_void = null();
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub fn query_system_memory() -> SystemMemorySnapshot {
    SystemMemorySnapshot::default()
}

#[cfg(not(windows))]
pub fn collect_live_process_probes(_cpu_sample_ms: u64) -> Vec<ProcessLiveProbe> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn apply_safe_trim_and_ecoqos(
    _pid: u32,
    _name: &str,
    _enable_ecoqos: bool,
) -> Option<TrimExecutionReceipt> {
    None
}

#[cfg(not(windows))]
pub fn restore_normal_qos(_pid: u32) -> bool {
    false
}

#[cfg(not(windows))]
pub fn terminate_verified_orphan(_pid: u32) -> bool {
    false
}
