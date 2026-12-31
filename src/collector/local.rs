// Copyright 2026 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Local machine collector implementation (based on sysinfo).

use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use sysinfo::{
    Components, CpuRefreshKind, Disk, DiskRefreshKind, Disks, Networks, Pid, Process,
    ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind,
};

use crate::collector::Collector;
use crate::collector::ioreg::{self, DriveCounters, GpuSample};
use crate::config::CollectorConfig;
use crate::error::CollectError;
use crate::snapshot::{
    BatterySnapshot, CpuSnapshot, DiskSnapshot, DriveSnapshot, GpuSnapshot, HostInfo,
    IoTotalsSnapshot, LoadSnapshot, MemorySnapshot, NetworkSnapshot, PerfLevelSnapshot,
    ProcessGroupSnapshot, ProcessSnapshot, SystemSnapshot, TemperatureSnapshot,
};
use crate::utils::rate::rate_per_sec;

/// Plausible ambient / silicon sensor range; drops firmware garbage such as
/// the -9200°C placeholders sometimes reported on Apple Silicon.
const TEMP_CELSIUS_MIN: f32 = -20.0;
const TEMP_CELSIUS_MAX: f32 = 150.0;

#[derive(Debug, Clone, Copy)]
struct DiskCounters {
    total_read_bytes: u64,
    total_written_bytes: u64,
}

/// The compressor swapper's cumulative counters (macOS sysctls), the
/// baseline the next collect diffs into `swap_ins_per_sec` and friends
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct SwapCounters {
    swapins: u64,
    swapouts: u64,
    /// The kernel's thrash detector; advancing means it fired
    thrash_detected: u64,
}

#[derive(Debug, Clone, Copy)]
struct NetCounters {
    received_bytes: u64,
    transmitted_bytes: u64,
    received_packets: u64,
    transmitted_packets: u64,
    received_errors: u64,
    transmitted_errors: u64,
}

/// Lightweight rank key: select top-N before materializing expensive strings
#[derive(Debug, Clone, Copy)]
struct ProcKey {
    pid: u32,
    cpu: f32,
    mem: u64,
}

/// Accumulated-cpu-time sample from a process refresh, the baseline the
/// next refresh diffs against. The start time is what tells a recycled
/// pid from the process the baseline belongs to — the same concern
/// `is_plausible_parent` has about recycled ppids.
#[derive(Debug, Clone, Copy)]
struct CpuTimeBaseline {
    cpu_time_ms: u64,
    start_time_secs: u64,
}

pub struct LocalCollector {
    config: CollectorConfig,
    system: Option<System>,
    disks: Option<Disks>,
    networks: Option<Networks>,
    components: Option<Components>,
    /// Static host identity (uptime is filled in at collect time)
    host: HostInfo,
    // Internal state: the previous sample used for rate calculation
    last_disk_counters: HashMap<String, DiskCounters>,
    last_net_counters: HashMap<OsString, NetCounters>,
    last_process_disk_counters: HashMap<u32, DiskCounters>,
    /// Per-pid accumulated-cpu-time baselines from the previous process
    /// refresh; replaced wholesale each refresh so exited pids drop with
    /// the map, like the disk counters above.
    last_cpu_times: HashMap<u32, CpuTimeBaseline>,
    /// Per-pid CPU percent for the CURRENT process refresh, derived in
    /// [`Self::update_cpu_percents`]. Computed exactly once per refresh
    /// and read by ranking, materialization and group sums alike: those
    /// are separate passes, and if each diffed the baselines itself the
    /// second one would read a delta of zero.
    cpu_percents: HashMap<u32, f32>,
    last_disk_storage_refresh: Option<Instant>,
    last_disk_io_refresh: Option<Instant>,
    last_network_refresh: Option<Instant>,
    last_process_refresh: Option<Instant>,
    last_cpu_frequency_refresh: Option<Instant>,
    last_temperature_refresh: Option<Instant>,
    /// Last collected process list, reused between process refreshes when
    /// `process_refresh_interval` is non-zero. Arc so cache hits and
    /// snapshot clones share the same allocation.
    cached_processes: Option<Arc<Vec<ProcessSnapshot>>>,
    /// Last disk / network snapshots, reused between their refreshes when
    /// the corresponding interval is non-zero
    cached_disks: Option<Vec<DiskSnapshot>>,
    cached_networks: Option<Vec<NetworkSnapshot>>,
    /// Last temperature sample, reused between temperature refreshes
    cached_temperatures: Option<Vec<TemperatureSnapshot>>,
    /// Last per-application aggregates, refreshed on the process cadence
    cached_process_groups: Option<Arc<Vec<ProcessGroupSnapshot>>>,
    /// Static CPU performance-level topology (name, logical cores),
    /// highest-performance level first; empty when the platform has
    /// fewer than two levels. Read once at startup
    perf_levels: Vec<(String, u32)>,
    /// Battery access handle; None when the platform has no battery
    /// support at all. Built once — creating it per collect would be
    /// wasteful
    battery_manager: Option<starship_battery::Manager>,
    last_battery_refresh: Option<Instant>,
    cached_battery: Option<BatterySnapshot>,
    /// Previous swap counters and when they were read; the rates in the
    /// memory snapshot are diffed against these every collect
    last_swap_counters: Option<(Instant, SwapCounters)>,
    last_gpu_refresh: Option<Instant>,
    cached_gpus: Option<Vec<GpuSnapshot>>,
    last_drive_refresh: Option<Instant>,
    /// Per-drive cumulative counters from the previous drive refresh,
    /// keyed on BSD name; replaced wholesale so detached drives drop
    last_drive_counters: HashMap<String, DriveCounters>,
    cached_drives: Option<Vec<DriveSnapshot>>,
}

impl LocalCollector {
    pub fn new(config: CollectorConfig) -> Self {
        let mut system = System::new().ok();
        if let Some(system) = &mut system {
            // Refresh once up front so the first collect has a baseline for CPU usage
            // and an initial frequency reading.
            system.refresh_cpu_specifics(CpuRefreshKind::everything());
            system.refresh_memory();
        }

        let host = HostInfo {
            hostname: System::host_name().unwrap_or_default(),
            os_name: System::name().unwrap_or_default(),
            os_version: System::os_version().unwrap_or_default(),
            kernel_version: System::kernel_version().ok(),
            arch: std::env::consts::ARCH.to_string(),
            uptime_secs: System::uptime().unwrap_or(0),
            labels: config.labels.clone(),
        };

        // Skip building refreshed lists for disabled subsystems: the initial
        // enumeration itself is costly (disks are the most expensive refresh
        // on some platforms)
        // The initial enumeration includes capacity, so the storage cadence
        // starts satisfied
        let (disks, last_disk_storage_refresh) = if config.collect_disks {
            match Disks::new_with_refreshed_list() {
                Ok(disks) => (Some(disks), Some(Instant::now())),
                Err(_) => (None, None),
            }
        } else {
            (Disks::new().ok(), None)
        };
        let networks = if config.collect_networks {
            Networks::new_with_refreshed_list().ok()
        } else {
            Networks::new().ok()
        };
        // Temperatures are refreshed on their own slow cadence; start empty
        // so the first collect that is due performs a real read
        let components = Components::new().ok();
        let config_collect_battery = config.collect_battery;

        Self {
            config,
            system,
            disks,
            networks,
            components,
            host,
            last_disk_counters: HashMap::new(),
            last_net_counters: HashMap::new(),
            last_process_disk_counters: HashMap::new(),
            last_cpu_times: HashMap::new(),
            cpu_percents: HashMap::new(),
            last_disk_storage_refresh,
            last_disk_io_refresh: None,
            last_network_refresh: None,
            last_process_refresh: None,
            // Frequency was just refreshed above
            last_cpu_frequency_refresh: Some(Instant::now()),
            last_temperature_refresh: None,
            cached_processes: None,
            cached_disks: None,
            cached_networks: None,
            cached_temperatures: None,
            cached_process_groups: None,
            perf_levels: detect_perf_levels(),
            battery_manager: config_collect_battery
                .then(starship_battery::Manager::new)
                .and_then(|result| match result {
                    Ok(manager) => Some(manager),
                    Err(e) => {
                        // Not fatal: a machine without battery support
                        // just reports None forever
                        let _ = e;
                        None
                    }
                }),
            last_battery_refresh: None,
            cached_battery: None,
            last_swap_counters: None,
            last_gpu_refresh: None,
            cached_gpus: None,
            last_drive_refresh: None,
            last_drive_counters: HashMap::new(),
            cached_drives: None,
        }
    }

    /// Turn GPU sampling on or off without rebuilding the collector.
    ///
    /// Every GPU read is an `ioreg` child process. Reads seconds apart
    /// measured ~45 ms of CPU each on an M4 Pro, child included — more
    /// than the ~36 ms process-table walk under the same conditions,
    /// because the work lands on a core that has idled down. A frontend
    /// that shows GPUs on one
    /// screen can switch the channel on while that screen is visible and
    /// off otherwise. Rebuilding from a changed [`CollectorConfig`] would
    /// do the same, but also throws away every other channel's rate
    /// baseline, so the next sample of disks, networks and processes
    /// reads `None`.
    ///
    /// Off drops the cached sample, so no later snapshot presents a
    /// reading from before the switch. On schedules a read for the very
    /// next collect: the value is an instantaneous gauge, so that first
    /// read is already a true sample. Setting the state it already has is
    /// a no-op, so a caller may pass its visibility flag on every tick.
    ///
    /// This overrides the collector only. [`Collector::config`] reports
    /// it; nothing is written to a settings file.
    pub fn set_collect_gpu(&mut self, on: bool) {
        if self.config.collect_gpu == on {
            return;
        }
        self.config.collect_gpu = on;
        self.last_gpu_refresh = None;
        self.cached_gpus = None;
    }

    /// Turn per-drive sampling on or off without rebuilding the collector:
    /// the same cost and purpose as [`Self::set_collect_gpu`].
    ///
    /// Either direction drops the drive baselines. After switching on, the
    /// first read records counters and reports every rate as `None`, like
    /// the collector's own first sample; rates return one
    /// `drive_refresh_interval` later. Keeping the old baselines would make
    /// that first rate an average over the whole time the channel was off,
    /// presented as current. A repeat of the current state is a no-op and
    /// keeps the baselines.
    pub fn set_collect_drives(&mut self, on: bool) {
        if self.config.collect_drives == on {
            return;
        }
        self.config.collect_drives = on;
        self.last_drive_refresh = None;
        self.last_drive_counters.clear();
        self.cached_drives = None;
    }

    /// Refresh CPU usage every round; frequency only on its own cadence
    fn refresh_cpu(&mut self) {
        let Some(system) = &mut self.system else {
            return;
        };
        let freq_due = self.config.cpu_frequency_refresh_interval.is_zero()
            || self
                .last_cpu_frequency_refresh
                .is_none_or(|t| t.elapsed() >= self.config.cpu_frequency_refresh_interval);
        let mut kind = CpuRefreshKind::nothing().with_usage();
        if freq_due {
            kind = kind.with_frequency();
            self.last_cpu_frequency_refresh = Some(Instant::now());
        }
        system.refresh_cpu_specifics(kind);
    }

    /// Refresh the process table when due.
    ///
    /// Returns the elapsed time since the previous process refresh when
    /// processes were refreshed this round (for process disk IO rates).
    fn refresh_process_table(&mut self, refresh_processes: bool) -> Option<Duration> {
        if !refresh_processes || self.system.is_none() {
            return None;
        }
        let elapsed = self.last_process_refresh.map(|t| t.elapsed());
        // Explicit refresh kind: the `refresh_processes` shortcut does
        // NOT fetch cmd (and wastes time on disk_usage/exe we don't
        // always need). cmd is immutable per process, so OnlyIfNotSet
        // fetches it exactly once per process.
        // cmd and user are immutable per process, so OnlyIfNotSet fetches
        // each exactly once per process
        //
        // `without_tasks`: sysinfo's `nothing()` still lists every thread
        // as a process of its own on Linux ("tasks are considered
        // processes on their own"). Each one then carried its owner's
        // whole RSS and its own CPU, so a tree summed its memory once per
        // thread — measured on an 11 GiB machine, one tree reported 18.7
        // GB — and a named thread became an alert subject of its own:
        // rustc's `opt cgu.0` fired a CPU alert per crate, a fresh tid each
        // time. A process's CPU and memory already include its threads.
        let mut kind = ProcessRefreshKind::nothing()
            .without_tasks()
            .with_memory()
            .with_cpu()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet);
        // macOS only, because `app_bundle_name` is the only consumer and
        // a `.app` bundle is the only thing it can recognise. Free here:
        // sysinfo parses the exe path out of the same KERN_PROCARGS2
        // buffer it already reads for `cmd` on every refresh, so
        // OnlyIfNotSet buys one PathBuf per new process and no syscall.
        #[cfg(target_os = "macos")]
        {
            kind = kind.with_exe(UpdateKind::OnlyIfNotSet);
        }
        if self.config.collect_process_disk_io {
            kind = kind.with_disk_usage();
        }
        if let Some(system) = &mut self.system {
            system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        }
        self.last_process_refresh = Some(Instant::now());
        self.update_cpu_percents(elapsed);
        elapsed
    }

    /// Derive every process's CPU percent from two accumulated-cpu-time
    /// samples over the wall clock — sysinfo's own `cpu_usage()` is
    /// deliberately not used.
    ///
    /// sysinfo (0.39, macOS `compute_cpu_usage`) skips its update when a
    /// process burned zero CPU between refreshes, so a fully idle
    /// process keeps reporting its last busy window's percentage
    /// indefinitely — observed as an idle XPC service wearing "14%" for
    /// 16 hours on an accumulated time that never moved, squatting in
    /// the CPU-ranked top-N via the memory half of the budget and
    /// polluting group sums and alert inputs the whole while. A counter
    /// diff cannot go stale: no work reads as zero. Deriving it here,
    /// once, also gives all three platforms one definition instead of
    /// three sysinfo code paths with their own quirks.
    ///
    /// `elapsed` is `None` on the collector's first refresh: baselines
    /// are recorded but every percent is 0.0 — no baseline, no claim,
    /// the same first-sample stance as the rate metrics (their `None`
    /// is not available here: the field is not optional in the
    /// snapshot, and 0.0 is also what sysinfo reported for a first
    /// sample, so downstream behaviour is unchanged).
    fn update_cpu_percents(&mut self, elapsed: Option<Duration>) {
        let Some(system) = &self.system else {
            return;
        };
        let mut percents = HashMap::with_capacity(system.processes().len());
        let mut baselines = HashMap::with_capacity(system.processes().len());
        for p in system.processes().values() {
            let pid = p.pid().as_u32();
            let current = CpuTimeBaseline {
                cpu_time_ms: p.accumulated_cpu_time(),
                start_time_secs: p.start_time(),
            };
            let percent = match (elapsed, self.last_cpu_times.get(&pid)) {
                (Some(elapsed), Some(prev)) => percent_between(prev, &current, elapsed),
                _ => 0.0,
            };
            percents.insert(pid, percent);
            baselines.insert(pid, current);
        }
        self.last_cpu_times = baselines;
        self.cpu_percents = percents;
    }

    /// The derived percent for a pid, 0.0 for one that appeared after
    /// the refresh (it has no baseline and made no measurable claim).
    fn cpu_percent_for(&self, pid: u32) -> f32 {
        self.cpu_percents.get(&pid).copied().unwrap_or(0.0)
    }

    fn collect_cpu(&self) -> CpuSnapshot {
        let cpus = self.system.as_ref().map_or(&[][..], System::cpus);
        // Perf levels average the same sample even when the per-core list
        // is disabled in the snapshot
        let usages: Vec<f32> = cpus.iter().map(|c| c.usage()).collect();
        let perf_levels = split_perf_levels(&usages, &self.perf_levels);
        let per_core_usage = if self.config.per_core_cpu {
            usages
        } else {
            Vec::new()
        };
        // Frequencies refresh on a slow cadence with usage; 0 means unknown
        let per_core_frequency_mhz: Vec<u64> = cpus.iter().map(|c| c.frequency()).collect();
        let frequency_mhz = per_core_frequency_mhz.iter().copied().find(|f| *f > 0);
        let per_core_frequency_mhz = if frequency_mhz.is_some() {
            per_core_frequency_mhz
        } else {
            Vec::new()
        };
        let brand = cpus
            .iter()
            .map(|c| c.brand().trim())
            .find(|b| !b.is_empty())
            .map(|b| b.to_string());

        CpuSnapshot {
            usage_percent: self.system.as_ref().map_or(0.0, System::global_cpu_usage),
            per_core_usage,
            logical_cores: cpus.len() as u32,
            physical_cores: System::physical_core_count().ok().map(|n| n as u32),
            frequency_mhz,
            per_core_frequency_mhz,
            brand,
            perf_levels,
        }
    }

    fn collect_memory(&mut self) -> MemorySnapshot {
        let (compressed_bytes, pressure_level) = memory_pressure();
        let (total_bytes, used_bytes, available_bytes, swap_total_bytes, swap_used_bytes) =
            self.system.as_ref().map_or((0, 0, 0, 0, 0), |s| {
                (
                    s.total_memory(),
                    s.used_memory(),
                    s.available_memory(),
                    s.total_swap(),
                    s.used_swap(),
                )
            });

        // Swap activity: cumulative sysctl counters diffed against the
        // previous collect, like every other rate here. A few
        // microseconds, so no cadence of its own
        let now = Instant::now();
        let current = swap_counters();
        let (swap_ins_per_sec, swap_outs_per_sec, swap_thrashing) =
            match (current, self.last_swap_counters) {
                (Some(current), Some((at, prev))) => {
                    swap_rates(prev, current, now.duration_since(at))
                }
                _ => (None, None, None),
            };
        if let Some(current) = current {
            self.last_swap_counters = Some((now, current));
        }

        MemorySnapshot {
            total_bytes,
            used_bytes,
            available_bytes,
            swap_total_bytes,
            swap_used_bytes,
            used_percent: ratio_percent(used_bytes, total_bytes),
            swap_used_percent: ratio_percent(swap_used_bytes, swap_total_bytes),
            compressed_bytes,
            pressure_level,
            swap_ins_per_sec,
            swap_outs_per_sec,
            swap_thrashing,
            kernel_available_percent: kernel_available_percent(),
        }
    }

    fn collect_gpus(&mut self) -> Option<Vec<GpuSnapshot>> {
        if !self.config.collect_gpu {
            return None;
        }
        let due = self.config.gpu_refresh_interval.is_zero()
            || self
                .last_gpu_refresh
                .is_none_or(|t| t.elapsed() >= self.config.gpu_refresh_interval);
        if !due {
            return self.cached_gpus.clone();
        }
        self.last_gpu_refresh = Some(Instant::now());

        // A failed or timed-out read reports None for this round rather
        // than a stale cache: the value is an instantaneous gauge, and a
        // ten-second-old "12% busy" presented as current would be a lie
        let gpus = ioreg::gpus().map(|samples| samples.into_iter().map(gpu_snapshot).collect());
        cache_if_reused(
            self.config.gpu_refresh_interval,
            &mut self.cached_gpus,
            gpus,
        )
    }

    fn collect_drives(&mut self) -> Option<Vec<DriveSnapshot>> {
        if !self.config.collect_drives {
            return None;
        }
        let due = self.config.drive_refresh_interval.is_zero()
            || self
                .last_drive_refresh
                .is_none_or(|t| t.elapsed() >= self.config.drive_refresh_interval);
        if !due {
            return self.cached_drives.clone();
        }

        // A failed read leaves the baselines untouched, so the next
        // successful one still diffs against real counters
        let Some(current) = ioreg::drives() else {
            self.last_drive_refresh = Some(Instant::now());
            self.cached_drives = None;
            return None;
        };
        // Rate diffs span the time since the previous drive refresh
        let elapsed = self.last_drive_refresh.map(|t| t.elapsed());
        self.last_drive_refresh = Some(Instant::now());

        let mut counters = HashMap::with_capacity(current.len());
        let snapshots = current
            .into_iter()
            .map(|drive| {
                let snapshot =
                    drive_snapshot(self.last_drive_counters.get(&drive.name), &drive, elapsed);
                counters.insert(drive.name.clone(), drive);
                snapshot
            })
            .collect::<Vec<_>>();
        self.last_drive_counters = counters;
        cache_if_reused(
            self.config.drive_refresh_interval,
            &mut self.cached_drives,
            Some(snapshots),
        )
    }

    fn collect_disks(&mut self) -> Option<Vec<DiskSnapshot>> {
        if !self.config.collect_disks {
            return None;
        }
        let due = self.config.disk_io_refresh_interval.is_zero()
            || self
                .last_disk_io_refresh
                .is_none_or(|t| t.elapsed() >= self.config.disk_io_refresh_interval);
        if !due {
            return self.cached_disks.clone();
        }
        // Rate diffs span the time since the previous disk refresh
        let elapsed = self.last_disk_io_refresh.map(|t| t.elapsed());

        let disks = self.disks.as_mut()?;

        // IO counters are cheap; the capacity query costs ~25x more and
        // barely changes, so it runs on its own, slower cadence
        let storage_due = self
            .last_disk_storage_refresh
            .is_none_or(|t| t.elapsed() >= self.config.disk_storage_refresh_interval);
        let mut kind = DiskRefreshKind::nothing().with_io_usage();
        if storage_due {
            kind = kind.with_storage();
            self.last_disk_storage_refresh = Some(Instant::now());
        }
        disks.refresh_specifics(true, kind);
        self.last_disk_io_refresh = Some(Instant::now());

        // The enumeration above picks up a volume the moment it is mounted, but
        // sysinfo fills a brand-new entry's capacity with 0 unless storage was
        // requested — so a fresh mount would read 0/0 until the slow cadence
        // comes round, and the dedupe below can let that zero entry win over a
        // healthy mount of the same device. Pay one capacity read per new mount
        // instead; the volumes already on their own cadence stay untouched
        if !storage_due {
            for disk in disks.iter_mut() {
                if is_new_mount(&disk_key(disk), &self.last_disk_counters) {
                    disk.refresh_specifics(DiskRefreshKind::nothing().with_storage());
                }
            }
        }

        let mut snapshots = Vec::new();
        let mut counters = HashMap::new();

        for disk in disks.iter() {
            let key = disk_key(disk);
            let name = disk.name().to_string_lossy().to_string();
            let mount_point = disk.mount_point().to_string_lossy().to_string();

            let usage = disk.usage();
            let current = DiskCounters {
                total_read_bytes: usage.total_read_bytes,
                total_written_bytes: usage.total_written_bytes,
            };

            let (read_bytes_per_sec, write_bytes_per_sec) =
                match (elapsed, self.last_disk_counters.get(&key)) {
                    (Some(elapsed), Some(prev)) => (
                        Some(rate_per_sec(
                            prev.total_read_bytes,
                            current.total_read_bytes,
                            elapsed,
                        )),
                        Some(rate_per_sec(
                            prev.total_written_bytes,
                            current.total_written_bytes,
                            elapsed,
                        )),
                    ),
                    _ => (None, None),
                };

            counters.insert(key, current);
            let total_bytes = disk.total_space();
            let available_bytes = disk.available_space();
            let used_bytes = total_bytes.saturating_sub(available_bytes);
            snapshots.push(DiskSnapshot {
                name,
                mount_point,
                file_system: disk.file_system().to_string_lossy().to_string(),
                kind: disk.kind().to_string(),
                is_removable: disk.is_removable(),
                total_bytes,
                available_bytes,
                used_percent: ratio_percent(used_bytes, total_bytes),
                read_bytes_per_sec,
                write_bytes_per_sec,
            });
        }

        // Replace wholesale so counters of removed disks are pruned automatically
        self.last_disk_counters = counters;

        if self.config.dedupe_disks {
            snapshots = dedupe_disks_by_name(snapshots);
        }

        cache_if_reused(
            self.config.disk_io_refresh_interval,
            &mut self.cached_disks,
            Some(snapshots),
        )
    }

    fn collect_networks(&mut self) -> Option<Vec<NetworkSnapshot>> {
        if !self.config.collect_networks {
            return None;
        }
        let due = self.config.network_refresh_interval.is_zero()
            || self
                .last_network_refresh
                .is_none_or(|t| t.elapsed() >= self.config.network_refresh_interval);
        if !due {
            return self.cached_networks.clone();
        }
        // Rate diffs span the time since the previous network refresh
        let elapsed = self.last_network_refresh.map(|t| t.elapsed());
        let networks = self.networks.as_mut()?;
        networks.refresh(true);
        self.last_network_refresh = Some(Instant::now());

        let mut snapshots = Vec::new();
        let mut counters = HashMap::new();

        for (interface, data) in networks.iter() {
            let interface_name = interface.to_string_lossy().into_owned();
            // Addresses ride the same refresh as the counters (sysinfo
            // reads them on every platform's `refresh`), so this costs no
            // extra system call
            let is_loopback = has_loopback_address(data.ip_networks().iter().map(|n| n.addr));
            let current = NetCounters {
                received_bytes: data.total_received(),
                transmitted_bytes: data.total_transmitted(),
                received_packets: data.total_packets_received(),
                transmitted_packets: data.total_packets_transmitted(),
                received_errors: data.total_errors_on_received(),
                transmitted_errors: data.total_errors_on_transmitted(),
            };

            let snapshot = match (elapsed, self.last_net_counters.get(interface)) {
                (Some(elapsed), Some(prev)) => NetworkSnapshot {
                    interface: interface_name,
                    is_loopback,
                    received_bytes_per_sec: rate_per_sec(
                        prev.received_bytes,
                        current.received_bytes,
                        elapsed,
                    ),
                    transmitted_bytes_per_sec: rate_per_sec(
                        prev.transmitted_bytes,
                        current.transmitted_bytes,
                        elapsed,
                    ),
                    received_packets_per_sec: Some(rate_per_sec(
                        prev.received_packets,
                        current.received_packets,
                        elapsed,
                    )),
                    transmitted_packets_per_sec: Some(rate_per_sec(
                        prev.transmitted_packets,
                        current.transmitted_packets,
                        elapsed,
                    )),
                    received_errors_per_sec: Some(rate_per_sec(
                        prev.received_errors,
                        current.received_errors,
                        elapsed,
                    )),
                    transmitted_errors_per_sec: Some(rate_per_sec(
                        prev.transmitted_errors,
                        current.transmitted_errors,
                        elapsed,
                    )),
                },
                _ => NetworkSnapshot {
                    interface: interface_name,
                    is_loopback,
                    received_bytes_per_sec: 0,
                    transmitted_bytes_per_sec: 0,
                    received_packets_per_sec: None,
                    transmitted_packets_per_sec: None,
                    received_errors_per_sec: None,
                    transmitted_errors_per_sec: None,
                },
            };

            counters.insert(interface.clone(), current);
            snapshots.push(snapshot);
        }

        self.last_net_counters = counters;
        cache_if_reused(
            self.config.network_refresh_interval,
            &mut self.cached_networks,
            Some(snapshots),
        )
    }

    fn collect_processes(
        &mut self,
        refreshed: bool,
        process_elapsed: Option<Duration>,
    ) -> Option<Arc<Vec<ProcessSnapshot>>> {
        if !self.config.collect_processes {
            return None;
        }
        // Between process refreshes, reuse the last collected list
        if !refreshed {
            return self.cached_processes.clone();
        }
        let system = self.system.as_ref()?;

        // Pass 1: rank by cpu/mem only — no string materialization yet
        let mut keys: Vec<ProcKey> = Vec::with_capacity(system.processes().len());
        let mut disk_counters = if self.config.collect_process_disk_io {
            HashMap::with_capacity(system.processes().len())
        } else {
            HashMap::new()
        };

        for p in system.processes().values() {
            let pid = p.pid().as_u32();
            keys.push(ProcKey {
                pid,
                // Derived, never sysinfo's cpu_usage() — see update_cpu_percents
                cpu: self.cpu_percent_for(pid),
                mem: p.memory(),
            });
            if self.config.collect_process_disk_io {
                let usage = p.disk_usage();
                disk_counters.insert(
                    pid,
                    DiskCounters {
                        total_read_bytes: usage.total_read_bytes,
                        total_written_bytes: usage.total_written_bytes,
                    },
                );
            }
        }

        let selected_pids = select_top_pids(keys, self.config.max_processes);

        // Pass 2: materialize only the selected processes
        let mut selected = Vec::with_capacity(selected_pids.len());
        for pid in selected_pids {
            let Some(p) = system.process(Pid::from(pid as usize)) else {
                continue;
            };

            let (read_bytes_per_sec, write_bytes_per_sec) = if self.config.collect_process_disk_io {
                match (process_elapsed, self.last_process_disk_counters.get(&pid)) {
                    (Some(elapsed), Some(prev)) => {
                        let current = disk_counters.get(&pid).copied().unwrap_or(DiskCounters {
                            total_read_bytes: 0,
                            total_written_bytes: 0,
                        });
                        (
                            Some(rate_per_sec(
                                prev.total_read_bytes,
                                current.total_read_bytes,
                                elapsed,
                            )),
                            Some(rate_per_sec(
                                prev.total_written_bytes,
                                current.total_written_bytes,
                                elapsed,
                            )),
                        )
                    }
                    _ => (None, None),
                }
            } else {
                (None, None)
            };

            selected.push(ProcessSnapshot {
                pid,
                name: p.name().to_string_lossy().to_string(),
                display_name: process_display_name(p),
                cmd: p
                    .cmd()
                    .iter()
                    .map(|c| c.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" "),
                cpu_usage_percent: self.cpu_percent_for(pid),
                // Free: sysinfo fills this from the same task_info call
                // that produces cpu_usage, under the same refresh kind
                cpu_time_ms: p.accumulated_cpu_time(),
                memory_bytes: p.memory(),
                phys_footprint_bytes: process_footprint(p, pid),
                virtual_memory_bytes: p.virtual_memory(),
                run_time_secs: p.run_time(),
                parent_pid: p.parent().map(|pp| pp.as_u32()),
                user_id: p.user_id().map(|uid| uid.to_string()),
                status: p.status().to_string(),
                read_bytes_per_sec,
                write_bytes_per_sec,
            });
        }

        // Result stays CPU-sorted (select_top_pids returns that order)
        if self.config.collect_process_disk_io {
            self.last_process_disk_counters = disk_counters;
        } else {
            self.last_process_disk_counters.clear();
        }

        let selected = Arc::new(selected);
        self.cached_processes = Some(Arc::clone(&selected));
        Some(selected)
    }

    /// Aggregate the FULL process table into per-application groups.
    /// Runs on the process cadence, right after a process refresh, and
    /// reuses the cached list between refreshes. One in-memory pass over
    /// the table sysinfo already holds — no extra system calls
    fn collect_process_groups(
        &mut self,
        refreshed: bool,
        process_elapsed: Option<Duration>,
    ) -> Option<Arc<Vec<ProcessGroupSnapshot>>> {
        if !(self.config.collect_processes && self.config.collect_process_groups) {
            return None;
        }
        if !refreshed {
            return self.cached_process_groups.clone();
        }
        let system = self.system.as_ref()?;

        let mut table = HashMap::with_capacity(system.processes().len());
        for p in system.processes().values() {
            let pid = p.pid().as_u32();
            // Per-process IO rates were computed for the selected top-N
            // only; the full table diffs its own counters here so a group
            // total covers every member, not just the ranked ones
            let io = self.config.collect_process_disk_io.then(|| {
                let usage = p.disk_usage();
                (usage.read_bytes, usage.written_bytes)
            });
            table.insert(
                pid,
                ProcNode {
                    parent: p.parent().map(|pp| pp.as_u32()),
                    boundary: is_service_manager(p),
                    start_time_secs: p.start_time(),
                    cpu: self.cpu_percent_for(pid),
                    mem: p.memory(),
                    // Over the FULL table, not just the ranked top-N: a
                    // group total that skipped its unranked helpers would
                    // undercount exactly the many-small-helper apps the
                    // group rules exist for. ~0.5us per process on macOS
                    // and free on Windows; a /proc read each on Linux,
                    // see `process_footprint`
                    footprint: process_footprint(p, pid),
                    io,
                },
            );
        }

        // Names are materialized only for the selected group roots
        let groups: Vec<ProcessGroupSnapshot> =
            aggregate_process_groups(&table, self.config.max_processes)
                .into_iter()
                .filter_map(|g| {
                    let root = system.process(Pid::from(g.root_pid as usize))?;
                    // Bytes since the previous refresh become a rate only
                    // once there is an interval to divide by
                    let rate = |bytes: Option<u64>| match (bytes, process_elapsed) {
                        (Some(b), Some(elapsed)) if !elapsed.is_zero() => {
                            Some((b as f64 / elapsed.as_secs_f64()) as u64)
                        }
                        _ => None,
                    };
                    Some(ProcessGroupSnapshot {
                        root_pid: g.root_pid,
                        name: root.name().to_string_lossy().to_string(),
                        display_name: process_display_name(root),
                        process_count: g.process_count,
                        cpu_usage_percent: g.cpu,
                        memory_bytes: g.mem,
                        phys_footprint_bytes: g.any_footprint.then_some(g.footprint_sum),
                        read_bytes_per_sec: rate(g.read_bytes),
                        write_bytes_per_sec: rate(g.written_bytes),
                    })
                })
                .collect();

        let groups = Arc::new(groups);
        self.cached_process_groups = Some(Arc::clone(&groups));
        Some(groups)
    }

    /// The full table size at the last process refresh (the snapshot's
    /// process list is truncated to top-N)
    fn collect_total_processes(&self) -> Option<u32> {
        if !self.config.collect_processes {
            return None;
        }
        Some(self.system.as_ref()?.processes().len() as u32)
    }

    /// Read the main battery on its own cadence, reusing the last
    /// reading in between. `None` on machines without one
    fn collect_battery(&mut self) -> Option<BatterySnapshot> {
        let manager = self.battery_manager.as_ref()?;
        let due = self.config.battery_refresh_interval.is_zero()
            || self
                .last_battery_refresh
                .is_none_or(|t| t.elapsed() >= self.config.battery_refresh_interval);
        if !due {
            return self.cached_battery.clone();
        }
        self.last_battery_refresh = Some(Instant::now());

        // First battery only: multi-battery machines are vanishingly rare
        // outside of some laptops, and a merged total would be a lie
        let battery = manager
            .batteries()
            .ok()?
            .next()?
            .ok()
            .map(|b| BatterySnapshot {
                state: b.state().to_string(),
                charge_percent: b.state_of_charge().value * 100.0,
                health_percent: Some(b.state_of_health().value * 100.0),
                cycle_count: b.cycle_count(),
                // The wrapper reports Kelvin
                temperature_celsius: b.temperature().map(|t| t.value - 273.15),
                power_watts: Some(b.energy_rate().value),
                time_to_full_secs: b.time_to_full().map(|t| t.value as u64),
                time_to_empty_secs: b.time_to_empty().map(|t| t.value as u64),
            });
        cache_if_reused(
            self.config.battery_refresh_interval,
            &mut self.cached_battery,
            battery,
        )
    }

    fn collect_load(&self) -> LoadSnapshot {
        let load = System::load_average().unwrap_or_default();
        LoadSnapshot {
            load1: load.one,
            load5: load.five,
            load15: load.fifteen,
        }
    }

    fn collect_temperatures(&mut self) -> Option<Vec<TemperatureSnapshot>> {
        if !self.config.collect_temperatures {
            return None;
        }

        let due = self.config.temperature_refresh_interval.is_zero()
            || self
                .last_temperature_refresh
                .is_none_or(|t| t.elapsed() >= self.config.temperature_refresh_interval);

        if !due {
            return self.cached_temperatures.clone();
        }

        let components = self.components.as_mut()?;
        components.refresh(true);
        let mut sensors: Vec<TemperatureSnapshot> = components
            .iter()
            .filter_map(|c| {
                let celsius = c.temperature().filter(|t| is_plausible_celsius(*t))?;
                let max_celsius = c.max().filter(|t| is_plausible_celsius(*t));
                let critical_celsius = c.critical().filter(|t| is_plausible_celsius(*t));
                Some(TemperatureSnapshot {
                    label: c.label().to_string(),
                    celsius,
                    max_celsius,
                    critical_celsius,
                })
            })
            .collect();
        // Hottest first so UIs can take a prefix without sorting again
        sensors.sort_by(|a, b| b.celsius.total_cmp(&a.celsius));

        self.last_temperature_refresh = Some(Instant::now());
        cache_if_reused(
            self.config.temperature_refresh_interval,
            &mut self.cached_temperatures,
            Some(sensors),
        )
    }

    fn collect_host(&mut self) -> HostInfo {
        self.host.uptime_secs = System::uptime().unwrap_or(0);
        self.host.clone()
    }
}

/// Keep `fresh` for the next collect only when that collect can skip the
/// refresh. A zero interval is due every time, so the cache would be
/// overwritten before anything read it — cloning into it is pure waste.
fn cache_if_reused<T: Clone>(
    interval: Duration,
    cache: &mut Option<T>,
    fresh: Option<T>,
) -> Option<T> {
    if interval.is_zero() {
        *cache = None;
        fresh
    } else {
        *cache = fresh.clone();
        fresh
    }
}

/// Reject NaN/inf and firmware garbage outside a sane silicon/ambient range
fn is_plausible_celsius(t: f32) -> bool {
    t.is_finite() && (TEMP_CELSIUS_MIN..=TEMP_CELSIUS_MAX).contains(&t)
}

/// `used / total * 100`, or 0 when total is zero
/// Identifies one mounted volume across refreshes; a device can be mounted at
/// several paths, so the mount point is part of the identity
fn disk_key(disk: &Disk) -> String {
    format!(
        "{}:{}",
        disk.name().to_string_lossy(),
        disk.mount_point().to_string_lossy()
    )
}

/// Whether this volume appeared since the previous refresh and therefore still
/// has no capacity. Nothing counts as new before a refresh has recorded a mount
/// set: the constructor's enumeration already carried capacity for every volume
/// it listed, and treating them all as new would buy a redundant read at startup
fn is_new_mount(key: &str, known: &HashMap<String, DiskCounters>) -> bool {
    !known.is_empty() && !known.contains_key(key)
}

fn ratio_percent(used: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        (used as f64 / total as f64 * 100.0) as f32
    }
}

/// Sum optional rates: None when every input is None (or the list is empty /
/// missing); otherwise the sum of present values (missing treated as 0 once
/// at least one rate is known).
fn sum_optional_rates<'a>(rates: impl IntoIterator<Item = Option<&'a u64>>) -> Option<u64> {
    let mut any = false;
    let mut sum = 0u64;
    for &v in rates.into_iter().flatten() {
        any = true;
        sum = sum.saturating_add(v);
    }
    any.then_some(sum)
}

fn io_totals_from(
    disks: Option<&[DiskSnapshot]>,
    networks: Option<&[NetworkSnapshot]>,
    drives: Option<&[DriveSnapshot]>,
) -> IoTotalsSnapshot {
    let (disk_read_bytes_per_sec, disk_write_bytes_per_sec) = match disks {
        Some(disks) => (
            sum_optional_rates(disks.iter().map(|d| d.read_bytes_per_sec.as_ref())),
            sum_optional_rates(disks.iter().map(|d| d.write_bytes_per_sec.as_ref())),
        ),
        None => (None, None),
    };
    // Operations come from the DRIVE list; its byte rates are left out of
    // the totals above because the volume list already counts them
    let (disk_read_ops_per_sec, disk_write_ops_per_sec) = match drives {
        Some(drives) => (
            sum_optional_rates(drives.iter().map(|d| d.read_ops_per_sec.as_ref())),
            sum_optional_rates(drives.iter().map(|d| d.write_ops_per_sec.as_ref())),
        ),
        None => (None, None),
    };
    let (network_received_bytes_per_sec, network_transmitted_bytes_per_sec) = match networks {
        // Network rates are plain u64 (0 on the first sample), so a present
        // list always yields a total — including 0 on the baseline frame.
        //
        // Loopback is left out. It is processes on this machine talking to
        // each other, at memory-copy speed, and it swamped everything a
        // "network" figure is read for: measured over 14.5h, lo0 moved 628
        // GB against 0.88 GB on the real interface, and a build cache
        // talking to itself put a 5 GB/s spike on a throughput chart
        Some(networks) => {
            let wire = || networks.iter().filter(|n| !n.is_loopback);
            (
                Some(
                    wire()
                        .map(|n| n.received_bytes_per_sec)
                        .fold(0u64, u64::saturating_add),
                ),
                Some(
                    wire()
                        .map(|n| n.transmitted_bytes_per_sec)
                        .fold(0u64, u64::saturating_add),
                ),
            )
        }
        None => (None, None),
    };
    IoTotalsSnapshot {
        disk_read_bytes_per_sec,
        disk_write_bytes_per_sec,
        network_received_bytes_per_sec,
        network_transmitted_bytes_per_sec,
        disk_read_ops_per_sec,
        disk_write_ops_per_sec,
    }
}

/// Whether an interface carrying these addresses is a loopback one: any
/// address in `127.0.0.0/8`, or `::1`. By address rather than by name —
/// `lo0`, `lo` and Windows' "Loopback Pseudo-Interface 1" share nothing
/// else — and an interface with no addresses is not loopback. Its
/// link-local `fe80::1` is not what marks it: every interface has one of
/// those
fn has_loopback_address(addresses: impl IntoIterator<Item = std::net::IpAddr>) -> bool {
    addresses.into_iter().any(|address| address.is_loopback())
}

fn gpu_snapshot(sample: GpuSample) -> GpuSnapshot {
    GpuSnapshot {
        name: sample.name,
        cores: sample.cores,
        utilization_percent: sample.utilization_percent,
        renderer_utilization_percent: sample.renderer_utilization_percent,
        tiler_utilization_percent: sample.tiler_utilization_percent,
        memory_in_use_bytes: sample.memory_in_use_bytes,
        memory_allocated_bytes: sample.memory_allocated_bytes,
    }
}

/// Average service time per operation over the window, milliseconds.
/// None when no operation of this kind completed (an average over zero
/// operations claims nothing) or a counter went backwards (the drive was
/// re-attached and the baseline belongs to its previous life)
fn latency_ms(prev_time_ns: u64, time_ns: u64, prev_ops: u64, ops: u64) -> Option<f32> {
    if ops <= prev_ops || time_ns < prev_time_ns {
        return None;
    }
    let per_op_ns = (time_ns - prev_time_ns) as f64 / (ops - prev_ops) as f64;
    Some((per_op_ns / 1e6) as f32)
}

/// Diff one drive's counters against its previous sample into rates.
/// Everything derived is None without a baseline or a positive window
fn drive_snapshot(
    prev: Option<&DriveCounters>,
    current: &DriveCounters,
    elapsed: Option<Duration>,
) -> DriveSnapshot {
    let diffed = match (prev, elapsed) {
        (Some(prev), Some(elapsed)) if !elapsed.is_zero() => Some((prev, elapsed)),
        _ => None,
    };
    let rate = |pick: fn(&DriveCounters) -> u64| {
        diffed.map(|(prev, elapsed)| rate_per_sec(pick(prev), pick(current), elapsed))
    };
    // Summed service time over wall-clock time = mean operations in
    // flight. A backwards counter is a re-attached drive: no claim
    let queue_depth = diffed.and_then(|(prev, elapsed)| {
        let busy_ns = current
            .read_time_ns
            .checked_sub(prev.read_time_ns)?
            .checked_add(current.write_time_ns.checked_sub(prev.write_time_ns)?)?;
        Some((busy_ns as f64 / elapsed.as_nanos() as f64) as f32)
    });
    DriveSnapshot {
        name: current.name.clone(),
        model: current.model.clone(),
        size_bytes: current.size_bytes,
        is_removable: current.is_removable,
        read_ops_per_sec: rate(|d| d.read_ops),
        write_ops_per_sec: rate(|d| d.write_ops),
        read_bytes_per_sec: rate(|d| d.read_bytes),
        write_bytes_per_sec: rate(|d| d.write_bytes),
        read_latency_ms: diffed.and_then(|(prev, _)| {
            latency_ms(
                prev.read_time_ns,
                current.read_time_ns,
                prev.read_ops,
                current.read_ops,
            )
        }),
        write_latency_ms: diffed.and_then(|(prev, _)| {
            latency_ms(
                prev.write_time_ns,
                current.write_time_ns,
                prev.write_ops,
                current.write_ops,
            )
        }),
        queue_depth,
        read_errors: current.read_errors,
        write_errors: current.write_errors,
    }
}

/// Swap-in / swap-out segment rates plus the thrash verdict over one
/// window. The thrash detector is a counter: it advanced, or it did not
fn swap_rates(
    prev: SwapCounters,
    current: SwapCounters,
    elapsed: Duration,
) -> (Option<u64>, Option<u64>, Option<bool>) {
    if elapsed.is_zero() {
        return (None, None, None);
    }
    (
        Some(rate_per_sec(prev.swapins, current.swapins, elapsed)),
        Some(rate_per_sec(prev.swapouts, current.swapouts, elapsed)),
        Some(current.thrash_detected > prev.thrash_detected),
    )
}

/// Whether overall load (in logical-core units) should force a process
/// refresh this round.
///
/// `cpu_usage_percent` is sysinfo's global usage (0..=100 over *all* cores).
/// Converting to core-units: `logical_cores * usage / 100`. `None` is the
/// auto bar — [`crate::config::AUTO_PROCESS_BOOST_FRACTION`] of the
/// machine's cores — and a value <= 0 is off; see the config field's doc.
fn process_boost_active(
    threshold_cores: Option<f32>,
    cpu_usage_percent: f32,
    logical_cores: u32,
) -> bool {
    if logical_cores == 0 {
        return false;
    }
    let threshold = match threshold_cores {
        Some(t) if !t.is_finite() || t <= 0.0 => return false,
        Some(t) => t,
        None => logical_cores as f32 * crate::config::AUTO_PROCESS_BOOST_FRACTION,
    };
    let busy_cores = logical_cores as f32 * (cpu_usage_percent / 100.0);
    busy_cores >= threshold
}

/// Percent of one core between two accumulated-cpu-time samples. Sums
/// over threads, so >100% is normal for a multithreaded process — the
/// same single-core semantics the field has always had.
///
/// A start-time mismatch or a backwards counter means the pid was
/// recycled: the baseline belongs to a dead process, and diffing across
/// it would either report a huge spurious spike (new counter far above
/// the old) or underflow. A recycled pid is a first sighting — zero this
/// round, honest from the next.
fn percent_between(prev: &CpuTimeBaseline, current: &CpuTimeBaseline, elapsed: Duration) -> f32 {
    if current.start_time_secs != prev.start_time_secs || current.cpu_time_ms < prev.cpu_time_ms {
        return 0.0;
    }
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    if elapsed_ms < 1.0 {
        // Two refreshes inside a millisecond cannot carry a meaningful
        // rate; better no claim than a wild one.
        return 0.0;
    }
    ((current.cpu_time_ms - prev.cpu_time_ms) as f64 / elapsed_ms * 100.0) as f32
}

fn by_cpu_then_memory(a: &ProcKey, b: &ProcKey) -> std::cmp::Ordering {
    b.cpu
        .total_cmp(&a.cpu)
        .then_with(|| b.mem.cmp(&a.mem))
        .then_with(|| a.pid.cmp(&b.pid))
}

/// Select up to `max` process pids, splitting the budget between the
/// top-by-CPU and top-by-memory rankings: a pure CPU cut would let a busy
/// system (with `max`+ CPU-active processes) push idle memory hogs out
/// entirely, making any downstream "top by memory" view meaningless.
/// The result is sorted by CPU desc, then memory desc.
fn select_top_pids(mut keys: Vec<ProcKey>, max: usize) -> Vec<u32> {
    keys.sort_by(by_cpu_then_memory);
    if keys.len() > max {
        let cpu_budget = max / 2;
        let mut rest = keys.split_off(cpu_budget);
        rest.sort_by_key(|k| std::cmp::Reverse(k.mem));
        keys.extend(rest.into_iter().take(max - cpu_budget));
        keys.sort_by(by_cpu_then_memory);
    }
    keys.into_iter().map(|k| k.pid).collect()
}

/// Keep one entry per device name, preferring the shortest mount point
/// (collapses APFS synthetic mounts that share a volume).
///
/// A volume with an EMPTY name is never collapsed. The name is a device
/// identity on macOS and Linux, but on Windows `sysinfo` fills it from
/// `GetVolumeInformationW` — the volume LABEL, which is routinely blank.
/// Two unlabelled volumes would key on `""`, merge into one row, and the
/// loser would silently stop being evaluated by the disk rule: a
/// monitoring library quietly ceasing to monitor a disk, with a
/// remaining row that looks perfectly healthy. Keying on identity is
/// only valid where there IS one
fn dedupe_disks_by_name(disks: Vec<DiskSnapshot>) -> Vec<DiskSnapshot> {
    let mut best: HashMap<String, DiskSnapshot> = HashMap::new();
    let mut unnamed = Vec::new();
    for disk in disks {
        if disk.name.is_empty() {
            unnamed.push(disk);
            continue;
        }
        match best.get(&disk.name) {
            Some(existing) if existing.mount_point.len() <= disk.mount_point.len() => {}
            _ => {
                best.insert(disk.name.clone(), disk);
            }
        }
    }
    let mut out: Vec<_> = best.into_values().chain(unnamed).collect();
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

/// One process table entry for group aggregation
#[derive(Debug, Clone, Copy)]
struct ProcNode {
    parent: Option<u32>,
    /// A service manager: its children are separate applications, not
    /// parts of it — see [`is_service_manager`]
    boundary: bool,
    /// Seconds since the epoch, 0 when unreadable — used to reject a
    /// recycled ppid, see [`is_plausible_parent`]
    start_time_secs: u64,
    cpu: f32,
    mem: u64,
    /// Physical footprint where the kernel let us read it
    footprint: Option<u64>,
    /// Bytes read/written since the previous process refresh; None when
    /// process disk IO collection is off
    io: Option<(u64, u64)>,
}

/// Aggregated tree totals before name materialization
#[derive(Debug, Clone, Copy)]
struct GroupTotals {
    root_pid: u32,
    process_count: u32,
    cpu: f32,
    mem: u64,
    /// Sum of the best figure available per member: the physical
    /// footprint where the kernel provided one, that member's resident
    /// size otherwise. Summing only the readable members would silently
    /// understate a group whose helpers we may not inspect, and the
    /// per-member fallback is the same one every footprint reader here
    /// uses
    footprint_sum: u64,
    /// Whether any member had a real footprint. Without one the sum is
    /// just resident memory again, which `mem` already reports — so the
    /// caller publishes `None` rather than a second copy of RSS
    any_footprint: bool,
    /// Summed bytes since the previous refresh (turned into rates by the
    /// caller, which knows the elapsed time)
    read_bytes: Option<u64>,
    written_bytes: Option<u64>,
}

/// Pid of init / launchd — the boundary that defines application roots
const INIT_PID: u32 = 1;

/// Whether `process` is a service manager whose children are applications
/// in their own right, the way init's are: on Linux, the per-user
/// `systemd --user`.
///
/// On macOS every app is a child of launchd, pid 1, so stopping the climb
/// at pid 1 gives one tree per application. On a systemd desktop it does
/// not: apps a session launches are children of `systemd --user`, which is
/// itself a child of pid 1, so the climb stopped one level too high and
/// the whole session became one application named `systemd` — measured on
/// Omarchy, 174 of 230 processes, every per-app figure and rule answering
/// for all of them at once. The user manager is `systemd` by name, as pid
/// 1 is; treating any `systemd` as a boundary covers both without a
/// second rule for init.
fn is_service_manager(process: &Process) -> bool {
    cfg!(target_os = "linux") && process.name() == "systemd"
}

/// Whether `parent` can really be `child`'s parent, i.e. whether the
/// recorded ppid still refers to the process that spawned it.
///
/// A parent cannot have started after its own child, so a later start
/// time is proof the pid was RECYCLED. Unix hides this problem by
/// reparenting orphans to init, which [`INIT_PID`] already terminates
/// the walk on; Windows leaves the dead parent's pid in place and hands
/// that number to an unrelated process, so without this check the walk
/// climbs into a stranger's tree and merges two applications into one
/// group — and `process_groups` feeds two live alert rules, so the
/// damage is a fabricated aggregate being evaluated, not just a wrong
/// row.
///
/// Deliberately conservative: only a start time known for BOTH sides and
/// strictly later on the parent rejects the link. Seconds are the
/// resolution every platform agrees on, so a pid reused inside the same
/// second as its successor's start still slips through — that is a much
/// smaller window than the process lifetimes this protects
fn is_plausible_parent(table: &HashMap<u32, ProcNode>, child: u32, parent: u32) -> bool {
    let (Some(child), Some(parent)) = (table.get(&child), table.get(&parent)) else {
        return false;
    };
    if child.start_time_secs == 0 || parent.start_time_secs == 0 {
        return true;
    }
    parent.start_time_secs <= child.start_time_secs
}

/// Resolve every process to the root of its tree (the ancestor whose
/// parent is init/launchd or a service manager, missing from the table, or
/// absent) and sum
/// CPU/memory per root. Returns at most `max` groups ranked by CPU
/// (memory, then pid, as tie-breaks).
fn aggregate_process_groups(table: &HashMap<u32, ProcNode>, max: usize) -> Vec<GroupTotals> {
    // Memoized root resolution: each pid's chain is walked once
    let mut roots: HashMap<u32, u32> = HashMap::with_capacity(table.len());
    let mut path = Vec::new();
    for &pid in table.keys() {
        let mut current = pid;
        let root = loop {
            if let Some(&known) = roots.get(&current) {
                break known;
            }
            path.push(current);
            match table.get(&current).and_then(|node| node.parent) {
                // `path.len()` guards against ppid cycles (should not
                // happen, but a corrupt table must not hang collection)
                Some(parent)
                    if parent != INIT_PID
                        && !table.get(&parent).is_some_and(|node| node.boundary)
                        && parent != current
                        && path.len() < 512
                        && is_plausible_parent(table, current, parent) =>
                {
                    current = parent;
                }
                _ => break current,
            }
        };
        for p in path.drain(..) {
            roots.insert(p, root);
        }
    }

    let mut totals: HashMap<u32, GroupTotals> = HashMap::new();
    for (pid, node) in table {
        let root_pid = roots[pid];
        let entry = totals.entry(root_pid).or_insert(GroupTotals {
            root_pid,
            process_count: 0,
            cpu: 0.0,
            mem: 0,
            footprint_sum: 0,
            any_footprint: false,
            read_bytes: None,
            written_bytes: None,
        });
        entry.process_count += 1;
        entry.cpu += node.cpu;
        entry.mem = entry.mem.saturating_add(node.mem);
        // Both parts unconditionally, so the total does not depend on the
        // order the table happens to iterate in
        entry.footprint_sum = entry
            .footprint_sum
            .saturating_add(node.footprint.unwrap_or(node.mem));
        entry.any_footprint |= node.footprint.is_some();
        if let Some((read, written)) = node.io {
            entry.read_bytes = Some(entry.read_bytes.unwrap_or(0).saturating_add(read));
            entry.written_bytes = Some(entry.written_bytes.unwrap_or(0).saturating_add(written));
        }
    }

    let mut groups: Vec<GroupTotals> = totals.into_values().collect();
    groups.sort_by(|a, b| {
        b.cpu
            .total_cmp(&a.cpu)
            .then_with(|| b.mem.cmp(&a.mem))
            .then_with(|| a.root_pid.cmp(&b.root_pid))
    });
    groups.truncate(max);
    groups
}

/// The application a process belongs to, when its executable name does
/// not say it. macOS only: a `.app` bundle is the one place on any of
/// the three platforms where the path to an executable names the
/// application, and `with_exe` is requested nowhere else.
#[cfg(target_os = "macos")]
fn process_display_name(process: &Process) -> Option<String> {
    app_bundle_name(process.exe()?, &process.name().to_string_lossy())
}

#[cfg(not(target_os = "macos"))]
fn process_display_name(_process: &Process) -> Option<String> {
    None
}

/// The bundle a macOS executable sits in, or `None` when it sits in
/// none or the bundle only repeats `name`.
///
/// This exists because the stock Electron binary is called `Electron`,
/// so every app that shipped without renaming it — CodeBuddy CN being
/// one — reports that single name to every kernel interface there is.
/// The bundle directory is what Finder and Activity Monitor show, and
/// deriving it is pure string work on a path already in hand.
///
/// NEAREST enclosing bundle, not the outermost, because Chromium nests
/// its helper bundles inside the browser's own
/// (`Google Chrome.app/Contents/Frameworks/.../Google Chrome Helper
/// (Renderer).app/Contents/MacOS/...`). Resolving those up to `Google
/// Chrome` would erase exactly the distinction the per-process template
/// is built on — helpers and the main process carry different bars. The
/// nearest bundle instead repeats the helper's own name, which reports
/// as `None`: a display name equal to `name` carries no information,
/// and returning it would make every caller's fallback a no-op it still
/// had to write.
///
/// Only a bundle's OWN executable qualifies — the path must be
/// `<bundle>/Contents/MacOS/<exe>`. Being merely *inside* a bundle is
/// not the same thing: Xcode ships an entire toolchain under
/// `Xcode.app/Contents/Developer/` (make, clang, ld, git, python3, …),
/// and matching any `.app` ancestor named every one of them "Xcode" —
/// a `make dev` in a terminal reported as Xcode while Xcode was not
/// running. The CLIs apps drop under `Contents/Resources/bin` (Docker's
/// `docker`) are the same case. Activity Monitor shows those by their
/// own names, and so does this. The nested-bundle rule above is
/// unaffected: a helper `.app` or `.appex` has a `Contents/MacOS` of
/// its own, and the search for the nearest bundle starts from there.
#[cfg(any(target_os = "macos", test))]
fn app_bundle_name(exe: &std::path::Path, name: &str) -> Option<String> {
    let mut dirs = exe
        .ancestors()
        .skip(1)
        .filter_map(|a| a.file_name()?.to_str());
    if dirs.next() != Some("MacOS") || dirs.next() != Some("Contents") {
        return None;
    }
    let bundle = dirs.find_map(|f| f.strip_suffix(".app"))?;
    (!bundle.is_empty() && bundle != name).then(|| bundle.to_string())
}

/// Physical footprint via `proc_pid_rusage`, through the `libproc`
/// crate for the same reason sysctls go through `sysctl`: the library
/// forbids unsafe code, so the FFI lives in the dependency.
///
/// Cheap enough to run unconditionally: the kernel maintains the
/// footprint as a ledger value on the task, and this call copies it out
/// in one round trip — measured ~0.5µs. It runs for the materialised
/// top-N and, when process groups are collected, once per process in the
/// full table — a few hundred microseconds on a busy machine, against
/// the ~20ms the process refresh already costs.
///
/// `RUSAGE_INFO_V0` on purpose: `ri_phys_footprint` has been there
/// since the flavor existed, and asking for the oldest layout keeps the
/// call working on every macOS this library reaches.
#[cfg(target_os = "macos")]
fn phys_footprint(pid: u32) -> Option<u64> {
    use libproc::pid_rusage::{RUsageInfoV0, pidrusage};

    // Errors are EPERM for other users' processes (and ESRCH for a pid
    // that exited mid-collect). None, not 0 — a zero footprint would
    // read as a measurement.
    //
    // The FIELD, deliberately not the `PIDRUsage::memory_used()` trait
    // method — that returns `ri_resident_size`, which is RSS, the very
    // number this field exists to not be.
    pidrusage::<RUsageInfoV0>(pid as i32)
        .ok()
        .map(|r| r.ri_phys_footprint)
}

/// The platform's answer to "how much memory is this process really
/// holding" — the quantity the memory rules measure, in bytes.
///
/// Resident size is the wrong basis everywhere, not just on macOS: it
/// counts shared framework pages the process is not really costing the
/// machine, and it cannot see pages that were compressed or paged out,
/// so a process under memory pressure reads as SHRINKING exactly while
/// it squeezes the machine hardest. Each platform's closest equivalent
/// of macOS's `phys_footprint`:
///
/// - macOS: `ri_phys_footprint` (anonymous + compressed, shared clean
///   pages excluded).
/// - Windows: `PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`, the private
///   commit charge — private bytes including those paged out. `sysinfo`
///   already reads it for every process (it surfaces the same number as
///   `virtual_memory`), so this costs nothing extra.
/// - Linux: `RssAnon + VmSwap` from `/proc/[pid]/status` — resident
///   anonymous pages plus the anonymous pages swapped out, which is
///   what zram/zswap compression moves a leak into. `smaps_rollup`'s
///   `Pss + SwapPss` is the more precise answer but walks every VMA in
///   the kernel, far too expensive to run over the full process table on
///   each refresh; this is one small read per process.
///
/// `None` means "no answer", never zero — a zero would read as a
/// measurement. Callers fall back to `memory_bytes` (see
/// `ProcessStats::footprint_avg_bytes`), so a platform that cannot
/// answer degrades to resident size rather than to nothing
fn process_footprint(process: &Process, pid: u32) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let _ = process;
        phys_footprint(pid)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = pid;
        // sysinfo stores PrivateUsage here; 0 is its "could not read"
        match process.virtual_memory() {
            0 => None,
            bytes => Some(bytes),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = process;
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        parse_proc_status_footprint(&text)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (process, pid);
        None
    }
}

/// Pull `RssAnon + VmSwap` out of `/proc/[pid]/status`, in bytes.
///
/// Kernel-reported values are in kB and the field is absent on kernels
/// before 4.5 (and for kernel threads), which is a `None` rather than a
/// zero. `VmSwap` missing while `RssAnon` is present just means nothing
/// is swapped out
///
/// Compiled in for the test on every platform so a change to the parser
/// is caught by the reference platform's `make check`, not by a Linux
/// user
#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_footprint(status: &str) -> Option<u64> {
    let field = |name: &str| -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_suffix("kB"))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(|kb| kb.saturating_mul(1024))
    };
    let anon = field("RssAnon:")?;
    Some(anon.saturating_add(field("VmSwap:").unwrap_or(0)))
}

/// Safe sysctl readers via the `sysctl` crate (the library forbids
/// unsafe code; the FFI lives inside that crate)
#[cfg(target_os = "macos")]
fn sysctl_u64(name: &str) -> Option<u64> {
    use sysctl::{Ctl, CtlValue, Sysctl};

    match Ctl::new(name).ok()?.value().ok()? {
        CtlValue::Int(v) => u64::try_from(v).ok(),
        CtlValue::S64(v) => u64::try_from(v).ok(),
        CtlValue::Long(v) => u64::try_from(v).ok(),
        CtlValue::Uint(v) => Some(u64::from(v)),
        CtlValue::U32(v) => Some(u64::from(v)),
        CtlValue::Ulong(v) => Some(v),
        CtlValue::U64(v) => Some(v),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    use sysctl::{Ctl, CtlValue, Sysctl};

    match Ctl::new(name).ok()?.value().ok()? {
        CtlValue::String(s) => Some(s),
        _ => None,
    }
}

/// Read the CPU performance-level topology (Apple Silicon P/E clusters)
/// once via public sysctls: `hw.nperflevels` + `hw.perflevelN.*`.
/// Returns (name, logical cores) with perflevel0 — the HIGHEST
/// performance level — first; empty on platforms with fewer than two
/// levels (Intel Macs, or any inconsistent reading)
#[cfg(target_os = "macos")]
fn detect_perf_levels() -> Vec<(String, u32)> {
    let Some(n) = sysctl_u64("hw.nperflevels") else {
        return Vec::new();
    };
    if n < 2 {
        return Vec::new();
    }
    let mut levels = Vec::with_capacity(n as usize);
    for i in 0..n {
        let Some(cores) =
            sysctl_u64(&format!("hw.perflevel{i}.logicalcpu")).and_then(|c| u32::try_from(c).ok())
        else {
            return Vec::new();
        };
        if cores == 0 {
            return Vec::new();
        }
        let name =
            sysctl_string(&format!("hw.perflevel{i}.name")).unwrap_or_else(|| format!("level{i}"));
        levels.push((name, cores));
    }
    levels
}

#[cfg(not(target_os = "macos"))]
fn detect_perf_levels() -> Vec<(String, u32)> {
    Vec::new()
}

/// Memory-pressure signals via public sysctls: the memory compressor's
/// footprint and the kernel's own pressure verdict. Pagein/pageout rates
/// would need Mach `host_statistics64` (unsafe FFI) and are deliberately
/// skipped — the compressor size and the kernel's level are the headline
/// signals
#[cfg(target_os = "macos")]
fn memory_pressure() -> (Option<u64>, Option<u32>) {
    (
        sysctl_u64("vm.compressor_bytes_used"),
        sysctl_u64("kern.memorystatus_vm_pressure_level").and_then(|v| u32::try_from(v).ok()),
    )
}

#[cfg(not(target_os = "macos"))]
fn memory_pressure() -> (Option<u64>, Option<u32>) {
    (None, None)
}

/// The compressor swapper's cumulative segment counters and its thrash
/// detector. These are the `_total` counters, not the
/// `vm.compressor.segment.*` sysctls, which look like counters but are
/// state gauges (observed decreasing) and cannot be diffed
#[cfg(target_os = "macos")]
fn swap_counters() -> Option<SwapCounters> {
    Some(SwapCounters {
        swapins: sysctl_u64("vm.compressor.swapper.swapins_total")?,
        swapouts: sysctl_u64("vm.compressor.swapper.swapouts_total")?,
        thrash_detected: sysctl_u64("vm.compressor_swapper_swapout_thrashing_detected")
            .unwrap_or(0),
    })
}

#[cfg(not(target_os = "macos"))]
fn swap_counters() -> Option<SwapCounters> {
    None
}

/// `kern.memorystatus_level`: the kernel's available-memory percentage,
/// the input its pressure verdict is computed from
#[cfg(target_os = "macos")]
fn kernel_available_percent() -> Option<u32> {
    sysctl_u64("kern.memorystatus_level")
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v <= 100)
}

#[cfg(not(target_os = "macos"))]
fn kernel_available_percent() -> Option<u32> {
    None
}

/// Split per-core usage into per-performance-level averages. `levels` is
/// highest-performance first (perflevel0), while core NUMBERING starts
/// with the LOWEST level — E-cores occupy the first indices on Apple
/// Silicon (verified empirically: a background-QoS load lands on
/// cpu0..E-count) — so each level reads from the tail backwards. Returns
/// None unless the topology exactly covers the core list
fn split_perf_levels(per_core: &[f32], levels: &[(String, u32)]) -> Option<Vec<PerfLevelSnapshot>> {
    if levels.len() < 2 {
        return None;
    }
    let total: usize = levels.iter().map(|(_, c)| *c as usize).sum();
    if total != per_core.len() || per_core.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(levels.len());
    let mut end = per_core.len();
    for (name, count) in levels {
        let start = end - *count as usize;
        let cores = &per_core[start..end];
        out.push(PerfLevelSnapshot {
            name: name.clone(),
            logical_cores: *count,
            usage_percent: cores.iter().sum::<f32>() / cores.len() as f32,
        });
        end = start;
    }
    Some(out)
}

impl Collector for LocalCollector {
    fn collect(&mut self) -> Result<SystemSnapshot, CollectError> {
        if self.system.is_none() {
            return Err(CollectError::Unsupported {
                what: "system metrics".into(),
            });
        }
        // CPU and memory refresh first (they cost microseconds): the fresh
        // global CPU usage then decides whether the process boost kicks in
        self.refresh_cpu();
        if let Some(system) = &mut self.system {
            system.refresh_memory();
        }

        let (logical_cores, global_cpu_usage) = self
            .system
            .as_ref()
            .map_or((0, 0.0), |s| (s.cpus().len() as u32, s.global_cpu_usage()));
        let boost = process_boost_active(
            self.config.process_boost_cpu_cores,
            global_cpu_usage,
            logical_cores,
        );
        let processes_due = self.config.collect_processes
            && (boost
                || self
                    .last_process_refresh
                    .is_none_or(|t| t.elapsed() >= self.config.process_refresh_interval));
        let process_elapsed = self.refresh_process_table(processes_due);

        let disks = self.collect_disks();
        let networks = self.collect_networks();
        let drives = self.collect_drives();
        let io_totals = io_totals_from(disks.as_deref(), networks.as_deref(), drives.as_deref());

        Ok(SystemSnapshot {
            timestamp: Timestamp::now(),
            host: self.collect_host(),
            cpu: self.collect_cpu(),
            memory: self.collect_memory(),
            disks,
            networks,
            processes: self.collect_processes(processes_due, process_elapsed),
            process_groups: self.collect_process_groups(processes_due, process_elapsed),
            total_processes: self.collect_total_processes(),
            battery: self.collect_battery(),
            gpus: self.collect_gpus(),
            drives,
            load: self.collect_load(),
            temperatures: self.collect_temperatures(),
            io_totals,
            capabilities: crate::snapshot::Capabilities::current(),
            extras: HashMap::new(),
        })
    }

    fn config(&self) -> &CollectorConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn key(pid: u32, cpu: f32, mem: u64) -> ProcKey {
        ProcKey { pid, cpu, mem }
    }

    fn node(parent: Option<u32>, cpu: f32, mem: u64) -> ProcNode {
        ProcNode {
            parent,
            boundary: false,
            // 0 = unknown, which never rejects a parent link — the
            // grouping tests are about topology, not pid reuse
            start_time_secs: 0,
            cpu,
            mem,
            footprint: None,
            io: None,
        }
    }

    fn node_started_at(parent: Option<u32>, start_time_secs: u64) -> ProcNode {
        ProcNode {
            start_time_secs,
            ..node(parent, 0.0, 0)
        }
    }

    fn node_with_footprint(
        parent: Option<u32>,
        cpu: f32,
        mem: u64,
        footprint: Option<u64>,
    ) -> ProcNode {
        ProcNode {
            footprint,
            ..node(parent, cpu, mem)
        }
    }

    /// The footprint contract on macOS: our own process is always
    /// readable and always has a real footprint, and failure is `None`,
    /// never zero — a zero would read as a measurement.
    #[cfg(target_os = "macos")]
    #[test]
    fn phys_footprint_reads_own_process_and_fails_to_none() {
        let own = phys_footprint(std::process::id());
        assert!(
            own.is_some_and(|b| b > 1024 * 1024),
            "own footprint should be at least a megabyte, got {own:?}"
        );
        // Pid 0 is kernel_task; an unprivileged test cannot inspect it.
        // Root CI would see Some here, so only assert it is never zero.
        assert_ne!(phys_footprint(0), Some(0));

        // Cross-check the V0 layout against V4: the same kernel ledger
        // value read through two struct layouts. Divergence would mean
        // the flavor constant and the struct no longer line up — the
        // kind of silent offset bug a bindgen bump could introduce.
        use libproc::pid_rusage::{RUsageInfoV4, pidrusage};
        let v4 = pidrusage::<RUsageInfoV4>(std::process::id() as i32)
            .expect("own rusage v4")
            .ri_phys_footprint;
        let v0 = own.unwrap();
        let drift = v0.abs_diff(v4);
        assert!(
            drift < 8 * 1024 * 1024,
            "V0 ({v0}) and V4 ({v4}) footprints disagree by {drift} bytes"
        );
    }

    #[test]
    fn groups_aggregate_whole_trees_to_launchd_children() {
        // launchd(1) → app(10) → helper(11) → grandchild(12)
        //           → other(20)
        // kernel-ish orphan(30) with a parent outside the table
        let table = HashMap::from([
            (1, node(None, 0.0, 10)),
            (10, node(Some(1), 1.0, 100)),
            (11, node(Some(10), 20.0, 200)),
            (12, node(Some(11), 30.0, 400)),
            (20, node(Some(1), 5.0, 50)),
            (30, node(Some(999), 2.0, 25)),
        ]);

        let groups = aggregate_process_groups(&table, 50);
        let by_root: HashMap<u32, GroupTotals> = groups.iter().map(|g| (g.root_pid, *g)).collect();

        // The app tree sums root + every descendant
        let app = &by_root[&10];
        assert_eq!(app.process_count, 3);
        assert!((app.cpu - 51.0).abs() < 1e-6);
        assert_eq!(app.mem, 700);
        // Single-process trees are their own group
        assert_eq!(by_root[&20].process_count, 1);
        assert_eq!(by_root[&30].process_count, 1);
        assert_eq!(by_root[&1].process_count, 1);
        // Ranked by CPU: the app tree first
        assert_eq!(groups[0].root_pid, 10);
    }

    #[test]
    fn a_service_manager_bounds_trees_like_init() {
        // init(1) → systemd --user(889) → foot(900) → zsh(901) → cargo(902)
        //                               → firefox(910) → content(911)
        // Without the boundary this was one tree rooted at 889
        let manager = ProcNode {
            boundary: true,
            ..node(Some(1), 0.1, 10)
        };
        let table = HashMap::from([
            (1, node(None, 0.0, 10)),
            (889, manager),
            (900, node(Some(889), 1.0, 100)),
            (901, node(Some(900), 1.0, 100)),
            (902, node(Some(901), 50.0, 400)),
            (910, node(Some(889), 5.0, 300)),
            (911, node(Some(910), 5.0, 300)),
        ]);
        let groups = aggregate_process_groups(&table, 50);
        let by_root: HashMap<u32, GroupTotals> = groups.iter().map(|g| (g.root_pid, *g)).collect();

        // Each app launched by the manager is its own tree
        assert_eq!(
            by_root[&900].process_count, 3,
            "a terminal owns its shell and build"
        );
        assert_eq!(by_root[&910].process_count, 2);
        // The manager is left holding only itself
        assert_eq!(by_root[&889].process_count, 1);
        assert_eq!(by_root[&889].mem, 10);
    }

    /// Threads are not processes: on Linux sysinfo lists every thread as a
    /// process unless told otherwise, and each carried its owner's RSS
    #[cfg(target_os = "linux")]
    #[test]
    fn threads_are_not_listed_as_processes() {
        let (stop, parked) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::Builder::new()
            .name("zstats-probe".into())
            .spawn(move || {
                let _ = parked.recv();
            })
            .expect("spawn");
        let own = std::process::id();
        let tids: Vec<u32> = std::fs::read_dir("/proc/self/task")
            .expect("our own tasks are readable")
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter(|tid| *tid != own)
            .collect();
        assert!(!tids.is_empty(), "the probe thread is a task");

        let mut collector = LocalCollector::new(CollectorConfig {
            max_processes: usize::MAX,
            ..Default::default()
        });
        let snapshot = collector.collect().expect("collect");
        let processes = snapshot.processes.expect("processes on");
        let pids: std::collections::HashSet<u32> = processes.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&own));
        for tid in &tids {
            assert!(!pids.contains(tid), "thread {tid} listed as a process");
        }
        assert!(processes.iter().all(|p| p.name != "zstats-probe"));
        let _ = stop.send(());
        worker.join().expect("join");
    }

    #[test]
    fn groups_cap_at_max_and_survive_cycles() {
        // A ppid cycle (40 ↔ 41) must not hang; extra trees beyond `max`
        // are dropped lowest-CPU-first
        let table = HashMap::from([
            (10, node(Some(1), 30.0, 0)),
            (20, node(Some(1), 20.0, 0)),
            (30, node(Some(1), 10.0, 0)),
            (40, node(Some(41), 1.0, 0)),
            (41, node(Some(40), 1.0, 0)),
        ]);

        let groups = aggregate_process_groups(&table, 2);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].root_pid, 10);
        assert_eq!(groups[1].root_pid, 20);
    }

    #[test]
    fn perf_levels_read_from_the_tail_backwards() {
        // 8P + 4E on 12 cores: numbering is E-first, so Efficiency reads
        // cpu0-3 and Performance reads cpu4-11
        let levels = vec![
            ("Performance".to_string(), 8),
            ("Efficiency".to_string(), 4),
        ];
        let mut per_core = vec![100.0f32; 4]; // E cores pegged
        per_core.extend(vec![10.0f32; 8]); // P cores light

        let split = split_perf_levels(&per_core, &levels).expect("split");
        assert_eq!(split[0].name, "Performance");
        assert_eq!(split[0].logical_cores, 8);
        assert!((split[0].usage_percent - 10.0).abs() < 1e-4);
        assert_eq!(split[1].name, "Efficiency");
        assert_eq!(split[1].logical_cores, 4);
        assert!((split[1].usage_percent - 100.0).abs() < 1e-4);
    }

    #[test]
    fn perf_levels_require_exact_topology_match() {
        let levels = vec![
            ("Performance".to_string(), 8),
            ("Efficiency".to_string(), 4),
        ];
        // Core count mismatch: stay honest and report nothing
        assert!(split_perf_levels(&[0.0; 10], &levels).is_none());
        // Fewer than two levels: not a heterogeneous CPU
        assert!(split_perf_levels(&[0.0; 8], &[("all".to_string(), 8)]).is_none());
        assert!(split_perf_levels(&[], &[]).is_none());
    }

    #[test]
    fn reparented_orphan_becomes_its_own_root() {
        // A helper whose parent died gets reparented to launchd: it must
        // not merge into an unrelated tree
        let table = HashMap::from([(10, node(Some(1), 5.0, 0)), (50, node(Some(1), 3.0, 0))]);
        let groups = aggregate_process_groups(&table, 50);
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn plausible_celsius_filters_garbage() {
        assert!(is_plausible_celsius(42.0));
        assert!(is_plausible_celsius(0.0));
        assert!(is_plausible_celsius(99.5));
        assert!(!is_plausible_celsius(f32::NAN));
        assert!(!is_plausible_celsius(f32::INFINITY));
        assert!(!is_plausible_celsius(-9201.0));
        assert!(!is_plausible_celsius(200.0));
        assert!(!is_plausible_celsius(-50.0));
    }

    #[test]
    fn boost_uses_core_units_not_raw_percent() {
        // 1.0 core busy: 25% overall on 4 cores, ~1.56% on 64 cores
        assert!(process_boost_active(Some(1.0), 25.0, 4));
        assert!(process_boost_active(Some(1.0), 100.0 / 64.0, 64)); // exactly 1 core
        assert!(!process_boost_active(Some(1.0), 10.0, 4));
        // 15% overall is only ~0.6 cores on 4U, but ~9.6 cores on 64U
        assert!(!process_boost_active(Some(1.0), 15.0, 4));
        assert!(process_boost_active(Some(1.0), 15.0, 64));
        assert!(process_boost_active(Some(2.0), 50.0, 4));
        assert!(!process_boost_active(Some(2.0), 40.0, 4));
        // None is the auto bar: 30% of the machine, whatever its size —
        // the same share of headroom on 4 cores as on 64.
        assert!(process_boost_active(None, 31.0, 12));
        assert!(!process_boost_active(None, 29.0, 12));
        assert!(!process_boost_active(None, 29.0, 4));
        assert!(!process_boost_active(None, 29.0, 64));
        assert!(process_boost_active(None, 31.0, 64));
        assert!(!process_boost_active(None, 100.0, 0));
        assert!(!process_boost_active(Some(1.0), 100.0, 0));
        assert!(!process_boost_active(Some(0.0), 100.0, 8));
    }

    #[test]
    fn memory_hogs_survive_cpu_heavy_selection() {
        // 10 CPU-active processes + 1 idle memory hog, budget 4
        let mut keys: Vec<_> = (0..10).map(|i| key(i, 10.0 + i as f32, 100)).collect();
        keys.push(key(99, 0.0, 1_000_000));

        let selected = select_top_pids(keys, 4);
        assert_eq!(selected.len(), 4);
        assert!(
            selected.contains(&99),
            "idle memory hog must survive selection"
        );
        // Result stays CPU-sorted: first selected has highest cpu among kept
        // (we only have pids; re-derive via known inputs)
        assert_eq!(selected[0], 9); // cpu 19.0
    }

    #[test]
    fn under_budget_keeps_all_sorted_by_cpu() {
        let keys = vec![key(1, 1.0, 10), key(2, 5.0, 10), key(3, 3.0, 10)];
        let selected = select_top_pids(keys, 50);
        assert_eq!(selected, vec![2, 3, 1]);
    }

    #[test]
    fn dedupe_keeps_shortest_mount() {
        let disks = vec![
            DiskSnapshot {
                name: "disk0".into(),
                mount_point: "/System/Volumes/Data".into(),
                file_system: "apfs".into(),
                kind: "SSD".into(),
                is_removable: false,
                total_bytes: 100,
                available_bytes: 40,
                used_percent: 60.0,
                read_bytes_per_sec: Some(1),
                write_bytes_per_sec: Some(2),
            },
            DiskSnapshot {
                name: "disk0".into(),
                mount_point: "/".into(),
                file_system: "apfs".into(),
                kind: "SSD".into(),
                is_removable: false,
                total_bytes: 100,
                available_bytes: 40,
                used_percent: 60.0,
                read_bytes_per_sec: Some(3),
                write_bytes_per_sec: Some(4),
            },
            DiskSnapshot {
                name: "disk1".into(),
                mount_point: "/Volumes/X".into(),
                file_system: "exfat".into(),
                kind: "HDD".into(),
                is_removable: true,
                total_bytes: 50,
                available_bytes: 10,
                used_percent: 80.0,
                read_bytes_per_sec: None,
                write_bytes_per_sec: None,
            },
        ];
        let out = dedupe_disks_by_name(disks);
        assert_eq!(out.len(), 2);
        let d0 = out.iter().find(|d| d.name == "disk0").unwrap();
        assert_eq!(d0.mount_point, "/");
        assert_eq!(d0.read_bytes_per_sec, Some(3));
        assert!(out.iter().any(|d| d.name == "disk1"));
    }

    #[test]
    fn only_a_volume_missing_from_a_known_mount_set_counts_as_new() {
        let counters = DiskCounters {
            total_read_bytes: 0,
            total_written_bytes: 0,
        };
        let known: HashMap<String, DiskCounters> =
            HashMap::from([("disk0:/".to_string(), counters)]);

        assert!(is_new_mount("disk1:/Volumes/X", &known));
        assert!(!is_new_mount("disk0:/", &known));
        // A device already known under another mount point is still new here:
        // the second mount is a separate entry with its own capacity
        assert!(is_new_mount("disk0:/System/Volumes/Data", &known));
        // Before the first refresh there is no set to compare against, and the
        // constructor's enumeration already carried capacity
        assert!(!is_new_mount("disk0:/", &HashMap::new()));
    }

    #[test]
    fn a_parent_that_started_after_its_child_is_a_recycled_pid() {
        // pid 200 died; the number was handed to a process that started
        // later than the child still pointing at it. Without the check
        // the walk climbs into 200's tree and reports one merged app
        let table = HashMap::from([
            (200u32, node_started_at(None, 5_000)),
            (201u32, node_started_at(Some(200), 5_001)),
            // Stale ppid: this one predates its alleged parent
            (300u32, node_started_at(Some(200), 1_000)),
            (301u32, node_started_at(Some(300), 1_001)),
        ]);
        let groups = aggregate_process_groups(&table, 10);
        let mut roots: Vec<u32> = groups.iter().map(|g| g.root_pid).collect();
        roots.sort_unstable();
        assert_eq!(roots, vec![200, 300], "two apps, not one");
        let counts: HashMap<u32, u32> = groups
            .iter()
            .map(|g| (g.root_pid, g.process_count))
            .collect();
        assert_eq!(counts[&200], 2);
        assert_eq!(counts[&300], 2);

        // An unknown start time on either side must not break grouping
        let table = HashMap::from([
            (200u32, node_started_at(None, 0)),
            (201u32, node_started_at(Some(200), 5_001)),
        ]);
        let groups = aggregate_process_groups(&table, 10);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].process_count, 2);
    }

    #[test]
    fn a_group_sums_member_footprints_and_falls_back_per_member() {
        // Root is pid 10 (a launchd child); INIT_PID itself is the
        // boundary, never a group
        let table = HashMap::from([
            (10u32, node_with_footprint(None, 0.0, 100, Some(500))),
            // Unreadable footprint: this member contributes its resident
            // size rather than nothing, so the total is never partial
            (11u32, node_with_footprint(Some(10), 0.0, 200, None)),
            (12u32, node_with_footprint(Some(10), 0.0, 300, Some(900))),
        ]);
        let groups = aggregate_process_groups(&table, 10);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].mem, 600);
        assert!(groups[0].any_footprint);
        assert_eq!(groups[0].footprint_sum, 500 + 200 + 900);

        // No member had one (every platform but macOS): the caller
        // publishes None rather than a second copy of the resident sum
        let table = HashMap::from([
            (10u32, node(None, 0.0, 100)),
            (11u32, node(Some(10), 0.0, 200)),
        ]);
        let groups = aggregate_process_groups(&table, 10);
        assert!(!groups[0].any_footprint);
        assert_eq!(groups[0].mem, 300);
    }

    #[test]
    fn a_bundle_names_the_app_its_executable_does_not() {
        // The case this exists for: the stock Electron binary name is
        // shared by every app that shipped without renaming it
        assert_eq!(
            app_bundle_name(
                Path::new("/Applications/CodeBuddy CN.app/Contents/MacOS/Electron"),
                "Electron"
            )
            .as_deref(),
            Some("CodeBuddy CN")
        );
        // Measured on a live machine: binaries that name a component
        // rather than the product
        assert_eq!(
            app_bundle_name(
                Path::new(
                    "/Applications/Shadowrocket.app/Contents/PlugIns/\
                     MacPacketTunnel.appex/Contents/MacOS/MacPacketTunnel"
                ),
                "MacPacketTunnel"
            )
            .as_deref(),
            Some("Shadowrocket")
        );
    }

    #[test]
    fn a_bundle_that_only_repeats_the_executable_name_is_not_a_display_name() {
        // Reported as None rather than as a copy, so a caller's
        // `display_name.unwrap_or(name)` never renders the same string
        // twice over and the field means "there is something to add"
        assert_eq!(
            app_bundle_name(
                Path::new("/Applications/Cursor.app/Contents/MacOS/Cursor"),
                "Cursor"
            ),
            None
        );
        // Not in a bundle at all — every Linux and Windows path, and
        // most macOS daemons
        assert_eq!(
            app_bundle_name(Path::new("/usr/sbin/mDNSResponder"), "mDNSResponder"),
            None
        );
        assert_eq!(app_bundle_name(Path::new("/opt/foo/bin/foo"), "foo"), None);
    }

    /// Inside a bundle is not the bundle's executable. Measured on a
    /// live machine: `/usr/bin/make` is a shim onto Xcode's toolchain,
    /// so a `make dev` in a terminal wore the name "Xcode" — and every
    /// clang and ld of the link stage would have too.
    #[test]
    fn a_tool_shipped_inside_a_bundle_is_not_the_app() {
        assert_eq!(
            app_bundle_name(
                Path::new("/Applications/Xcode.app/Contents/Developer/usr/bin/make"),
                "make"
            ),
            None
        );
        assert_eq!(
            app_bundle_name(
                Path::new(
                    "/Applications/Xcode.app/Contents/Developer/Toolchains/\
                     XcodeDefault.xctoolchain/usr/bin/clang"
                ),
                "clang"
            ),
            None
        );
        // An app's bundled CLI, same shape
        assert_eq!(
            app_bundle_name(
                Path::new("/Applications/Docker.app/Contents/Resources/bin/docker"),
                "docker"
            ),
            None
        );
        // The bundle's own executable still resolves — the rule is the
        // `Contents/MacOS` parent, not the depth
        assert_eq!(
            app_bundle_name(
                Path::new("/Applications/Xcode.app/Contents/MacOS/Xcode"),
                "Xcode"
            ),
            None,
            "repeats the name, so adds nothing"
        );
        assert_eq!(
            app_bundle_name(
                Path::new("/Applications/Docker.app/Contents/MacOS/com.docker.backend"),
                "com.docker.backend"
            )
            .as_deref(),
            Some("Docker")
        );
    }

    #[test]
    fn a_nested_helper_bundle_resolves_to_itself_not_to_the_browser() {
        // Chromium nests helper bundles inside the browser's own. The
        // per-process template gives helpers and the main process
        // different bars on purpose, so resolving a renderer up to
        // "Google Chrome" would erase the distinction the rules run on —
        // the NEAREST bundle wins, and here it repeats the helper's own
        // name, i.e. adds nothing
        assert_eq!(
            app_bundle_name(
                Path::new(
                    "/Applications/Google Chrome.app/Contents/Frameworks/\
                     Google Chrome Framework.framework/Versions/141.0.0.0/Helpers/\
                     Google Chrome Helper (Renderer).app/Contents/MacOS/\
                     Google Chrome Helper (Renderer)"
                ),
                "Google Chrome Helper (Renderer)"
            ),
            None
        );
    }

    #[test]
    fn proc_status_footprint_is_anonymous_resident_plus_swap() {
        let status = "Name:\tcargo\nVmSize:\t 2445508 kB\nRssAnon:\t  102400 kB\n\
                      RssFile:\t   51200 kB\nVmSwap:\t    2048 kB\n";
        assert_eq!(
            parse_proc_status_footprint(status),
            Some((102_400 + 2_048) * 1024)
        );

        // Nothing swapped out is not the same as nothing readable
        let status = "RssAnon:\t  102400 kB\n";
        assert_eq!(parse_proc_status_footprint(status), Some(102_400 * 1024));

        // Kernel threads and pre-4.5 kernels have no RssAnon at all: no
        // answer, rather than an answer of zero
        assert_eq!(parse_proc_status_footprint("VmSwap:\t 2048 kB\n"), None);
        assert_eq!(parse_proc_status_footprint(""), None);
    }

    #[test]
    fn ratio_percent_handles_zero_total() {
        assert!((ratio_percent(50, 100) - 50.0).abs() < f32::EPSILON);
        assert_eq!(ratio_percent(1, 0), 0.0);
        assert_eq!(ratio_percent(0, 0), 0.0);
    }

    fn cputime(cpu_time_ms: u64, start_time_secs: u64) -> CpuTimeBaseline {
        CpuTimeBaseline {
            cpu_time_ms,
            start_time_secs,
        }
    }

    /// The regression this whole derivation exists for: sysinfo keeps a
    /// process's last computed cpu_usage when its time counter stops
    /// moving, so a fully idle process wore its last busy window's
    /// percentage indefinitely (observed: "14%" for 16 hours on an
    /// unmoving counter). A counter diff cannot go stale.
    #[test]
    fn an_idle_process_reads_zero_not_its_last_busy_window() {
        let prev = cputime(28_140, 100);
        let current = cputime(28_140, 100);
        assert_eq!(
            percent_between(&prev, &current, Duration::from_secs(15)),
            0.0
        );
    }

    #[test]
    fn percent_is_time_delta_over_wall_clock() {
        // 3 busy seconds inside a 15-second window is 20% of one core.
        let rate = percent_between(
            &cputime(10_000, 100),
            &cputime(13_000, 100),
            Duration::from_secs(15),
        );
        assert!((rate - 20.0).abs() < 0.01, "got {rate}");
        // Threads sum: 30s of CPU in a 15s window is 200%, unclamped.
        let multi = percent_between(
            &cputime(0, 100),
            &cputime(30_000, 100),
            Duration::from_secs(15),
        );
        assert!((multi - 200.0).abs() < 0.01, "got {multi}");
    }

    #[test]
    fn a_recycled_pid_starts_from_zero_not_from_the_dead_ones_baseline() {
        // Same pid, later start time: another program. Its first window
        // must not be diffed against the dead process's counter — that
        // would report either a wild spike or (backwards) nothing sane.
        let dead = cputime(500_000, 100);
        let reborn = cputime(2_000, 900);
        assert_eq!(
            percent_between(&dead, &reborn, Duration::from_secs(15)),
            0.0
        );
        // A backwards counter alone is the same verdict even if the
        // start times happen to collide.
        let backwards = cputime(400, 100);
        assert_eq!(
            percent_between(&dead, &backwards, Duration::from_secs(15)),
            0.0
        );
    }

    #[test]
    fn a_sub_millisecond_window_makes_no_claim() {
        let rate = percent_between(
            &cputime(0, 100),
            &cputime(50, 100),
            Duration::from_micros(200),
        );
        assert_eq!(rate, 0.0, "no meaningful rate fits in 200µs");
    }

    #[test]
    fn io_totals_sums_known_rates() {
        let disks = [
            DiskSnapshot {
                name: "a".into(),
                mount_point: "/".into(),
                file_system: "apfs".into(),
                kind: "SSD".into(),
                is_removable: false,
                total_bytes: 1,
                available_bytes: 0,
                used_percent: 100.0,
                read_bytes_per_sec: Some(10),
                write_bytes_per_sec: Some(20),
            },
            DiskSnapshot {
                name: "b".into(),
                mount_point: "/data".into(),
                file_system: "apfs".into(),
                kind: "SSD".into(),
                is_removable: false,
                total_bytes: 1,
                available_bytes: 0,
                used_percent: 100.0,
                read_bytes_per_sec: Some(5),
                write_bytes_per_sec: None,
            },
        ];
        let nets = [
            NetworkSnapshot {
                interface: "en0".into(),
                is_loopback: false,
                received_bytes_per_sec: 100,
                transmitted_bytes_per_sec: 50,
                received_packets_per_sec: None,
                transmitted_packets_per_sec: None,
                received_errors_per_sec: None,
                transmitted_errors_per_sec: None,
            },
            NetworkSnapshot {
                interface: "lo0".into(),
                is_loopback: true,
                // A build cache talking to itself over 127.0.0.1: the
                // spike that used to become the "network" total
                received_bytes_per_sec: 5_000_000_000,
                transmitted_bytes_per_sec: 5_000_000_000,
                received_packets_per_sec: None,
                transmitted_packets_per_sec: None,
                received_errors_per_sec: None,
                transmitted_errors_per_sec: None,
            },
        ];
        let drives = [
            drive_snapshot(
                Some(&counters("disk0", 1_000, 500, 1 << 20, 1 << 19, 0, 0)),
                &counters("disk0", 1_100, 540, 2 << 20, 1 << 20, 0, 0),
                Some(Duration::from_secs(2)),
            ),
            // No baseline yet: contributes nothing, but does not veto
            drive_snapshot(None, &counters("disk4", 5, 5, 0, 0, 0, 0), None),
        ];
        let totals = io_totals_from(Some(&disks), Some(&nets), Some(&drives));
        assert_eq!(totals.disk_read_bytes_per_sec, Some(15));
        assert_eq!(totals.disk_write_bytes_per_sec, Some(20));
        // Loopback is not network throughput: only en0 counts
        assert_eq!(totals.network_received_bytes_per_sec, Some(100));
        assert_eq!(totals.network_transmitted_bytes_per_sec, Some(50));
        // A list holding nothing but loopback is still a collected list:
        // the total is a real zero, not "not collected"
        let only_loopback = io_totals_from(None, Some(&nets[1..]), None);
        assert_eq!(only_loopback.network_received_bytes_per_sec, Some(0));
        assert_eq!(only_loopback.network_transmitted_bytes_per_sec, Some(0));
        assert_eq!(totals.disk_read_ops_per_sec, Some(50));
        assert_eq!(totals.disk_write_ops_per_sec, Some(20));
        let none = io_totals_from(None, None, None);
        assert!(none.disk_read_bytes_per_sec.is_none());
        assert!(none.disk_read_ops_per_sec.is_none());
    }

    #[test]
    fn loopback_is_told_by_address_not_by_name() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let link_local: IpAddr = "fe80::1".parse().unwrap();

        // macOS lo0 as sysinfo reports it
        assert!(has_loopback_address([
            link_local,
            v4(127, 0, 0, 1),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]));
        // Anywhere in 127.0.0.0/8, or ::1 alone
        assert!(has_loopback_address([v4(127, 0, 0, 53)]));
        assert!(has_loopback_address([IpAddr::V6(Ipv6Addr::LOCALHOST)]));
        // A real interface, a tunnel, and one with only its link-local
        assert!(!has_loopback_address([v4(172, 20, 10, 12), link_local]));
        assert!(!has_loopback_address([v4(198, 18, 0, 1)]));
        assert!(!has_loopback_address([link_local]));
        // No addresses reported: not loopback
        assert!(!has_loopback_address([]));
    }

    fn counters(
        name: &str,
        read_ops: u64,
        write_ops: u64,
        read_bytes: u64,
        write_bytes: u64,
        read_time_ns: u64,
        write_time_ns: u64,
    ) -> DriveCounters {
        DriveCounters {
            name: name.into(),
            model: Some("Test SSD".into()),
            size_bytes: Some(1 << 40),
            is_removable: false,
            read_ops,
            write_ops,
            read_bytes,
            write_bytes,
            read_time_ns,
            write_time_ns,
            read_errors: 0,
            write_errors: 2,
        }
    }

    #[test]
    fn switching_the_gpu_channel_drops_the_cached_sample() {
        let mut collector = LocalCollector::new(CollectorConfig {
            collect_processes: false,
            ..Default::default()
        });
        collector.last_gpu_refresh = Some(Instant::now());
        collector.cached_gpus = Some(Vec::new());

        // Already on: callers pass their visibility flag every tick, so a
        // repeat must not cost anything
        collector.set_collect_gpu(true);
        assert!(collector.cached_gpus.is_some());

        collector.set_collect_gpu(false);
        assert!(!collector.config().collect_gpu);
        assert!(collector.cached_gpus.is_none());

        collector.set_collect_gpu(true);
        assert!(collector.config().collect_gpu);
        assert!(
            collector.last_gpu_refresh.is_none(),
            "the next collect reads at once"
        );
    }

    #[test]
    fn switching_the_drive_channel_drops_its_baselines_and_a_repeat_keeps_them() {
        let mut collector = LocalCollector::new(CollectorConfig {
            collect_processes: false,
            ..Default::default()
        });
        let baseline = counters("disk0", 10, 10, 10, 10, 10, 10);
        collector
            .last_drive_counters
            .insert("disk0".into(), baseline.clone());
        collector.last_drive_refresh = Some(Instant::now());
        collector.cached_drives = Some(vec![drive_snapshot(None, &baseline, None)]);

        collector.set_collect_drives(true);
        assert!(collector.last_drive_counters.contains_key("disk0"));
        assert!(collector.cached_drives.is_some());

        collector.set_collect_drives(false);
        assert!(!collector.config().collect_drives);
        assert!(collector.cached_drives.is_none());

        // Back on: a rate against counters from before the switch would
        // be an average over the whole time the channel was off
        collector.set_collect_drives(true);
        assert!(collector.config().collect_drives);
        assert!(collector.last_drive_refresh.is_none());
        assert!(collector.last_drive_counters.is_empty());
    }

    #[test]
    fn a_drive_without_a_baseline_claims_no_rates() {
        let snap = drive_snapshot(None, &counters("disk0", 10, 10, 10, 10, 10, 10), None);
        assert_eq!(snap.name, "disk0");
        assert_eq!(snap.model.as_deref(), Some("Test SSD"));
        assert!(snap.read_ops_per_sec.is_none());
        assert!(snap.write_bytes_per_sec.is_none());
        assert!(snap.read_latency_ms.is_none());
        assert!(snap.queue_depth.is_none());
        // Cumulative figures ride along regardless
        assert_eq!(snap.write_errors, 2);
        // A baseline with a zero-length window is the same as none
        let same = counters("disk0", 10, 10, 10, 10, 10, 10);
        assert!(
            drive_snapshot(Some(&same), &same, Some(Duration::ZERO))
                .read_ops_per_sec
                .is_none()
        );
    }

    #[test]
    fn drive_rates_latency_and_queue_depth_diff_the_counters() {
        // 2s window: 200 reads taking 1ms each, 100 writes taking 4ms
        // each. Busy time 0.6s over 2s = 0.3 operations in flight
        let prev = counters("disk0", 1_000, 500, 0, 0, 5_000_000_000, 1_000_000_000);
        let cur = counters(
            "disk0",
            1_200,
            600,
            4 << 20,
            2 << 20,
            5_000_000_000 + 200 * 1_000_000,
            1_000_000_000 + 100 * 4_000_000,
        );
        let snap = drive_snapshot(Some(&prev), &cur, Some(Duration::from_secs(2)));
        assert_eq!(snap.read_ops_per_sec, Some(100));
        assert_eq!(snap.write_ops_per_sec, Some(50));
        assert_eq!(snap.read_bytes_per_sec, Some(2 << 20));
        assert_eq!(snap.write_bytes_per_sec, Some(1 << 20));
        assert_eq!(snap.read_latency_ms, Some(1.0));
        assert_eq!(snap.write_latency_ms, Some(4.0));
        assert!((snap.queue_depth.unwrap() - 0.3).abs() < 1e-6);
    }

    #[test]
    fn a_window_with_no_operations_has_no_latency() {
        let prev = counters("disk0", 1_000, 500, 0, 0, 5_000, 1_000);
        let cur = counters("disk0", 1_000, 600, 0, 0, 5_000, 2_000);
        let snap = drive_snapshot(Some(&prev), &cur, Some(Duration::from_secs(1)));
        assert_eq!(snap.read_ops_per_sec, Some(0));
        assert!(snap.read_latency_ms.is_none(), "no reads: no average");
        assert!(snap.write_latency_ms.is_some());
    }

    #[test]
    fn a_reattached_drive_makes_no_claim_against_its_old_life() {
        // Every counter smaller than the baseline: this is not the same
        // drive's history any more
        let prev = counters("disk4", 1_000, 500, 1 << 30, 1 << 30, 9_000, 9_000);
        let cur = counters("disk4", 10, 5, 100, 100, 50, 50);
        let snap = drive_snapshot(Some(&prev), &cur, Some(Duration::from_secs(1)));
        assert_eq!(snap.read_ops_per_sec, Some(0), "rate helper's wrap rule");
        assert!(snap.read_latency_ms.is_none());
        assert!(snap.write_latency_ms.is_none());
        assert!(snap.queue_depth.is_none());
    }

    #[test]
    fn swap_rates_are_segments_per_second_and_thrash_is_an_advance() {
        let prev = SwapCounters {
            swapins: 1_000,
            swapouts: 2_000,
            thrash_detected: 3,
        };
        let cur = SwapCounters {
            swapins: 1_100,
            swapouts: 2_400,
            thrash_detected: 3,
        };
        assert_eq!(
            swap_rates(prev, cur, Duration::from_secs(2)),
            (Some(50), Some(200), Some(false))
        );
        let thrashed = SwapCounters {
            thrash_detected: 4,
            ..cur
        };
        assert_eq!(
            swap_rates(prev, thrashed, Duration::from_secs(2)).2,
            Some(true)
        );
        // No window, no claim
        assert_eq!(swap_rates(prev, cur, Duration::ZERO), (None, None, None));
        // Counters that went backwards (reboot-style reset) read as zero
        assert_eq!(swap_rates(cur, prev, Duration::from_secs(1)).0, Some(0));
    }

    #[test]
    fn latency_needs_operations_and_a_forward_clock() {
        assert_eq!(latency_ms(0, 3_000_000, 0, 3), Some(1.0));
        assert!(latency_ms(0, 3_000_000, 5, 5).is_none(), "no ops");
        assert!(latency_ms(9, 3, 0, 3).is_none(), "time went backwards");
    }
}
