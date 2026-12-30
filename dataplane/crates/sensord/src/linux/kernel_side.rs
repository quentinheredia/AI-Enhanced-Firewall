//! Loading, attaching and pinning the eBPF programs, and typed access to their maps.
//!
//! Maps and links are pinned, so enforcement continues while sensord is not running, and a
//! restarted sensord takes over without a gap.

use crate::features::Context;
use crate::kernel::*;
use aya::maps::{Array, HashMap, Map, MapData, PerCpuArray, PerCpuValues, RingBuf};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::tc::{SchedClassifier, SchedClassifierLink, TcAttachType};
use aya::programs::xdp::{Xdp, XdpLink, XdpMode};
use aya::{Ebpf, EbpfLoader};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

// SAFETY: repr(C) integers and byte arrays without implicit padding; every bit pattern is valid.
unsafe impl aya::Pod for FlowKey {}
unsafe impl aya::Pod for FlowState {}
unsafe impl aya::Pod for FlowVerdict {}
unsafe impl aya::Pod for Block {}
unsafe impl aya::Pod for KernelRule {}
unsafe impl aya::Pod for Config {}
unsafe impl aya::Pod for TlsInfo {}

/// Change this with any pinned map layout in bpf/sensor.h.
const PIN_VERSION: &str = "v2";
static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sensor.bpf.o"));

pub struct Kernel {
    ebpf: Ebpf,
    pins: PathBuf,
}

/// Everything the hot thread touches.
pub struct HotMaps {
    pub events: RingBuf<MapData>,
    pub captures: RingBuf<MapData>,
    pub context: ContextMaps,
    pub verdicts: HashMap<MapData, FlowKey, FlowVerdict>,
    pub blocked: HashMap<MapData, FlowKey, Block>,
    pub heartbeat: Array<MapData, u64>,
}

/// What earlier packets revealed about a flow or its destination.
pub struct ContextMaps {
    pub tls: HashMap<MapData, FlowKey, TlsInfo>,
    pub dns_seen: HashMap<MapData, [u8; 16], u64>,
}

impl ContextMaps {
    pub fn lookup(&self, key: &FlowKey, flow: &FlowState) -> Context {
        Context {
            tls: (flow.hello == HELLO_CAPTURED)
                .then(|| self.tls.get(key, 0).ok())
                .flatten(),
            dns_ns: (flow.inbound == 0)
                .then(|| self.dns_seen.get(&key.remote, 0).ok())
                .flatten(),
        }
    }
}

pub type FlowMap = HashMap<MapData, FlowKey, FlowState>;

/// Everything the control thread touches.
pub struct ControlMaps {
    pub flows: FlowMap,
    pub verdicts: HashMap<MapData, FlowKey, FlowVerdict>,
    pub blocked: HashMap<MapData, FlowKey, Block>,
    pub context: ContextMaps,
    active: Array<MapData, u32>,
    configs: Array<MapData, Config>,
    rules: Array<MapData, KernelRule>,
    rule_hits: PerCpuArray<MapData, u64>,
    counters: PerCpuArray<MapData, u64>,
}

impl Kernel {
    /// Loads the programs. Existing pinned maps are reused with their contents.
    pub fn load(pin_dir: &Path) -> Res<Self> {
        let pins = pin_dir.join(PIN_VERSION);
        std::fs::create_dir_all(&pins)?;
        let mut ebpf = EbpfLoader::new()
            .default_map_pin_directory(&pins)
            .load(OBJECT)?;
        let xdp: &mut Xdp = program(&mut ebpf, "ngfw_xdp")?;
        xdp.load()?;
        for name in ["ngfw_tc_ingress", "ngfw_tc_egress"] {
            let tc: &mut SchedClassifier = program(&mut ebpf, name)?;
            tc.load()?;
        }
        Ok(Self { ebpf, pins })
    }

    /// Attaches to the LAN interface, or replaces the programs already attached there
    /// atomically. Call after the first policy has been written.
    pub fn attach(&mut self, lan: &str) -> Res<()> {
        let index = ifindex(lan)?;
        let old_versions = self.other_versions()?;
        for old in &old_versions {
            self.adopt_links(old)?;
        }
        self.remove_stale_links(index)?;

        let pin = self.pins.join(format!("link_xdp_{index}"));
        let xdp: &mut Xdp = program(&mut self.ebpf, "ngfw_xdp")?;
        if pin.exists() {
            let link = XdpLink::try_from(FdLink::from(PinnedLink::from_pin(&pin)?))?;
            let id = xdp.attach_to_link(link)?;
            // The pin holds the attachment; this only closes our descriptor.
            drop(FdLink::try_from(xdp.take_link(id)?)?);
        } else {
            let id = xdp.attach(lan, XdpMode::Default)?;
            FdLink::try_from(xdp.take_link(id)?)?.pin(&pin)?;
        }

        for (name, side) in [
            ("ngfw_tc_ingress", TcAttachType::Ingress),
            ("ngfw_tc_egress", TcAttachType::Egress),
        ] {
            let pin = self.pins.join(format!("link_{name}_{index}"));
            let tc: &mut SchedClassifier = program(&mut self.ebpf, name)?;
            if pin.exists() {
                let link =
                    SchedClassifierLink::try_from(FdLink::from(PinnedLink::from_pin(&pin)?))?;
                let id = tc.attach_to_link(link)?;
                drop(FdLink::try_from(tc.take_link(id)?)?);
            } else {
                let id = tc.attach(lan, side)?;
                let link = FdLink::try_from(tc.take_link(id)?)
                    .map_err(|_| "TC links need Linux 6.6 or later")?;
                link.pin(&pin)?;
            }
        }
        // The old programs no longer run, so their maps can go.
        for old in &old_versions {
            remove_pins(old)?;
        }
        Ok(())
    }

    /// Pin directories of a sensord with another map layout.
    fn other_versions(&self) -> Res<Vec<PathBuf>> {
        let base = self.pins.parent().ok_or("bad pin directory")?;
        let mut found = Vec::new();
        for entry in std::fs::read_dir(base)? {
            let path = entry?.path();
            let version = path
                .file_name()
                .and_then(|n| n.to_str()?.strip_prefix('v')?.parse::<u32>().ok());
            if version.is_some() && path != self.pins {
                found.push(path);
            }
        }
        Ok(found)
    }

    /// Takes over the attachments of another version, so that replacing its programs leaves
    /// no gap. Its flow table cannot be used.
    fn adopt_links(&self, old: &Path) -> Res<()> {
        super::log(
            "warn",
            "map_layout_changed",
            "existing connections are judged from scratch",
        );
        for entry in std::fs::read_dir(old)? {
            let entry = entry?;
            let new = self.pins.join(entry.file_name());
            if entry.file_name().to_string_lossy().starts_with("link_") && !new.exists() {
                std::fs::rename(entry.path(), new)?;
            }
        }
        Ok(())
    }

    /// Links to an interface that no longer exists, or that is no longer the LAN side.
    fn remove_stale_links(&self, index: u32) -> Res<()> {
        let suffix = format!("_{index}");
        for entry in std::fs::read_dir(&self.pins)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with("link_") && !name.ends_with(&suffix) {
                std::fs::remove_file(self.pins.join(name))?;
            }
        }
        Ok(())
    }

    fn open(&self, name: &str) -> Res<MapData> {
        Ok(MapData::from_pin(self.pins.join(name))?)
    }

    pub fn hot_maps(&mut self) -> Res<HotMaps> {
        Ok(HotMaps {
            context: self.context_maps()?,
            captures: RingBuf::try_from(self.ebpf.take_map("captures").ok_or("no captures map")?)?,
            events: RingBuf::try_from(self.ebpf.take_map("events").ok_or("no events map")?)?,
            verdicts: HashMap::try_from(Map::LruHashMap(self.open("verdicts")?))?,
            blocked: HashMap::try_from(Map::HashMap(self.open("blocked")?))?,
            heartbeat: Array::try_from(Map::Array(self.open("heartbeat")?))?,
        })
    }

    pub fn flow_map(&self) -> Res<FlowMap> {
        Ok(HashMap::try_from(Map::LruHashMap(self.open("flows")?))?)
    }

    fn context_maps(&self) -> Res<ContextMaps> {
        Ok(ContextMaps {
            tls: HashMap::try_from(Map::LruHashMap(self.open("tls")?))?,
            dns_seen: HashMap::try_from(Map::LruHashMap(self.open("dns_seen")?))?,
        })
    }

    pub fn control_maps(&self) -> Res<ControlMaps> {
        Ok(ControlMaps {
            context: self.context_maps()?,
            flows: self.flow_map()?,
            verdicts: HashMap::try_from(Map::LruHashMap(self.open("verdicts")?))?,
            blocked: HashMap::try_from(Map::HashMap(self.open("blocked")?))?,
            active: Array::try_from(Map::Array(self.open("active")?))?,
            configs: Array::try_from(Map::Array(self.open("configs")?))?,
            rules: Array::try_from(Map::Array(self.open("rules")?))?,
            rule_hits: PerCpuArray::try_from(Map::PerCpuArray(self.open("rule_hits")?))?,
            counters: PerCpuArray::try_from(Map::PerCpuArray(self.open("counters")?))?,
        })
    }

    /// (run time in ns, runs) of the XDP program. Zero unless kernel.bpf_stats_enabled=1.
    pub fn xdp_cost(&self) -> (u64, u64) {
        let read = || -> Option<(u64, u64)> {
            let fd = self
                .ebpf
                .program("ngfw_xdp")?
                .fd()
                .ok()?
                .as_fd()
                .as_raw_fd();
            let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
            let field = |name: &str| {
                info.lines()
                    .find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok())
            };
            Some((field("run_time_ns:")?, field("run_cnt:")?))
        };
        read().unwrap_or_default()
    }
}

/// Removes every pin. The kernel then detaches the programs and frees the maps.
pub fn detach(pin_dir: &Path) -> Res<()> {
    remove_pins(&pin_dir.join(PIN_VERSION))
}

fn remove_pins(pins: &Path) -> Res<()> {
    let mut paths = std::fs::read_dir(pins)?
        .map(|e| Ok(e?.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    // Links first, so no program runs with half of its maps gone.
    paths.sort_by_key(|p| {
        !p.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("link_"))
    });
    for p in paths {
        std::fs::remove_file(p)?;
    }
    Ok(std::fs::remove_dir(pins)?)
}

impl ControlMaps {
    /// Fills the inactive bank, then selects it. Raises the epoch, so the kernel judges
    /// every existing flow again.
    pub fn apply_policy(
        &mut self,
        rules: &[KernelRule],
        fail_closed: bool,
        mirror: u32,
    ) -> Res<u32> {
        let bank = self.active.get(&0, 0)? & 1;
        let epoch = self.configs.get(&bank, 0)?.epoch.wrapping_add(1);
        let next = bank ^ 1;
        let zero = || PerCpuValues::try_from(vec![0u64; aya::util::nr_cpus().map_err(|(_, e)| e)?]);
        for (i, rule) in rules.iter().enumerate() {
            let index = next * MAX_RULES + i as u32;
            self.rules.set(index, rule, 0)?;
            self.rule_hits.set(index, zero()?, 0)?;
        }
        let config = Config {
            epoch,
            n_rules: rules.len() as u32,
            fail_closed: fail_closed.into(),
            mirror_ifindex: mirror,
        };
        self.configs.set(next, config, 0)?;
        self.active.set(0, next, 0)?;
        // A program still reading the old bank is done long before it can be reused.
        std::thread::sleep(std::time::Duration::from_millis(10));
        Ok(epoch)
    }

    pub fn epoch(&self) -> Res<u32> {
        Ok(self.configs.get(&(self.active.get(&0, 0)? & 1), 0)?.epoch)
    }

    pub fn hits(&self, rule: u32) -> Res<u64> {
        let bank = self.active.get(&0, 0)? & 1;
        Ok(self
            .rule_hits
            .get(&(bank * MAX_RULES + rule), 0)?
            .iter()
            .sum())
    }

    pub fn counters(&self) -> Res<[u64; COUNTERS.len()]> {
        let mut out = [0; COUNTERS.len()];
        for (i, o) in out.iter_mut().enumerate() {
            *o = self.counters.get(&(i as u32), 0)?.iter().sum();
        }
        Ok(out)
    }

    /// Removes blocks that have expired, or all from one source.
    pub fn purge_blocks(&mut self, now: u64, source: Option<u32>) -> Res<()> {
        let old: Vec<FlowKey> = self
            .blocked
            .iter()
            .filter_map(Result::ok)
            .filter(|(_, b)| b.expires_ns <= now || Some(b.source) == source)
            .map(|(k, _)| k)
            .collect();
        for k in old {
            let _ = self.blocked.remove(&k);
        }
        Ok(())
    }

    pub fn count_flows(&self) -> usize {
        self.flows.keys().filter(Result::is_ok).count()
    }
}

pub fn ifindex(name: &str) -> Res<u32> {
    let c = std::ffi::CString::new(name)?;
    // SAFETY: `c` is a valid NUL-terminated string.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(format!("no such interface: {name}").into()),
        i => Ok(i),
    }
}

fn program<'a, P>(ebpf: &'a mut Ebpf, name: &str) -> Res<&'a mut P>
where
    &'a mut P: TryFrom<&'a mut aya::programs::Program>,
    <&'a mut P as TryFrom<&'a mut aya::programs::Program>>::Error: std::error::Error + 'static,
{
    Ok(ebpf
        .program_mut(name)
        .ok_or_else(|| format!("no program {name}"))?
        .try_into()?)
}
