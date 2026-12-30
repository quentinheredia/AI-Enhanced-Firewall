//! The control thread: verifies bundles, applies policies and models, answers ngfwctl.

use super::hot::Shared;
use super::kernel_side::{ControlMaps, Kernel, Res};
use super::{log, now_ns, realtime};
use crate::delivery::{self, Job, Request, MAX_BUNDLE};
use crate::kernel::{ip, Event, KernelRule, COUNTERS, C_CHECKPOINTS, SOURCE_TIER1};
use crate::{features, store::Store};
use fw_bundle::model::{self, Device, Prepared};
use fw_bundle::policy::Policy;
use fw_bundle::release::{self, Kind, Stage};
use fw_bundle::{hex, keys::KeyRing};
use fw_model::{slots::Loaded, Feature, FeatureVector, Thresholds};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::sync::{atomic::Ordering::Relaxed, Arc};
use std::time::Instant;

const WARMUP_CALLS: usize = 10_000;

pub struct Control {
    pub kernel: Kernel,
    pub maps: ControlMaps,
    pub shared: Arc<Shared>,
    pub store: Store,
    pub group: String,
    pub release_keys: KeyRing,
    pub publisher_keys: KeyRing,
    pub device: Device,
    pub mirror_ifindex: u32,
    policy: Policy,
    model: Option<Prepared>,
    sequence: [u64; 2],
    /// Present if a control plane is configured.
    delivery: Option<(Receiver<Job>, Arc<delivery::Shared>)>,
    /// Lets our own connection to the control plane pass, whatever the policy says.
    own_rule: Option<KernelRule>,
    baseline: [u64; COUNTERS.len()],
    cost_baseline: (u64, u64),
}

pub struct Setup {
    pub shared: Arc<Shared>,
    pub store: Store,
    pub group: String,
    pub release_keys: KeyRing,
    pub publisher_keys: KeyRing,
    pub device: Device,
    pub mirror_ifindex: u32,
}

impl Control {
    pub fn new(kernel: Kernel, s: Setup) -> Res<Self> {
        let maps = kernel.control_maps()?;
        Ok(Self {
            kernel,
            maps,
            shared: s.shared,
            store: s.store,
            group: s.group,
            release_keys: s.release_keys,
            publisher_keys: s.publisher_keys,
            device: s.device,
            mirror_ifindex: s.mirror_ifindex,
            policy: Policy::bootstrap(),
            model: None,
            sequence: [0; 2],
            delivery: None,
            own_rule: None,
            baseline: [0; COUNTERS.len()],
            cost_baseline: (0, 0),
        })
    }

    /// Restores the last accepted bundles, or falls back to the bootstrap policy.
    pub fn start(&mut self) -> Res<()> {
        for kind in [Kind::Acl, Kind::Model] {
            for saved in self.store.saved(kind) {
                match self.accept(&saved, false) {
                    Ok(what) => {
                        log("info", "bundle_restored", &what);
                        break;
                    }
                    Err(e) => log("error", "saved_bundle_rejected", &e.to_string()),
                }
            }
        }
        if self.sequence[Kind::Acl as usize] == 0 {
            log(
                "warn",
                "bootstrap_policy",
                "no signed policy yet: outbound allowed, inbound denied",
            );
            self.write_policy()?;
        }
        Ok(())
    }

    /// Called about twice a second.
    pub fn tick(&mut self) {
        self.shared.slots.reap();
        if self.shared.breaker_opened.swap(false, Relaxed) {
            let message = "model bypassed; baseline policy is in force";
            log("critical", "breaker_open", message);
            if let Some((_, shared)) = &self.delivery {
                shared.report("breaker_open", message);
            }
        }
        if realtime::take_demotion() {
            log("critical", "decision_thread_stuck", "it used the CPU for 0.3 s without a pause and lost real-time priority until restart");
        }
        if let Err(e) = self.maps.purge_blocks(now_ns(), None) {
            log("error", "purge_failed", &e.to_string());
        }
        if let Err(e) = self.read_inbox() {
            log("error", "inbox_failed", &e.to_string());
        }
    }

    /// Connects the thread that talks to the control plane. Call after [`Self::start`].
    pub fn set_delivery(&mut self, jobs: Receiver<Job>, shared: Arc<delivery::Shared>) {
        self.delivery = Some((jobs, shared));
        self.publish_sequences();
    }

    fn publish_sequences(&self) {
        if let Some((_, shared)) = &self.delivery {
            for (to, from) in shared.sequences.iter().zip(self.sequence) {
                to.store(from, Relaxed);
            }
        }
    }

    /// Handles what the control-plane thread is waiting for.
    pub fn serve_delivery(&mut self) {
        while let Some(job) = self
            .delivery
            .as_ref()
            .and_then(|(jobs, _)| jobs.try_recv().ok())
        {
            let result = match job.request {
                Request::Bundle(bundle) => self.accept_and_log(&bundle),
                Request::Route { local, remote } => self.allow_own_connection(local, remote),
            };
            let _ = job.reply.send(result.map_err(|e| e.to_string()));
        }
    }

    fn accept_and_log(&mut self, bundle: &[u8]) -> Res<String> {
        let result = self.accept(bundle, true);
        match &result {
            Ok(what) => log("info", "bundle_applied", what),
            Err(e) => log("critical", "bundle_rejected", &e.to_string()),
        }
        result
    }

    /// Exactly our address to exactly the server's address and port. It matters only if the
    /// control plane is on the LAN side, where this connection looks like an inbound one.
    fn allow_own_connection(&mut self, local: IpAddr, remote: SocketAddr) -> Res<String> {
        let bytes = |ip: IpAddr| match ip {
            IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            IpAddr::V6(a) => a.octets(),
        };
        self.own_rule = Some(KernelRule {
            src: bytes(local),
            src_prefix: 128,
            dst: bytes(remote.ip()),
            dst_prefix: 128,
            proto: 6,
            direction: 1,
            action: 1,
            src_hi: u16::MAX,
            dst_lo: remote.port(),
            dst_hi: remote.port(),
            ..KernelRule::default()
        });
        self.write_policy()?;
        Ok(String::new())
    }

    /// Bundles copied to the device by hand. They get exactly the same checks.
    fn read_inbox(&mut self) -> Res<()> {
        let mut files: Vec<_> = std::fs::read_dir(self.store.inbox())?
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "bundle"))
            .collect();
        files.sort();
        for path in files {
            if self.accept_file(&path).is_ok() {
                std::fs::remove_file(&path)?;
            } else {
                std::fs::rename(&path, path.with_extension("rejected"))?;
            }
        }
        Ok(())
    }

    fn accept_file(&mut self, path: &Path) -> Res<String> {
        if std::fs::metadata(path)?.len() > MAX_BUNDLE as u64 {
            log("critical", "bundle_rejected", "file is too large");
            return Err("bundle is too large".into());
        }
        self.accept_and_log(&std::fs::read(path)?)
    }

    /// Nothing changes unless every check passes and the bundle is safely on disk.
    fn accept(&mut self, bundle: &[u8], save: bool) -> Res<String> {
        let sequence = self.sequence;
        let r = release::verify(bundle, &self.release_keys, &self.group, |k| {
            sequence[k as usize]
        })?;
        if r.manifest.stage != Stage::Enforce {
            return Err("shadow bundles are not supported by this version".into());
        }
        let kind = r.manifest.kind;
        let what = match kind {
            Kind::Acl => {
                let policy = Policy::parse(r.payload)?;
                if save {
                    self.store.save(kind, bundle)?;
                }
                let n = policy.rules.len();
                self.policy = policy;
                self.sync_thresholds();
                format!("policy {} with {n} rules", r.manifest.sequence)
            }
            Kind::Model => {
                let prepared = model::load(r.payload, &self.publisher_keys, &self.device)?;
                let p99 = warm_up(&prepared)?;
                if save {
                    self.store.save(kind, bundle)?;
                }
                let what = format!(
                    "model {} as {}, warm-up p99 {p99} us",
                    prepared.name, r.manifest.sequence
                );
                let t = self.thresholds_for(&prepared);
                self.shared.slots.activate(Some(Loaded::new(
                    prepared.model.clone(),
                    prepared.sha256,
                    t,
                    prepared.budget,
                    1,
                )));
                self.model = Some(prepared);
                // Blocks made by the old model must not outlive it.
                self.maps.purge_blocks(now_ns(), Some(SOURCE_TIER1))?;
                what
            }
        };
        self.sequence[kind as usize] = r.manifest.sequence;
        self.publish_sequences();
        self.write_policy()?;
        Ok(what)
    }

    /// Also run after a model change, because the new epoch makes the kernel ask again
    /// about every existing flow.
    fn write_policy(&mut self) -> Res<()> {
        let signed = self.policy.rules.iter().map(Into::into);
        let rules: Vec<KernelRule> = self.own_rule.into_iter().chain(signed).collect();
        self.maps
            .apply_policy(&rules, self.policy.fail_closed, self.mirror_ifindex)?;
        Ok(())
    }

    /// Runtime thresholds count only for the model they were set for.
    fn threshold_values(&self, m: &Prepared) -> (u32, u32) {
        match &self.policy.thresholds {
            Some(t) if t.model_sha256 == m.sha256 => (t.escalate_q16, t.drop_q16),
            _ => (m.default_escalate, m.default_drop),
        }
    }
    fn thresholds_for(&self, m: &Prepared) -> Thresholds {
        let (e, d) = self.threshold_values(m);
        Thresholds::new(e, d).expect("checked when the bundle was parsed")
    }
    fn sync_thresholds(&self) {
        if let (Some(m), Some(active)) = (&self.model, self.shared.slots.active()) {
            let (e, d) = self.threshold_values(m);
            active.thresholds.set(e, d);
        }
    }

    pub fn answer(&mut self, command: &str) -> Res<String> {
        match command {
            "stats" => self.stats(),
            "flows" => self.flows(),
            "features" => self.features(),
            "reset" => {
                self.shared.latency.reset();
                self.shared.decisions.store(0, Relaxed);
                self.shared.undecided.store(0, Relaxed);
                self.baseline = self.maps.counters()?;
                self.cost_baseline = self.kernel.xdp_cost();
                Ok("{}\n".into())
            }
            _ => Err(format!("unknown command {command:?}").into()),
        }
    }

    fn stats(&self) -> Res<String> {
        let mut c = self.maps.counters()?;
        c.iter_mut().zip(self.baseline).for_each(|(c, b)| *c -= b);
        let (ns, runs) = self.kernel.xdp_cost();
        let first = u32::from(self.own_rule.is_some());
        let hits = (0..self.policy.rules.len() as u32)
            .map(|i| self.maps.hits(first + i))
            .collect::<Res<Vec<_>>>()?;
        let rules: Vec<_> = self
            .policy
            .rules
            .iter()
            .zip(hits)
            .map(|(r, h)| serde_json::json!({ "id": r.id, "hit_packets": h }))
            .collect();
        let load = |v: &std::sync::atomic::AtomicU64| v.load(Relaxed);
        let active = self.shared.slots.active();
        let mut out = serde_json::json!({
            "active_flows": self.maps.count_flows(),
            "blocked_flows": self.maps.blocked.keys().filter(Result::is_ok).count(),
            "checkpoints": c[C_CHECKPOINTS],
            "decisions": load(&self.shared.decisions),
            "undecided": load(&self.shared.undecided),
            "map_errors": load(&self.shared.map_errors),
            "tier1_latency_us": self.shared.latency.buckets(),
            "xdp_run_time_ns": ns - self.cost_baseline.0,
            "xdp_run_cnt": runs - self.cost_baseline.1,
            "realtime": realtime::is_on(),
            "epoch": self.maps.epoch()?,
            "policy_sequence": self.sequence[Kind::Acl as usize],
            "model_sequence": self.sequence[Kind::Model as usize],
            "model": self.model.as_ref().map(|m| &m.name),
            "model_sha256": self.model.as_ref().map(|m| hex(&m.sha256)),
            "breaker_open": active.is_some_and(|a| a.breaker.is_open()),
            "rules": rules,
            "telemetry": self.delivery.as_ref().and_then(|(_, shared)| {
                let t = shared.tracker()?;
                Some(serde_json::json!({
                    "tracked_flows": t.len(),
                    "reported": t.reported,
                    "lost": t.lost + load(&self.shared.unreported),
                }))
            }),
            "control_plane": self.delivery.as_ref().map(|(_, shared)| {
                let s = shared.status();
                serde_json::json!({
                    "connected": s.connected,
                    "last_contact_s": s.last_contact.map(|t| t.elapsed().as_secs()),
                    "error": s.error,
                    "certificate_expires_unix": s.certificate_expires,
                })
            }),
        });
        for (name, value) in COUNTERS.iter().zip(c) {
            out[*name] = value.into();
        }
        Ok(format!("{out}\n"))
    }

    fn flows(&self) -> Res<String> {
        let mut out = String::from("protocol,src_ip,src_port,dst_ip,dst_port,verdict\n");
        let epoch = self.maps.epoch()?;
        for (k, f) in self.maps.flows.iter().filter_map(Result::ok) {
            let verdict = if self.maps.blocked.get(&k, 0).is_ok() {
                "malicious"
            } else {
                match (f.action, self.maps.verdicts.get(&k, 0)) {
                    (1, _) => "allowed_by_acl",
                    (2, _) => "denied_by_acl",
                    (3, _) => "suspicious",
                    (_, Ok(v)) if v.epoch == epoch => {
                        ["benign", "suspicious"][v.suspicious.min(1) as usize]
                    }
                    _ => "undecided",
                }
            };
            let [(src, sport), (dst, dport)] = features::endpoints(&k, f.inbound != 0);
            writeln!(
                out,
                "{},{},{sport},{},{dport},{verdict}",
                k.proto,
                ip(src),
                ip(dst)
            )?;
        }
        Ok(out)
    }

    /// What a model would be given for each flow now. Features that are missing are left out.
    fn features(&self) -> Res<String> {
        let mut out = String::new();
        for (key, flow) in self.maps.flows.iter().filter_map(Result::ok) {
            let checkpoint = (flow.pkts[0] + flow.pkts[1]).min(u32::MAX.into()) as u32;
            let event = Event {
                key,
                flow,
                trigger_ns: flow.last_ns,
                checkpoint,
                pad: 0,
            };
            let x = features::vector(&event, &self.maps.context.lookup(&key, &flow));
            let present: serde_json::Map<_, _> = Feature::ALL
                .into_iter()
                .filter(|f| x.valid() & f.bit() != 0)
                .map(|f| (f.name().to_owned(), x.ints()[f as usize].into()))
                .collect();
            let [(src, sport), (dst, dport)] = features::endpoints(&key, flow.inbound != 0);
            let line = serde_json::json!({
                "protocol": key.proto, "src_ip": ip(src), "src_port": sport,
                "dst_ip": ip(dst), "dst_port": dport, "features": present,
            });
            writeln!(out, "{line}")?;
        }
        Ok(out)
    }
}

/// Measures p99 on this device; a model over its budget is refused before it is used.
fn warm_up(m: &Prepared) -> Res<u128> {
    let mut worker = m.model.clone().new_worker();
    let mut times = Vec::with_capacity(WARMUP_CALLS);
    for x in m.warmup.iter().cycle().take(WARMUP_CALLS) {
        let x: &FeatureVector = std::hint::black_box(x);
        let start = Instant::now();
        worker.evaluate(x).map_err(|e| format!("warm-up: {e:?}"))?;
        times.push(start.elapsed());
    }
    times.sort_unstable();
    let p99 = times[WARMUP_CALLS * 99 / 100];
    if p99 > m.budget {
        return Err(format!(
            "p99 {} us; budget {} us",
            p99.as_micros(),
            m.budget.as_micros()
        )
        .into());
    }
    Ok(p99.as_micros())
}
