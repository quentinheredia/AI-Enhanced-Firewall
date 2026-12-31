//! What the control plane is told about flows. Lossy by design: enforcement never waits
//! for it, and memory is bounded.

use crate::delivery::uuid;
use crate::features::endpoints;
use crate::kernel::{ip, FlowKey, FlowState};
use fw_bundle::{hex, sha256};
use fw_model::{abi::MISSING, Verdict, N_FEATURES};
use serde_json::Value;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

const SECOND: u64 = 1_000_000_000;
/// Flows in one request, and their size. The server takes 256 KB.
pub const BATCH: usize = 400;
const BATCH_BYTES: usize = 250_000;
/// Decisions of one flow whose inputs are reported: the first ones and the latest.
const VECTORS: usize = 6;
/// Most flows are short. Harmless ones are reported once, at their end, unless they last.
const PATIENCE: u64 = 10 * SECOND;
/// A flow that goes on is reported again after this.
const REPEAT_BUSY: u64 = 60 * SECOND;
const REPEAT_IDLE: u64 = 300 * SECOND;
/// As in sensor.bpf.c.
const IDLE_TCP: u64 = 3600 * SECOND;
const IDLE_OTHER: u64 = 120 * SECOND;
const DENIED: u8 = 2;

/// One decision of the hot thread.
#[derive(Clone, Copy)]
pub struct Judged {
    pub key: FlowKey,
    pub flow: FlowState,
    /// None if no healthy model was available.
    pub verdict: Option<Verdict>,
    pub score: u32,
    pub latency_us: u32,
    pub model: Option<[u8; 32]>,
    /// What the model saw.
    pub features: [i32; N_FEATURES],
}

struct Tracked {
    last: Judged,
    /// A model judges a flow again and again as it grows, so training needs more than the end.
    vectors: Vec<[i32; N_FEATURES]>,
    ended: bool,
    /// Something the control plane should know soon.
    news: bool,
    /// When it was last reported, and the time of the last packet then.
    sent: Option<(u64, u64)>,
    /// Counts changes, so that a report does not confirm what came after it.
    revision: u32,
    due: bool,
}

/// Ports are reused, so the start is part of a flow's identity.
type Id = (FlowKey, u64);

pub struct Tracker {
    flows: HashMap<Id, Tracked>,
    limit: usize,
    /// `first_ns` counts from the start of the machine, so flow IDs need this too.
    boot: Vec<u8>,
    now: u64,
    pub reported: u64,
    pub lost: u64,
}

pub struct Batch {
    pub flows: Vec<Value>,
    ids: Vec<(Id, u32)>,
}

impl Tracker {
    pub fn new(boot: &[u8], limit: usize) -> Self {
        Self {
            flows: HashMap::new(),
            limit,
            boot: boot.to_vec(),
            now: 0,
            reported: 0,
            lost: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn judged(&mut self, j: &Judged) {
        let full = self.flows.len() >= self.limit;
        let harmless = matches!(j.verdict, None | Some(Verdict::Allow));
        match self.flows.entry((j.key, j.flow.first_ns)) {
            Entry::Occupied(mut e) => {
                let t = e.get_mut();
                t.news |= t.last.verdict != j.verdict;
                t.last = *j;
                if t.vectors.len() == VECTORS {
                    t.vectors.pop();
                }
                t.vectors.push(j.features);
                t.ended = false;
                t.revision = t.revision.wrapping_add(1);
            }
            Entry::Vacant(_) if full => self.lost += 1,
            Entry::Vacant(e) => {
                e.insert(Tracked {
                    last: *j,
                    vectors: vec![j.features],
                    ended: false,
                    news: !harmless,
                    sent: None,
                    revision: 0,
                    due: false,
                });
            }
        }
    }

    /// Brings all flows up to date with the kernel and decides which to report.
    pub fn sweep(&mut self, now: u64, kernel: impl Fn(&FlowKey) -> Option<FlowState>) {
        self.now = now;
        for ((key, first_ns), t) in &mut self.flows {
            if !t.ended {
                match kernel(key).filter(|f| f.first_ns == *first_ns) {
                    // Its next packets are dropped before they are counted.
                    _ if t.last.verdict == Some(Verdict::Drop) => t.ended = true,
                    Some(f) => {
                        t.last.flow = f;
                        t.ended = is_over(key, &f, now);
                    }
                    None => t.ended = true,
                }
                if t.ended {
                    t.news = true;
                    t.revision = t.revision.wrapping_add(1);
                }
            }
            let f = &t.last.flow;
            t.due |= t.news
                || match t.sent {
                    None => now.saturating_sub(f.first_ns) >= PATIENCE,
                    Some((at, last_packet)) => {
                        let again = if f.last_ns > last_packet {
                            REPEAT_BUSY
                        } else {
                            REPEAT_IDLE
                        };
                        now.saturating_sub(at) >= again
                    }
                };
        }
    }

    /// Up to `max` reports, the most serious first.
    pub fn batch(&self, max: usize) -> Batch {
        let mut due: Vec<_> = self.flows.iter().filter(|(_, t)| t.due).collect();
        due.sort_by_key(|(_, t)| match t.last.verdict {
            Some(Verdict::Drop) => 0,
            Some(Verdict::Escalate) => 1,
            _ => 2,
        });
        let mut batch = Batch {
            flows: Vec::new(),
            ids: Vec::new(),
        };
        let mut bytes = 2;
        for (id, t) in due.into_iter().take(max) {
            let flow = self.report(id, t);
            bytes += flow.to_string().len() + 1;
            if bytes > BATCH_BYTES {
                break;
            }
            batch.flows.push(flow);
            batch.ids.push((*id, t.revision));
        }
        batch
    }

    /// The control plane has stored the batch.
    pub fn confirm(&mut self, batch: &Batch) {
        self.reported += batch.ids.len() as u64;
        self.settle(batch);
    }

    /// The control plane will never store it.
    pub fn discard(&mut self, batch: &Batch) {
        self.lost += batch.ids.len() as u64;
        self.settle(batch);
    }

    fn settle(&mut self, batch: &Batch) {
        for (id, revision) in &batch.ids {
            let Entry::Occupied(mut e) = self.flows.entry(*id) else {
                continue;
            };
            let t = e.get_mut();
            t.sent = Some((self.now, t.last.flow.last_ns));
            t.due = false;
            if t.revision == *revision {
                t.news = false;
                if t.ended {
                    e.remove();
                }
            }
        }
    }

    fn report(&self, (key, first_ns): &Id, t: &Tracked) -> Value {
        let (j, f) = (&t.last, &t.last.flow);
        let mut id = self.boot.clone();
        for part in [&key.lan[..], &key.remote, &[key.proto]] {
            id.extend(part);
        }
        id.extend(key.lan_port.to_le_bytes());
        id.extend(key.remote_port.to_le_bytes());
        id.extend(first_ns.to_le_bytes());
        let id: [u8; 16] = sha256(&id)[..16].try_into().expect("16 bytes");
        let [(src, src_port), (dst, dst_port)] = endpoints(key, f.inbound != 0);
        // Schema 1. Another one needs another field, or the two would be mixed in training.
        let features: Vec<_> = (t.vectors.iter())
            .map(|x| x.map(|v| (v != MISSING).then_some(v)))
            .collect();
        let seconds = |since: u64| self.now.saturating_sub(since) as f64 / SECOND as f64;
        serde_json::json!({
            "uid": uuid(id),
            "direction": if f.inbound != 0 { "inbound" } else { "outbound" },
            "protocol": key.proto,
            "src_ip": ip(src), "src_port": src_port,
            "dst_ip": ip(dst), "dst_port": dst_port,
            "verdict": j.verdict.map(|v| match v {
                Verdict::Allow => "benign",
                Verdict::Escalate => "suspicious",
                Verdict::Drop => "malicious",
            }),
            "score": j.score,
            "latency_us": j.latency_us,
            "model": j.model.map(|m| hex(&m)),
            "ended": t.ended,
            "bytes_out": f.bytes[0], "bytes_in": f.bytes[1],
            "packets_out": f.pkts[0], "packets_in": f.pkts[1],
            "age_s": seconds(*first_ns), "idle_s": seconds(f.last_ns),
            "features": features,
        })
    }
}

fn is_over(key: &FlowKey, f: &FlowState, now: u64) -> bool {
    let idle = now.saturating_sub(f.last_ns);
    let closed = f.rst > 0 || f.fin >= 2;
    let limit = match key.proto {
        6 if closed => SECOND,
        6 => IDLE_TCP,
        _ => IDLE_OTHER,
    };
    f.action == DENIED || idle > limit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judged(port: u16, first_s: u64, verdict: Option<Verdict>) -> Judged {
        let mut key = FlowKey {
            lan_port: port,
            remote_port: 443,
            proto: 6,
            ..Default::default()
        };
        for (ip, last) in [(&mut key.lan, 1), (&mut key.remote, 2)] {
            ip[10..].copy_from_slice(&[0xff, 0xff, 10, 0, 0, last]);
        }
        let flow = FlowState {
            first_ns: first_s * SECOND,
            last_ns: first_s * SECOND,
            pkts: [3, 2],
            ..Default::default()
        };
        Judged {
            key,
            flow,
            verdict,
            score: 7,
            latency_us: 80,
            model: verdict.map(|_| [1; 32]),
            features: [MISSING; N_FEATURES],
        }
    }

    /// Sweeps at `s` seconds and returns what is reported, already confirmed.
    fn step(t: &mut Tracker, s: u64, kernel: &[Judged]) -> Vec<Value> {
        t.sweep(s * SECOND, |k| {
            kernel.iter().find(|j| j.key == *k).map(|j| j.flow)
        });
        let batch = t.batch(BATCH);
        t.confirm(&batch);
        batch.flows
    }

    #[test]
    fn a_harmless_flow_is_reported_when_it_ends() {
        let mut t = Tracker::new(b"boot", 9);
        let mut j = judged(1000, 100, Some(Verdict::Allow));
        t.judged(&j);
        assert!(step(&mut t, 102, &[j]).is_empty());
        (j.flow.fin, j.flow.pkts, j.flow.last_ns) = (2, [5, 4], 103 * SECOND);
        let sent = step(&mut t, 105, &[j]);
        let f = &sent[0];
        assert_eq!(
            (&f["verdict"], &f["ended"]),
            (&"benign".into(), &true.into())
        );
        assert_eq!(
            (&f["src_ip"], &f["dst_port"]),
            (&"10.0.0.1".into(), &443.into())
        );
        assert_eq!(
            (&f["packets_out"], &f["age_s"], &f["idle_s"]),
            (&5.into(), &5.0.into(), &2.0.into())
        );
        assert!(t.is_empty());
    }

    #[test]
    fn a_lasting_flow_is_reported_now_and_then() {
        let mut t = Tracker::new(b"boot", 9);
        let mut j = judged(1000, 100, None);
        t.judged(&j);
        let first = step(&mut t, 110, &[j]);
        assert_eq!(
            (&first[0]["verdict"], &first[0]["ended"]),
            (&Value::Null, &false.into())
        );
        j.flow.last_ns = 150 * SECOND;
        assert!(step(&mut t, 160, &[j]).is_empty());
        let again = step(&mut t, 170, &[j]);
        assert_eq!(again[0]["uid"], first[0]["uid"]);
        assert!(step(&mut t, 460, &[j]).is_empty(), "nothing new");
        assert_eq!(step(&mut t, 470, &[j]).len(), 1, "still there");
        assert_eq!(step(&mut t, 480, &[]).len(), 1, "forgotten by the kernel");
        assert!(t.is_empty());
    }

    #[test]
    fn serious_verdicts_are_reported_at_once_and_first() {
        let mut t = Tracker::new(b"boot", 9);
        let all = [
            judged(1, 100, Some(Verdict::Allow)),
            judged(2, 100, Some(Verdict::Escalate)),
            judged(3, 100, Some(Verdict::Drop)),
        ];
        all.iter().for_each(|j| t.judged(j));
        let sent = step(&mut t, 101, &all);
        assert_eq!(sent.len(), 2);
        assert_eq!(
            (&sent[0]["verdict"], &sent[0]["ended"]),
            (&"malicious".into(), &true.into())
        );
        assert_eq!(
            (&sent[1]["verdict"], &sent[1]["ended"]),
            (&"suspicious".into(), &false.into())
        );
        // The model changes its mind.
        t.judged(&judged(1, 100, Some(Verdict::Escalate)));
        assert_eq!(step(&mut t, 102, &all)[0]["src_port"], 1);
    }

    #[test]
    fn a_reused_port_is_another_flow() {
        let mut t = Tracker::new(b"boot", 9);
        let (old, new) = (
            judged(1, 100, Some(Verdict::Escalate)),
            judged(1, 200, Some(Verdict::Escalate)),
        );
        t.judged(&old);
        t.judged(&new);
        let sent = step(&mut t, 201, &[new]);
        assert_eq!(sent.len(), 2);
        assert_ne!(sent[0]["uid"], sent[1]["uid"]);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn nothing_is_forgotten_before_it_is_stored() {
        let mut t = Tracker::new(b"boot", 2);
        let j = judged(1, 100, Some(Verdict::Drop));
        t.judged(&j);
        t.sweep(101 * SECOND, |_| None);
        assert_eq!(t.batch(BATCH).flows.len(), 1);
        let batch = t.batch(BATCH);
        assert_eq!(batch.flows.len(), 1, "until confirmed");
        // News that arrive while the request is under way.
        t.judged(&judged(1, 100, Some(Verdict::Escalate)));
        t.confirm(&batch);
        assert_eq!(step(&mut t, 102, &[]).len(), 1);
        // A full table drops, and counts.
        for port in 1..5 {
            t.judged(&judged(port, 100, None));
        }
        assert_eq!((t.len(), t.lost), (2, 2));
    }

    #[test]
    fn a_batch_fits_into_a_request() {
        let mut t = Tracker::new(b"boot", 999);
        for port in 0..300 {
            let mut j = judged(65_000 + port, 1, Some(Verdict::Drop));
            (j.key.lan, j.key.remote) = ([0xab; 16], [0xcd; 16]);
            (j.flow.bytes, j.flow.pkts) = ([u64::MAX / 4; 2], [u64::MAX / 4; 2]);
            j.features = [i32::MIN + 1; N_FEATURES];
            (0..9).for_each(|_| t.judged(&j));
        }
        let mut reported = 0;
        while !t.is_empty() {
            let batch = step(&mut t, 1_000_000, &[]);
            assert!(serde_json::to_vec(&batch).unwrap().len() < 256 << 10);
            assert!(!batch.is_empty());
            reported += batch.len();
        }
        assert_eq!(reported, 300);
    }

    #[test]
    fn the_first_inputs_and_the_latest_are_reported() {
        let mut t = Tracker::new(b"boot", 9);
        let mut j = judged(1, 100, Some(Verdict::Allow));
        for checkpoint in 1..=9 {
            j.features[31] = checkpoint;
            t.judged(&j);
        }
        let sent = step(&mut t, 200, &[]);
        let vectors = sent[0]["features"].as_array().unwrap();
        let seen: Vec<_> = vectors.iter().map(|x| x[31].as_i64().unwrap()).collect();
        assert_eq!(seen, [1, 2, 3, 4, 5, 9]);
        assert_eq!(vectors[0][0], Value::Null, "missing is not zero");
    }
}
