//! The decision thread: event -> features -> model -> verdict. No allocation, no locks.

use super::kernel_side::{ContextMaps, HotMaps};
use super::realtime::{self, Pacer};
use super::{log, now_ns};
use crate::kernel::{
    Block, Capture, Event, FlowVerdict, CAPTURE_DNS, CAPTURE_QUIC, CAPTURE_TCP, SOURCE_TIER1,
};
use crate::telemetry::Judged;
use crate::{dns, features, reassembly::Reassembler, stats::Histogram};
use aya::maps::{MapData, RingBuf};
use crossbeam_queue::ArrayQueue;
use fw_model::slots::{HotWorker, Slots};
use fw_model::Verdict;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

const BLOCK_NS: u64 = 600 * 1_000_000_000;
const POLL_MS: i32 = 100;
const CAPTURE_BATCH: usize = 64;

#[derive(Default)]
pub struct Shared {
    pub slots: Slots,
    /// Checkpoint packet seen by the kernel -> verdict written.
    pub latency: Histogram,
    pub decisions: AtomicU64,
    /// Events answered with the baseline because no healthy model was available.
    pub undecided: AtomicU64,
    pub map_errors: AtomicU64,
    /// Set by this thread, reported and cleared by the control thread.
    pub breaker_opened: AtomicBool,
    /// For the control plane, if there is one. When it is full, decisions go unreported.
    pub judged: Option<ArrayQueue<Judged>>,
    pub unreported: AtomicU64,
}

pub fn run(mut maps: HotMaps, shared: &Shared, realtime: bool) -> ! {
    if realtime {
        if let Err(e) = realtime::enable() {
            log(
                "warn",
                "no_realtime_priority",
                &format!("{e}; decisions may be late on a busy machine"),
            );
        }
    }
    let mut pacer = Pacer::new();
    let mut worker = HotWorker::new(0);
    let mut hellos = Reassembler::default();
    let wait = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut poll = [
        wait(maps.events.as_raw_fd()),
        wait(maps.captures.as_raw_fd()),
    ];
    loop {
        // Written here and nowhere else: if a model hangs, the heartbeat stops and the
        // kernel applies the zone's fail-open or fail-closed policy.
        write(&shared.map_errors, maps.heartbeat.set(0, now_ns(), 0));

        // Under constant load this inner loop may never end by itself.
        while !pacer.is_due(now_ns()) {
            let Some(item) = maps.events.next() else {
                break;
            };
            if item.len() < size_of::<Event>() {
                continue;
            }
            // SAFETY: the length is checked, and Event is plain old data.
            let event: Event = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            drop(item);

            // The kernel copies a payload before it sends the event for the same packet.
            read_captures(&mut maps.captures, &mut maps.context, &mut hellos, shared);
            let context = maps.context.lookup(&event.key, &event.flow);
            let x = features::vector(&event, &context);
            let decision = worker.decide(&shared.slots, &x);
            if decision.breaker_opened {
                shared.breaker_opened.store(true, Relaxed);
            }
            let now = now_ns();
            let judged = Judged {
                key: event.key,
                flow: event.flow,
                verdict: decision.verdict,
                score: decision.score.score_q16,
                latency_us: (now.saturating_sub(event.trigger_ns) / 1000).min(i32::MAX as u64)
                    as u32,
                model: decision.verdict.and_then(|_| worker.model()),
                features: *x.ints(),
            };
            let result = match decision.verdict {
                None => {
                    shared.undecided.fetch_add(1, Relaxed);
                    report(shared, judged);
                    continue;
                }
                Some(Verdict::Drop) => maps.blocked.insert(
                    event.key,
                    Block {
                        expires_ns: now + BLOCK_NS,
                        source: SOURCE_TIER1,
                        pad: 0,
                    },
                    0,
                ),
                Some(v) => maps.verdicts.insert(
                    event.key,
                    FlowVerdict {
                        epoch: event.flow.epoch,
                        suspicious: (v == Verdict::Escalate).into(),
                    },
                    0,
                ),
            };
            if write(&shared.map_errors, result) {
                shared
                    .latency
                    .record(now_ns().saturating_sub(event.trigger_ns));
                shared.decisions.fetch_add(1, Relaxed);
            }
            report(shared, judged);
        }
        let captures = read_captures(&mut maps.captures, &mut maps.context, &mut hellos, shared);
        if pacer.is_due(now_ns()) {
            pacer.rest();
        } else if captures < CAPTURE_BATCH {
            // SAFETY: two valid pollfds. Returns at once if an event is waiting.
            pacer.waiting(|| unsafe { libc::poll(poll.as_mut_ptr(), 2, POLL_MS) });
        }
    }
}

fn report(shared: &Shared, judged: Judged) {
    if shared
        .judged
        .as_ref()
        .is_some_and(|q| q.push(judged).is_err())
    {
        shared.unreported.fetch_add(1, Relaxed);
    }
}

/// Handles at most one batch, so that a flood of payloads cannot hold up decisions.
fn read_captures(
    ring: &mut RingBuf<MapData>,
    maps: &mut ContextMaps,
    hellos: &mut Reassembler,
    shared: &Shared,
) -> usize {
    for done in 0..CAPTURE_BATCH {
        let Some(item) = ring.next() else { return done };
        let Some((head, data)) = item.split_at_checked(size_of::<Capture>()) else {
            continue;
        };
        // SAFETY: `head` has the size of Capture, which is plain old data.
        let c: Capture = unsafe { std::ptr::read_unaligned(head.as_ptr().cast()) };
        let Some(data) = data.get(..c.len as usize) else {
            continue;
        };
        let info = match c.kind {
            CAPTURE_TCP => hellos.tcp(&c.key, c.first_ns, c.offset as usize, data),
            CAPTURE_QUIC => hellos.quic(&c.key, c.first_ns, data),
            CAPTURE_DNS => {
                let _ = dns::addresses(data, |ip| {
                    write(&shared.map_errors, maps.dns_seen.insert(ip, c.now_ns, 0));
                });
                None
            }
            _ => None,
        };
        if let Some(info) = info {
            write(&shared.map_errors, maps.tls.insert(c.key, info, 0));
        }
    }
    CAPTURE_BATCH
}

fn write<E>(errors: &AtomicU64, r: Result<(), E>) -> bool {
    if r.is_err() {
        errors.fetch_add(1, Relaxed);
    }
    r.is_ok()
}
