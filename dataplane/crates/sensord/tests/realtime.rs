//! Needs CAP_SYS_NICE, so run-linux.sh runs it in the privileged container. One test,
//! because the state belongs to the process.
#![cfg(target_os = "linux")]

use sensord::linux::{now_ns, realtime};
use std::time::{Duration, Instant};

fn policy() -> i32 {
    // SAFETY: 0 is the calling thread.
    unsafe { libc::syscall(libc::SYS_sched_getscheduler, 0) as i32 }
}

#[test]
#[ignore = "needs CAP_SYS_NICE"]
fn a_busy_thread_keeps_its_priority_and_a_stuck_one_loses_it() {
    realtime::prepare();
    std::thread::spawn(|| {
        realtime::enable().unwrap();
        assert_eq!(policy(), libc::SCHED_FIFO);

        // Three times the limit, but with rests.
        let mut pacer = realtime::Pacer::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(1000) {
            if pacer.is_due(now_ns()) {
                pacer.rest();
            }
        }
        assert!(realtime::is_on() && policy() == libc::SCHED_FIFO);

        let start = Instant::now();
        while realtime::is_on() && start.elapsed() < Duration::from_secs(3) {
            std::hint::spin_loop();
        }
        println!("stuck thread demoted after {:?}", start.elapsed());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(policy(), libc::SCHED_OTHER);
        assert!(realtime::take_demotion() && !realtime::take_demotion());
    })
    .join()
    .unwrap();
}
