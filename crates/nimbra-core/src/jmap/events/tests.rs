use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{SETTLE_MOST, SETTLE_QUIET, Watch};

/// Announces `count` changes, `gap` apart, from another thread.
fn burst(watch: &Arc<Watch>, count: usize, gap: Duration) -> std::thread::JoinHandle<()> {
    let watch = watch.clone();
    std::thread::spawn(move || {
        for _ in 0..count {
            std::thread::sleep(gap);
            watch.announce();
        }
    })
}

#[test]
fn a_burst_of_changes_settles_into_one_wake() {
    let watch = Arc::new(Watch::default());
    watch.announce();
    let more = burst(&watch, 3, SETTLE_QUIET / 10);
    let began = Instant::now();
    let state = watch.settle(watch.state.lock().unwrap(), None);
    let announced = state.announced;
    drop(state);
    more.join().unwrap();
    // All four unless the machine stalls past `SETTLE_QUIET` between two of them.
    assert!(announced > 1, "the burst is taken in one wake: {announced}");
    assert!(began.elapsed() < SETTLE_MOST * 3, "{:?}", began.elapsed());
}

#[test]
fn settling_is_bounded_however_long_changes_keep_coming() {
    let watch = Arc::new(Watch::default());
    watch.announce();
    let more = burst(&watch, 40, SETTLE_QUIET / 4);
    let began = Instant::now();
    let state = watch.settle(watch.state.lock().unwrap(), None);
    let waited = began.elapsed();
    let announced = state.announced;
    drop(state);
    more.join().unwrap();
    assert!(waited < SETTLE_MOST + SETTLE_QUIET * 3, "{waited:?}");
    assert!(
        announced < 41,
        "the wake does not wait for the whole stream"
    );
}

#[test]
fn settling_never_passes_the_deadline_nor_waits_when_stopped() {
    let watch = Watch::default();
    let began = Instant::now();
    drop(watch.settle(watch.state.lock().unwrap(), Some(began)));
    assert!(began.elapsed() < SETTLE_QUIET, "{:?}", began.elapsed());

    watch.stop();
    let began = Instant::now();
    drop(watch.settle(watch.state.lock().unwrap(), None));
    assert!(began.elapsed() < SETTLE_QUIET, "{:?}", began.elapsed());
}
