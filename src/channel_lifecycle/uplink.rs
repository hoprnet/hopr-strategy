//! Tells an outage of this node's own uplink from its peers going away.
//!
//! While the uplink is down, every probe and loopback is lost locally. The graph
//! keeps counting those losses for minutes after the uplink is back, so channel
//! peers that are perfectly healthy read as dead, and the node's peers are still
//! being re-dialled. Neither the quality scores nor the connectivity snapshot say
//! anything about a peer then.
//!
//! Peers do not all leave together. When the connected-peer count falls below a
//! quarter of what it recently was, the cause is local.

use std::time::{Duration, Instant};

/// How often the strategy samples the connected-peer count between ticks.
///
/// An outage shorter than a tick leaves no trace in a per-tick snapshot, and the
/// transport needs some ten seconds without connectivity before it drops its peers.
pub(crate) const UPLINK_SAMPLE_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(5)
};

/// Notices when this node loses most of its peers at once.
///
/// The baseline follows the count slowly in both directions, an eighth of the gap
/// per sample. A burst of connections that comes and goes within a sample or two
/// can therefore not lift it far enough to make the honest peers look like a
/// remnant. Whoever wants to fake an outage has to keep several times the node's
/// peer count connected over several samples, each time, and gains only that
/// low-quality channels stay open for the length of the hold.
#[derive(Debug, Default)]
pub(crate) struct UplinkWatch {
    /// Recent normal connected-peer count, smoothed over the last samples.
    baseline: usize,
    /// When the current outage was first seen.
    cut_off_since: Option<Instant>,
    /// Last sample at which the node was cut off.
    cut_off_at: Option<Instant>,
}

impl UplinkWatch {
    /// A lasting loss of most peers stops reading as an outage after this long and
    /// becomes the new normal, so the hold can never last forever.
    const MAX_OUTAGE: Duration = Duration::from_hours(24);
    /// Below this many peers the count is too small to tell an outage from churn.
    const MIN_BASELINE: usize = 8;

    /// Records one sample of the connected-peer count; returns `true` when it starts a new outage.
    pub(crate) fn note(&mut self, connected: usize, now: Instant) -> bool {
        let cut_off = self.baseline >= Self::MIN_BASELINE && connected * 4 < self.baseline;
        if cut_off {
            let new_outage = self.cut_off_since.is_none();
            let since = *self.cut_off_since.get_or_insert(now);
            if now.duration_since(since) <= Self::MAX_OUTAGE {
                self.cut_off_at = Some(now);
                return new_outage;
            }
            // Cut off for too long: this is how many peers there are now.
            self.baseline = connected;
            self.cut_off_since = None;
            return false;
        }
        self.cut_off_since = None;
        self.baseline = if connected >= self.baseline {
            self.baseline + (connected - self.baseline).div_ceil(8)
        } else {
            self.baseline - (self.baseline - connected).div_ceil(8)
        };
        false
    }

    /// `true` when the node was cut off within the last `hold`. A zero `hold` never holds.
    pub(crate) fn cut_off_within(&self, hold: Duration, now: Instant) -> bool {
        self.cut_off_at.is_some_and(|at| now.duration_since(at) < hold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLD: Duration = Duration::from_mins(5);

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// A watch that has seen `connected` peers for long enough to take it as normal.
    fn settled(connected: usize, now: Instant) -> UplinkWatch {
        let mut watch = UplinkWatch::default();
        for _ in 0..100 {
            assert!(!watch.note(connected, now));
        }
        assert_eq!(watch.baseline, connected);
        watch
    }

    #[test]
    fn losing_most_peers_at_once_should_read_as_an_outage_until_the_hold_ends() {
        let t0 = Instant::now();
        let mut watch = settled(190, t0);
        assert!(watch.note(19, t0 + secs(15)), "a new outage is reported once");
        assert!(!watch.note(19, t0 + secs(20)), "the same outage is not reported again");
        assert!(!watch.note(185, t0 + secs(40)));
        assert!(
            watch.cut_off_within(HOLD, t0 + secs(200)),
            "held for five minutes after the last cut-off sample"
        );
        assert!(!watch.cut_off_within(HOLD, t0 + secs(20) + HOLD));
        assert!(watch.note(10, t0 + secs(600)), "a later outage is reported again");
    }

    #[test]
    fn peers_leaving_gradually_should_not_read_as_an_outage() {
        let t0 = Instant::now();
        let mut watch = settled(190, t0);
        for (i, connected) in [190usize, 170, 150, 130, 110, 95, 80, 70, 60, 50]
            .into_iter()
            .enumerate()
        {
            assert!(!watch.note(connected, t0 + secs(5 * i as u64)), "{connected} peers");
        }
        assert!(!watch.cut_off_within(HOLD, t0 + secs(60)));
    }

    #[test]
    fn a_node_with_few_peers_should_never_read_as_cut_off() {
        let mut watch = UplinkWatch::default();
        let t0 = Instant::now();
        assert!(!watch.note(5, t0));
        assert!(!watch.note(0, t0 + secs(5)));
        assert!(!watch.cut_off_within(HOLD, t0 + secs(6)));
    }

    #[test]
    fn a_lasting_loss_of_peers_should_become_the_new_normal() {
        let t0 = Instant::now();
        let mut watch = settled(190, t0);
        assert!(watch.note(40, t0 + secs(5)));
        let late = t0 + secs(5) + UplinkWatch::MAX_OUTAGE + secs(5);
        assert!(!watch.note(40, late - secs(10)), "still the same outage");
        assert!(!watch.note(40, late), "accepted as the new normal");
        assert!(
            !watch.cut_off_within(HOLD, late + HOLD),
            "the hold ends once the loss is the new normal"
        );
        assert!(!watch.note(35, late + secs(5)), "40 peers is the baseline now");
    }

    #[test]
    fn a_zero_hold_should_never_hold() {
        let t0 = Instant::now();
        let mut watch = settled(190, t0);
        assert!(watch.note(0, t0 + secs(5)));
        assert!(!watch.cut_off_within(Duration::ZERO, t0 + secs(5)));
    }

    #[test]
    fn a_short_burst_of_extra_peers_should_not_read_as_an_outage_when_it_ends() {
        let t0 = Instant::now();
        let mut watch = settled(100, t0);
        for i in 1..=2 {
            assert!(!watch.note(1000, t0 + secs(5 * i)), "the burst arrives");
        }
        assert!(
            !watch.note(100, t0 + secs(15)),
            "the burst leaves, the honest peers remain"
        );
        assert!(!watch.cut_off_within(HOLD, t0 + secs(16)));
    }
}
