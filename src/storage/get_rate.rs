//! 一般GET用の短時間受付枠。同じwriterを使うHTTP(S)入口で共有する。
use super::PUBLIC_GET_WINDOW;
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    time::Instant,
};

#[derive(Default)]
pub(super) struct GetRate {
    events: VecDeque<(Instant, IpAddr)>,
    sources: HashMap<IpAddr, usize>,
}

impl GetRate {
    pub(super) fn admit(
        &mut self,
        source: IpAddr,
        now: Instant,
        total: usize,
        per_source: usize,
    ) -> bool {
        while self
            .events
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= PUBLIC_GET_WINDOW)
        {
            let (_, expired) = self.events.pop_front().expect("remaining event");
            let count = self.sources.get_mut(&expired).expect("admitted source");
            *count -= 1;
            if *count == 0 {
                self.sources.remove(&expired);
            }
        }
        let source = source.to_canonical();
        if self.events.len() >= total
            || self.sources.get(&source).copied().unwrap_or(0) >= per_source
        {
            return false;
        }
        *self.sources.entry(source).or_default() += 1;
        self.events.push_back((now, source));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn public_get_rate_bounds_total_sources_and_window() {
        let now = Instant::now();
        let one = "192.0.2.1".parse().unwrap();
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        let third = "2001:db8::42".parse().unwrap();
        let t = |millis| now + Duration::from_millis(millis);
        let mut rate = GetRate::default();
        assert!(rate.admit(one, now, 3, 2));
        assert!(rate.admit(mapped, t(10), 3, 2));
        assert!(!rate.admit(one, t(20), 3, 2));
        assert!(rate.admit(other, t(30), 3, 2));
        assert!(!rate.admit(third, t(999), 3, 2));
        assert_eq!(rate.sources.len(), 2);
        assert!(rate.admit(third, t(1000), 3, 2));
        assert!(!rate.admit(one, t(1000), 3, 2));
        assert!(rate.admit(one, t(1010), 3, 2));
        assert!(rate.admit(third, t(2001), 3, 2));
        assert_eq!(rate.sources.len(), 2);
        assert_eq!(rate.events.len(), 2);
    }
}
