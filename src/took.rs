//! How long the checks of each service took, for a line in the log every minute.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const EVERY: Duration = Duration::from_secs(60);
/// The upper ends of the groups, in milliseconds. The last one also takes what is slower.
const GROUPS: [u16; 14] = [1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 75, 100, 150, 250];

/// How many checks took at most so many milliseconds. Groups without any are left out.
pub type Times = Vec<(u16, u32)>;

#[derive(Default)]
pub struct Took(Mutex<Minute>);

#[derive(Default)]
struct Minute {
    began: Option<Instant>,
    services: HashMap<String, [u32; GROUPS.len()]>,
}

impl Took {
    /// Counts a check. Once a minute it returns what was counted before, so nothing has to run in
    /// the background. The rest of a minute waits for the next request.
    pub fn add(&self, service: &str, took: Duration, now: Instant) -> Vec<(String, Times)> {
        let mut minute = self.0.lock().unwrap();
        let mut over = HashMap::new();
        if now - *minute.began.get_or_insert(now) >= EVERY {
            over = std::mem::take(&mut minute.services);
            minute.began = Some(now);
        }
        let group = GROUPS
            .iter()
            .position(|end| took <= Duration::from_millis(u64::from(*end)))
            .unwrap_or(GROUPS.len() - 1);
        if let Some(counts) = minute.services.get_mut(service) {
            counts[group] += 1;
        } else {
            let mut counts = [0; GROUPS.len()];
            counts[group] = 1;
            minute.services.insert(service.to_owned(), counts);
        }
        drop(minute);
        over.into_iter()
            .map(|(service, counts)| {
                let times = GROUPS.into_iter().zip(counts).filter(|(_, n)| *n > 0);
                (service, times.collect())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minute_is_reported_with_the_first_check_after_it() {
        let (took, start) = (Took::default(), Instant::now());
        let ms = Duration::from_millis;
        for (service, time) in [
            ("shop", ms(0)),
            ("shop", ms(5)),
            ("shop", Duration::from_micros(5001)),
            ("blog", ms(9000)),
            ("shop", ms(1)),
        ] {
            assert!(took.add(service, time, start).is_empty());
        }
        assert!(took.add("shop", ms(1), start + EVERY - ms(1)).is_empty());
        let mut over = took.add("shop", ms(40), start + EVERY);
        over.sort();
        assert_eq!(
            over,
            [
                ("blog".to_owned(), vec![(250, 1)]),
                ("shop".to_owned(), vec![(1, 3), (5, 1), (7, 1)]),
            ]
        );
        assert!(took.add("shop", ms(1), start + EVERY + ms(1)).is_empty());
        assert_eq!(
            took.add("shop", ms(1), start + 2 * EVERY),
            [("shop".to_owned(), vec![(1, 1), (50, 1)])]
        );
    }
}
