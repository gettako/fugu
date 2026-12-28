//! Addresses that are shut out of a service for a while because many of their requests matched a
//! rule. The list is kept in memory only; the policy can carry bans over a restart.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

/// This many matches within `WINDOW` start a ban.
const HITS: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);
/// The most addresses to keep, so a crowd of attackers cannot exhaust the memory. While the table
/// is full, others are not counted, but each of their requests is still inspected.
const ADDRESSES: usize = 10_000;

#[derive(Default)]
pub struct Bans(Mutex<HashMap<(String, IpAddr), Entry>>);

enum Entry {
    /// When the recent matches happened.
    Counting(Vec<Instant>),
    Banned {
        until: Instant,
        id: String,
    },
}

impl Entry {
    fn over(&self, now: Instant) -> bool {
        match self {
            Self::Counting(hits) => hits.iter().all(|hit| now - *hit >= WINDOW),
            Self::Banned { until, .. } => now >= *until,
        }
    }
}

impl Bans {
    /// The id of the ban this address is under, and how much longer it lasts.
    pub fn find(&self, service: &str, ip: IpAddr, now: Instant) -> Option<(String, Duration)> {
        match self.0.lock().unwrap().get(&key(service, ip)) {
            Some(Entry::Banned { until, id }) if now < *until => Some((id.clone(), *until - now)),
            _ => None,
        }
    }

    /// Counts a match. Returns whether it starts a ban, which then has this id.
    pub fn hit(&self, service: &str, ip: IpAddr, length: Duration, id: &str, now: Instant) -> bool {
        let key = key(service, ip);
        let mut entries = self.0.lock().unwrap();
        if entries.len() >= ADDRESSES && !entries.contains_key(&key) {
            entries.retain(|_, entry| !entry.over(now));
            if entries.len() >= ADDRESSES {
                return false;
            }
        }
        let entry = entries
            .entry(key)
            .or_insert_with(|| Entry::Counting(Vec::new()));
        if entry.over(now) {
            *entry = Entry::Counting(Vec::new());
        }
        // Requests that were already on their way when the ban began do not start another.
        let Entry::Counting(hits) = entry else {
            return false;
        };
        hits.retain(|hit| now - *hit < WINDOW);
        hits.push(now);
        if hits.len() < HITS {
            return false;
        }
        *entry = Entry::Banned {
            until: now + length,
            id: id.to_owned(),
        };
        true
    }

    /// Forgets the addresses for which `keep` is false. It gets the service, and the id of a ban.
    pub fn retain(&self, keep: impl Fn(&str, Option<&str>) -> bool) {
        self.0.lock().unwrap().retain(|(service, _), entry| {
            let id = match entry {
                Entry::Banned { id, .. } => Some(id.as_str()),
                Entry::Counting(_) => None,
            };
            keep(service, id)
        });
    }
}

fn key(service: &str, ip: IpAddr) -> (String, IpAddr) {
    (service.to_owned(), who(ip))
}

/// One visitor usually has a whole IPv6 /64, so its first address stands for all of it.
pub fn who(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64).into(),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Returns whether one of the hits started a ban.
    fn hits(bans: &Bans, from: &str, count: usize, now: Instant) -> bool {
        (0..count).any(|_| bans.hit("shop", ip(from), HOUR, "id", now))
    }

    #[test]
    fn the_tenth_hit_within_a_minute_starts_a_ban_that_ends() {
        let (bans, start) = (Bans::default(), Instant::now());
        assert!(!hits(&bans, "192.0.2.1", 9, start));
        assert_eq!(bans.find("shop", ip("192.0.2.1"), start), None);

        let tenth = start + Duration::from_secs(59);
        assert!(hits(&bans, "192.0.2.1", 1, tenth));
        assert!(!hits(&bans, "192.0.2.1", 20, tenth), "banned twice");
        let at = |now| bans.find("shop", ip("192.0.2.1"), now);
        assert_eq!(at(tenth + HOUR - WINDOW), Some(("id".into(), WINDOW)));
        assert_eq!(at(tenth + HOUR), None);
        assert!(!hits(&bans, "192.0.2.1", 9, tenth + HOUR), "starts anew");
        assert!(hits(&bans, "192.0.2.1", 1, tenth + HOUR));
    }

    #[test]
    fn slow_hits_do_not_add_up() {
        let (bans, start) = (Bans::default(), Instant::now());
        for i in 0..50 {
            assert!(!hits(&bans, "192.0.2.1", 1, start + i * WINDOW / 9));
        }
    }

    #[test]
    fn a_ban_holds_for_one_address_and_service() {
        let (bans, now) = (Bans::default(), Instant::now());
        assert!(hits(&bans, "192.0.2.1", 10, now));
        assert_eq!(bans.find("shop", ip("192.0.2.2"), now), None);
        assert_eq!(bans.find("blog", ip("192.0.2.1"), now), None);
        // The same address, as a socket for both IP versions shows it.
        assert!(bans.find("shop", ip("::ffff:192.0.2.1"), now).is_some());
        assert_eq!(bans.find("shop", ip("::ffff:192.0.2.2"), now), None);
    }

    #[test]
    fn an_ipv6_network_counts_as_one_visitor() {
        let (bans, now) = (Bans::default(), Instant::now());
        assert!(!hits(&bans, "2001:db8::1", 9, now));
        assert!(hits(&bans, "2001:db8::2", 1, now));
        assert!(bans.find("shop", ip("2001:db8::ffff:1"), now).is_some());
        assert_eq!(bans.find("shop", ip("2001:db8:0:1::1"), now), None);
    }

    #[test]
    fn the_table_stays_bounded_and_makes_room_again() {
        let (bans, now) = (Bans::default(), Instant::now());
        assert!(hits(&bans, "192.0.2.1", 10, now));
        for i in 0..ADDRESSES as u32 + 100 {
            let from = IpAddr::from((0x0a00_0000 + i).to_be_bytes());
            bans.hit("shop", from, HOUR, "id", now);
        }
        assert_eq!(bans.0.lock().unwrap().len(), ADDRESSES);
        assert!(bans.find("shop", ip("192.0.2.1"), now).is_some());

        assert!(hits(&bans, "192.0.2.9", 10, now + WINDOW));
        assert_eq!(bans.0.lock().unwrap().len(), 2);
    }
}
