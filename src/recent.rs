//! The verdicts on requests the engine refused a moment ago. A scanner sends the same attack again
//! and again, and each repeat would take a check from the engine that honest visitors wait for.
//!
//! Only refusals are kept: a remembered allow would let a request pass that the engine never saw.

use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash, Hasher, RandomState},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use hyper::{HeaderMap, Method, Version};

use crate::rules::Rule;

/// Long enough for a scanner's burst, short enough that a change of CrowdSec's rules soon counts.
const KEEP: Duration = Duration::from_secs(5);
/// A verdict holds up to a few kilobytes of rule names.
const MOST: usize = 256;

/// What the engine reads of a request. Two requests with the same parts get the same verdict.
pub struct Request<'a> {
    pub service: &'a str,
    pub client_ip: IpAddr,
    pub method: &'a Method,
    pub uri: &'a str,
    pub version: Version,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

#[derive(Default)]
pub struct Recent {
    /// With a key of its own, so nobody can make a request that takes the place of another.
    hasher: RandomState,
    refused: Mutex<Refused>,
}

#[derive(Default)]
struct Refused {
    by_key: HashMap<u64, (Instant, Vec<Rule>)>,
    newest: Option<Instant>,
}

impl Recent {
    /// Whether something was refused in the last seconds. When not, everything kept is let go.
    pub fn is_empty(&self, now: Instant) -> bool {
        let mut refused = self.refused.lock().unwrap();
        if refused
            .newest
            .is_some_and(|at| now.duration_since(at) >= KEEP)
        {
            *refused = Refused::default();
        }
        refused.by_key.is_empty()
    }

    pub fn key(&self, request: &Request) -> u64 {
        let mut hasher = self.hasher.build_hasher();
        request.service.hash(&mut hasher);
        request.client_ip.hash(&mut hasher);
        request.method.hash(&mut hasher);
        request.uri.hash(&mut hasher);
        request.version.hash(&mut hasher);
        for (name, value) in request.headers {
            name.hash(&mut hasher);
            value.hash(&mut hasher);
        }
        request.body.hash(&mut hasher);
        hasher.finish()
    }

    /// The rules that matched when the same request was refused, unless that was too long ago.
    pub fn find(&self, key: u64, now: Instant) -> Option<Vec<Rule>> {
        let mut refused = self.refused.lock().unwrap();
        match refused.by_key.get(&key) {
            Some((at, rules)) if now.duration_since(*at) < KEEP => Some(rules.clone()),
            Some(_) => {
                refused.by_key.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Keeps a refusal, unless the memory for them is full of recent ones.
    pub fn keep(&self, key: u64, rules: Vec<Rule>, now: Instant) {
        let mut refused = self.refused.lock().unwrap();
        if refused.by_key.len() >= MOST {
            refused
                .by_key
                .retain(|_, (at, _)| now.duration_since(*at) < KEEP);
        }
        if refused.by_key.len() < MOST {
            refused.by_key.insert(key, (now, rules));
            refused.newest = Some(now);
        }
    }

    /// Called with each new policy, which can change what is refused.
    pub fn clear(&self) {
        *self.refused.lock().unwrap() = Refused::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request<'a>(uri: &'a str, headers: &'a HeaderMap) -> Request<'a> {
        Request {
            service: "shop",
            client_ip: "192.0.2.1".parse().unwrap(),
            method: &Method::GET,
            uri,
            version: Version::HTTP_11,
            headers,
            body: b"",
        }
    }

    fn rule() -> Vec<Rule> {
        vec![Rule {
            name: "native_rule:942100".into(),
            variables: Vec::new(),
            cut: false,
        }]
    }

    #[test]
    fn a_refusal_is_kept_for_a_few_seconds() {
        let (recent, headers, now) = (Recent::default(), HeaderMap::new(), Instant::now());
        let key = recent.key(&request("/a", &headers));
        assert_eq!(recent.find(key, now), None);
        recent.keep(key, rule(), now);
        assert_eq!(recent.find(key, now + KEEP / 2), Some(rule()));
        assert!(!recent.is_empty(now + KEEP / 2));
        assert!(recent.is_empty(now + KEEP), "an old refusal is let go");
        assert_eq!(recent.find(key, now), None);
    }

    #[test]
    fn every_part_the_engine_reads_makes_another_request() {
        let recent = Recent::default();
        let mut headers = HeaderMap::new();
        let key = recent.key(&request("/a", &headers));
        assert_eq!(key, recent.key(&request("/a", &headers)));
        assert_ne!(key, recent.key(&request("/b", &headers)));
        let mut other = request("/a", &headers);
        other.service = "blog";
        assert_ne!(key, recent.key(&other));
        let mut other = request("/a", &headers);
        other.client_ip = "192.0.2.2".parse().unwrap();
        assert_ne!(key, recent.key(&other));
        let mut other = request("/a", &headers);
        other.method = &Method::POST;
        assert_ne!(key, recent.key(&other));
        let mut other = request("/a", &headers);
        other.version = Version::HTTP_10;
        assert_ne!(key, recent.key(&other));
        let mut other = request("/a", &headers);
        other.body = b"x";
        assert_ne!(key, recent.key(&other));
        headers.insert("x-a", "1".parse().unwrap());
        assert_ne!(key, recent.key(&request("/a", &headers)));
    }

    #[test]
    fn a_full_memory_makes_room_only_from_old_refusals() {
        let (recent, now) = (Recent::default(), Instant::now());
        for key in 0..MOST as u64 {
            recent.keep(key, Vec::new(), now);
        }
        recent.keep(u64::MAX, Vec::new(), now);
        assert_eq!(
            recent.find(u64::MAX, now),
            None,
            "a recent one was pushed out"
        );
        assert!(recent.find(0, now).is_some());
        recent.keep(u64::MAX, Vec::new(), now + KEEP);
        assert!(recent.find(u64::MAX, now + KEEP).is_some());
        assert_eq!(recent.refused.lock().unwrap().by_key.len(), 1);
    }

    #[test]
    fn clear_forgets_everything() {
        let recent = Recent::default();
        let now = Instant::now();
        recent.keep(1, rule(), now);
        recent.clear();
        assert!(recent.is_empty(now));
    }
}
