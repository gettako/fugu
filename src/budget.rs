//! Limits the memory for requests that are still sending a body.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

use crate::{ban::who, proxy::READ_BUFFER};

const TOTAL: usize = 64 * 1024 * 1024;
/// Keeps one visitor from using up the memory for all others.
const PER_VISITOR: usize = 8 * 1024 * 1024;
/// What a request costs before its headers and body: the read buffer of its connection, and a
/// rough allowance for the rest.
const REQUEST: usize = READ_BUFFER + 16 * 1024;

#[derive(Default)]
pub struct Budget(Mutex<Used>);

#[derive(Default)]
struct Used {
    total: usize,
    visitors: HashMap<IpAddr, usize>,
}

/// What one request holds. It is given back on drop.
pub struct Share {
    budget: Arc<Budget>,
    visitor: IpAddr,
    fixed: usize,
    bytes: usize,
}

impl Budget {
    pub fn share(self: &Arc<Self>, ip: IpAddr, headers: usize) -> Share {
        Share {
            budget: self.clone(),
            visitor: who(ip),
            fixed: REQUEST + headers,
            bytes: 0,
        }
    }
}

impl Share {
    /// Changes the share to this much of a body, or changes nothing and returns false when there
    /// is no room for more.
    pub fn hold(&mut self, body: usize) -> bool {
        let wanted = self.fixed + body;
        let mut used = self.budget.0.lock().unwrap();
        let visitor = used.visitors.get(&self.visitor).copied().unwrap_or(0);
        let total = used.total - self.bytes + wanted;
        let visitor = visitor - self.bytes + wanted;
        if wanted > self.bytes && (total > TOTAL || visitor > PER_VISITOR) {
            return false;
        }
        used.total = total;
        used.visitors.insert(self.visitor, visitor);
        self.bytes = wanted;
        true
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut used = self.budget.0.lock().unwrap();
        used.total -= self.bytes;
        let left = used.visitors[&self.visitor] - self.bytes;
        if left == 0 {
            used.visitors.remove(&self.visitor);
        } else {
            used.visitors.insert(self.visitor, left);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn one_visitor_cannot_use_up_the_budget() {
        let budget = Arc::<Budget>::default();
        let mut first = budget.share(ip(1), 0);
        assert!(first.hold(PER_VISITOR - REQUEST));
        assert!(!budget.share(ip(1), 0).hold(0));
        assert!(!first.hold(PER_VISITOR), "a share grows past the limit");
        assert!(budget.share(ip(2), 0).hold(0));

        assert!(first.hold(0), "a share can always shrink");
        assert!(budget.share(ip(1), 0).hold(0));
        assert!(first.hold(PER_VISITOR - REQUEST));

        drop(first);
        assert!(budget.share(ip(1), 0).hold(0));
    }

    #[test]
    fn all_visitors_together_stay_within_the_total() {
        let budget = Arc::<Budget>::default();
        let mut shares = Vec::new();
        for i in 0..20 {
            let mut share = budget.share(ip(i), 0);
            if share.hold(PER_VISITOR - REQUEST) {
                shares.push(share);
            }
        }
        assert_eq!(shares.len(), TOTAL / PER_VISITOR);

        shares.clear();
        let used = budget.0.lock().unwrap();
        assert_eq!((used.total, used.visitors.len()), (0, 0));
    }

    #[test]
    fn headers_count_too() {
        let budget = Arc::<Budget>::default();
        assert!(!budget.share(ip(1), PER_VISITOR).hold(0));
    }
}
