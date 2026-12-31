//! Addresses under a name, such as those of one country, for rules to take. A country can have
//! 100,000 ranges, so they come packed, and an address is found without reading them all.

use std::net::IpAddr;

use serde::Deserialize;

/// Ranges in order, with their first and last address. Of IPv6 only the first half counts, as one
/// visitor usually has all of a /64.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct List {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u64, u64)>,
}

impl List {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => found(&self.v4, ip.to_bits()),
            IpAddr::V6(ip) => found(&self.v6, (ip.to_bits() >> 64) as u64),
        }
    }
}

fn found<T: Copy + Ord>(ranges: &[(T, T)], at: T) -> bool {
    let next = ranges.partition_point(|(first, _)| *first <= at);
    next.checked_sub(1).is_some_and(|i| at <= ranges[i].1)
}

impl TryFrom<String> for List {
    type Error = &'static str;

    /// Base64 of LEB128 numbers: how many IPv4 ranges there are, then two for each range, IPv4
    /// first. These are the addresses between it and the one before, and its size less one.
    fn try_from(text: String) -> Result<Self, Self::Error> {
        const BROKEN: &str = "a list is broken";
        let bytes = base64(&text).ok_or(BROKEN)?;
        let mut rest = bytes.as_slice();
        let count = number(&mut rest).ok_or(BROKEN)?;
        let mut v4 = Vec::new();
        for _ in 0..count {
            let (first, last) = range(&mut rest, v4.last().copied()).ok_or(BROKEN)?;
            v4.push((first, last));
            u32::try_from(last).map_err(|_| BROKEN)?;
        }
        let mut v6 = Vec::new();
        while !rest.is_empty() {
            v6.push(range(&mut rest, v6.last().copied()).ok_or(BROKEN)?);
        }
        v6.shrink_to_fit();
        #[allow(clippy::cast_possible_truncation)] // checked above
        let v4 = v4.iter().map(|(a, b)| (*a as u32, *b as u32)).collect();
        Ok(Self { v4, v6 })
    }
}

fn range(rest: &mut &[u8], before: Option<(u64, u64)>) -> Option<(u64, u64)> {
    let from = match before {
        Some((_, last)) => last.checked_add(1)?,
        None => 0,
    };
    let first = from.checked_add(number(rest)?)?;
    Some((first, first.checked_add(number(rest)?)?))
}

fn number(rest: &mut &[u8]) -> Option<u64> {
    let mut number = 0;
    for shift in (0..64).step_by(7) {
        let (byte, after) = rest.split_first()?;
        *rest = after;
        let bits = u64::from(byte & 0x7f);
        if bits << shift >> shift != bits {
            return None;
        }
        number |= bits << shift;
        if byte & 0x80 == 0 {
            return Some(number);
        }
    }
    None
}

/// Without padding.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    let (mut held, mut bits) = (0_u32, 0);
    for c in text.bytes() {
        let six = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        held = held << 6 | u32::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits & 0xff) as u8);
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(text: &str) -> Result<List, &'static str> {
        text.to_owned().try_into()
    }

    #[test]
    fn an_address_is_found_at_the_ends_of_a_range() {
        // 0.0.0.0, 203.0.113.0/24, 255.255.255.255, ::/64 and 2001:db8::/47
        let list = list("AwAA/+GB2Az/Af+b/qcDAAAA//////+2w4Ag//8H").unwrap();
        for (ip, inside) in [
            ("0.0.0.0", true),
            ("0.0.0.1", false),
            ("203.0.112.255", false),
            ("203.0.113.0", true),
            ("::ffff:203.0.113.255", true),
            ("203.0.114.0", false),
            ("255.255.255.255", true),
            ("::1", true),
            ("0:0:0:1::", false),
            ("2001:db7:ffff:ffff:ffff::", false),
            ("2001:db8::", true),
            ("2001:db8:1:ffff:ffff::", true),
            ("2001:db8:2::", false),
        ] {
            assert_eq!(list.contains(ip.parse().unwrap()), inside, "{ip}");
        }
    }

    #[test]
    fn an_empty_list_has_nobody() {
        assert!(!list("AA").unwrap().contains("0.0.0.0".parse().unwrap()));
    }

    #[test]
    fn a_broken_list_is_refused() {
        for (text, why) in [
            ("", "no count"),
            ("AQ", "a range is missing"),
            ("AQA", "half a range"),
            ("AA==", "padding"),
            ("A-", "another alphabet"),
            ("Af////8PAQ", "an IPv4 range past the last address"),
            ("//////////////8", "a number that never ends"),
            ("AP///////////wEB", "an IPv6 range past the last address"),
        ] {
            assert!(list(text).is_err(), "{why}");
        }
    }
}
