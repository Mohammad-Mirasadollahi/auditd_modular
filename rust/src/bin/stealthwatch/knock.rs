//! Port knocking: another host is refused at several closed ports and then gets a connection.
//!
//! KNOCK raddr=.. ports=7000,8000,9000 opened=22. Three to ten different ports within ten seconds, then a connection within thirty: a
//! port scan tries more, a client that lost its server tries one again and again. A firewall that drops the packets in silence shows
//! nothing here: then the program that listens for them does (PACKET_LISTENER).
//! Sources: T1205.001 https://attack.mitre.org/techniques/T1205/001/, https://attack.mitre.org/detectionstrategies/DET0302/. The limits are
//! this project's choice.

use std::collections::HashMap;
use std::net::IpAddr;

const PORTS: std::ops::RangeInclusive<usize> = 3..=10;
const WITHIN: f64 = 10.0;
const THEN: f64 = 30.0;
const MAX: usize = 4096;

#[derive(Default)]
pub(crate) struct Knocks(HashMap<IpAddr, Vec<(f64, u16)>>);

impl Knocks {
    pub(crate) fn hit(&mut self, from: IpAddr, port: u16, refused: bool, t: f64) -> Option<String> {
        if from.is_loopback() {
            return None;
        }
        if refused {
            if self.0.len() >= MAX {
                self.0.retain(|_, v| v.last().map_or(false, |x| t - x.0 < THEN));
                if self.0.len() >= MAX {
                    self.0.clear();
                }
            }
            let v = self.0.entry(from).or_default();
            if v.len() <= *PORTS.end() * 2 {
                v.push((t, port));
            }
            v.retain(|x| t - x.0 < THEN + WITHIN);
            return None;
        }
        let v = self.0.remove(&from)?;
        let last = v.last()?.0;
        let mut ports: Vec<u16> = Vec::new();
        v.iter().filter(|x| last - x.0 <= WITHIN).for_each(|x| if !ports.contains(&x.1) { ports.push(x.1) });
        if t - last > THEN || !PORTS.contains(&ports.len()) {
            return None;
        }
        Some(format!("KNOCK raddr={} ports={} opened={}", from, ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","), port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knocks() {
        let a: IpAddr = "192.0.2.7".parse().unwrap();
        let go = |ports: &[u16], wait: f64| {
            let mut k = Knocks::default();
            ports.iter().enumerate().for_each(|(i, p)| assert!(k.hit(a, *p, true, i as f64 / 10.0).is_none()));
            k.hit(a, 22, false, ports.len() as f64 / 10.0 + wait)
        };
        assert_eq!(go(&[7000, 8000, 9000], 1.0).unwrap(), "KNOCK raddr=192.0.2.7 ports=7000,8000,9000 opened=22");
        assert!(go(&[7000, 8000], 1.0).is_none() && go(&[7000, 7000, 7000, 7000], 1.0).is_none() && go(&[1, 2, 3], 60.0).is_none());
        assert!(go(&(1..=30).collect::<Vec<u16>>(), 1.0).is_none(), "a scan");
        assert!(Knocks::default().hit(a, 22, false, 1.0).is_none());
    }
}
