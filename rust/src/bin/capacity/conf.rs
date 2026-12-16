//! The settings file (/etc/auditd-modular/capacity.conf).


#[derive(Clone, Copy)]
pub(crate) struct Conf {
    pub(crate) ceiling: i64,
    pub(crate) warn_pct: i64,
    pub(crate) queue_pct: i64,
    pub(crate) window: i64,
}

pub(crate) fn read_conf(path: &str) -> Conf {
    let mut c = Conf { ceiling: 0, warn_pct: 80, queue_pct: 10, window: 60 };
    if let Ok(text) = std::fs::read_to_string(path) {
        for ln in text.lines() {
            let (k, v) = match ln.split_once('=') {
                Some((k, v)) => (k.trim(), v.split('#').next().unwrap_or("").trim()),
                None => continue,
            };
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let n: i64 = match v.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            match k {
                "ceiling" => c.ceiling = n,
                "warn_pct" => c.warn_pct = n,
                "queue_pct" => c.queue_pct = n,
                "window" => c.window = n,
                _ => {}
            }
        }
    }
    c.window = c.window.max(5);
    // a percentage of 0 would be reached by an idle host (an ALERT every window): out of range keeps the default
    if !(1..=100).contains(&c.warn_pct) {
        eprintln!("{}: warn_pct must be 1-100: using 80", path);
        c.warn_pct = 80;
    }
    if !(1..=100).contains(&c.queue_pct) {
        eprintln!("{}: queue_pct must be 1-100: using 10", path);
        c.queue_pct = 10;
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_limits() {
        let d = std::env::temp_dir().join(format!("acc-cap-{}", std::process::id()));
        let w = |t: &str| {
            std::fs::write(&d, t).unwrap();
            read_conf(d.to_str().unwrap())
        };
        let c = w("ceiling = 2500\nwarn_pct = 0\nqueue_pct = 0\nwindow = 1\n");
        assert_eq!((c.ceiling, c.warn_pct, c.queue_pct, c.window), (2500, 80, 10, 5));
        let c = w("ceiling=10 # c\nwarn_pct=101\nqueue_pct=50\nwindow=x\n");
        assert_eq!((c.ceiling, c.warn_pct, c.queue_pct, c.window), (10, 80, 50, 60));
        let c = w("ceiling = -5\nwarn_pct = 90\n");
        assert_eq!((c.ceiling, c.warn_pct), (0, 90));
        std::fs::remove_file(&d).unwrap();
        let c = read_conf("/nonexistent/capacity.conf");
        assert_eq!((c.ceiling, c.warn_pct, c.queue_pct, c.window), (0, 80, 10, 60));
    }
}
