//! Where the acts of processes in containers come from. Two sensors tell the same events (kernel.rs, `Event`), and watch.rs does not know which one it is:
//! - `kernel`: probes of our own through tracefs, with arguments by name: Linux 6.6 with BTF; nothing else is needed;
//! - `tetragon`: the log of Tetragon (https://tetragon.io), for older kernels, with the policies in containers/tetragon/.

use auditd_modular::audit_text;
use auditd_modular::tracefs::Changed;
use crate::kernel::{Event, Kernel, Spaces};
use crate::tetragon::Tetragon;

pub(crate) trait Sensor {
    fn name(&self) -> &'static str;
    /// The namespaces of the host.
    fn host(&self) -> Spaces;
    /// Which of its probes this kernel does not have.
    fn missing(&self) -> Vec<&'static str> {
        Vec::new()
    }
    /// Once in a while: switches on again what somebody has switched off; knows drivers that were loaded since.
    fn restore(&mut self) -> Changed {
        Changed::default()
    }
    /// What the watcher has to say about it, as lines for emit(). To be called after restore().
    fn notes(&mut self) -> Vec<String> {
        Vec::new()
    }
    /// Waits for something that has to be looked at now, or `ms`. Whether rest() should be read at once: a buffer is full.
    fn wait(&mut self, ms: i32) -> bool;
    /// What has to be looked at while the process is still there.
    fn heard(&mut self) -> Vec<Event>;
    /// Adds what happened besides, and puts all in the order of time. To be called after heard(): then nothing is missing that happened before.
    fn rest(&mut self, heard: &mut Vec<Event>);
    /// The same at the end: also what is kept back for something that could belong before it.
    fn last(&mut self, heard: &mut Vec<Event>) {
        self.rest(heard);
    }
    /// Whether events were lost since the last call.
    fn missed(&mut self) -> bool;
    /// How many were lost since the start.
    fn overruns(&self) -> u64;
    fn close(&mut self);
}

/// `which`: auto, kernel, tetragon, off. `log`: of Tetragon.
pub(crate) fn open(which: &str, log: &str) -> Result<Box<dyn Sensor>, String> {
    let kernel = || Kernel::open().map(|k| Box::new(k) as Box<dyn Sensor>).map_err(|e| format!("tracefs: {}", audit_text(e.to_string().as_bytes())));
    let tetragon = || Tetragon::open(log).map(|t| Box::new(t) as Box<dyn Sensor>).map_err(|e| format!("tetragon: {}", audit_text(e.to_string().as_bytes())));
    match which {
        "kernel" => kernel(),
        "tetragon" => tetragon(),
        "off" => Err("switched off".into()),
        _ => kernel().or_else(|k| tetragon().map_err(|t| format!("{}; {}", k, t))),
    }
}

/// None there is: only the engines and Kubernetes are heard.
pub(crate) struct Nothing;

impl Sensor for Nothing {
    fn name(&self) -> &'static str {
        "none"
    }
    fn host(&self) -> Spaces {
        Spaces::of_host().unwrap_or_default()
    }
    fn wait(&mut self, ms: i32) -> bool {
        auditd_modular::sleep_s(ms as f64 / 1000.0);
        false
    }
    fn heard(&mut self) -> Vec<Event> {
        Vec::new()
    }
    fn rest(&mut self, _: &mut Vec<Event>) {}
    fn missed(&mut self) -> bool {
        false
    }
    fn overruns(&self) -> u64 {
        0
    }
    fn close(&mut self) {}
}
