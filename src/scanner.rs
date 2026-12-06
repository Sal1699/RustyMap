use crate::rate::AdaptiveLimiter;
use crate::target::Target;
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Global retry budget for the connect-scan path. Set by main from --max-retries.
static MAX_RETRIES: AtomicU8 = AtomicU8::new(0);

pub fn max_retries() -> u8 {
    MAX_RETRIES.load(Ordering::Relaxed)
}

pub fn set_max_retries(n: u8) {
    MAX_RETRIES.store(n, Ordering::Relaxed);
}

/// Optional proxy chain (--proxies). When set, every TCP connect probe
/// walks this chain before reaching the final target.
static PROXY_CHAIN: once_cell::sync::OnceCell<Vec<crate::proxy::ProxyKind>> =
    once_cell::sync::OnceCell::new();

pub fn set_proxy_chain(chain: Vec<crate::proxy::ProxyKind>) {
    let _ = PROXY_CHAIN.set(chain);
}

/// Optional GLOBAL fd budget for parallel-host sweeps (opt-in `--host-parallel`).
/// When set, every default-path connect probe — across ALL concurrently-scanned
/// hosts — draws a permit from this single shared semaphore, so raising host
/// concurrency can never exceed the OS fd ceiling (lab bug-09 EMFILE). Unset
/// (the default) → `None` → no throttle and the connect path is byte-identical
/// to before. (The `--adaptive` path is already globally bounded by its shared
/// `AdaptiveLimiter` semaphore, so this applies to the default path.)
static SWEEP_FD_BUDGET: once_cell::sync::OnceCell<Arc<tokio::sync::Semaphore>> =
    once_cell::sync::OnceCell::new();

/// Install the global sweep fd budget (idempotent; first call wins).
pub fn set_sweep_fd_budget(permits: usize) {
    let _ = SWEEP_FD_BUDGET.set(Arc::new(tokio::sync::Semaphore::new(permits.max(1))));
}

/// Installed budget's current permit count (test-only diagnostic).
#[cfg(test)]
pub fn sweep_fd_budget_permits() -> Option<usize> {
    SWEEP_FD_BUDGET.get().map(|s| s.available_permits())
}

async fn dial(addr: SocketAddr, dur: Duration) -> Result<TcpStream, std::io::Error> {
    if let Some(chain) = PROXY_CHAIN.get() {
        let target = format!("{}:{}", addr.ip(), addr.port());
        crate::proxy::connect_via_chain(chain, &target, dur)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
    } else {
        match tokio::time::timeout(dur, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timeout",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    OpenFiltered,
    Unfiltered,
}

impl PortState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
            PortState::Unfiltered => "unfiltered",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub state: PortState,
    #[serde(skip)]
    pub rtt: Duration,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub service: Option<crate::service_probe::ServiceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub target: Target,
    pub up: bool,
    pub ports: Vec<PortResult>,
    #[serde(skip)]
    pub elapsed: Duration,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub os: Option<crate::os_fp::OsGuess>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub device: Option<crate::device_fp::DeviceGuess>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mac: Option<[u8; 6]>,
}

#[allow(clippy::too_many_arguments)]
pub async fn tcp_connect_scan(
    target: Target,
    ports: Arc<Vec<u16>>,
    timeout_dur: Duration,
    parallel: usize,
    show_closed: bool,
    cancel: Arc<AtomicBool>,
    limiter: Option<Arc<AdaptiveLimiter>>,
    scan_delay: Duration,
) -> HostResult {
    let start = Instant::now();
    let ip = target.ip;

    // nmap-style adaptive per-probe timeout floor (point: SYN/connect
    // slow-ramp). Once the limiter has seen real RTTs, a filtered port no
    // longer costs the full `--timeout`; see `rate::adaptive_timeout`.
    let timeout_floor = crate::rate::timeout_floor(timeout_dur);
    let results: Vec<PortResult> = if let Some(lim) = limiter.as_ref() {
        let sem = lim.semaphore();
        let mut handles = Vec::with_capacity(ports.len());
        for port in ports.iter().copied() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if !scan_delay.is_zero() {
                tokio::time::sleep(scan_delay).await;
            }
            let permit = match sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let cancel_task = Arc::clone(&cancel);
            let lim_task = Arc::clone(lim);
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                if cancel_task.load(Ordering::Relaxed) {
                    return PortResult { port, state: PortState::Filtered, rtt: Duration::from_millis(0), service: None };
                }
                let addr = SocketAddr::new(ip, port);
                let t0 = Instant::now();
                // Retry on timeout up to MAX_RETRIES (lab bug B12): the
                // single-shot path missed slow/proxied ports (Slirp forwards)
                // that a second, warmed-up connect reaches.
                let max_retries = MAX_RETRIES.load(Ordering::Relaxed);
                let mut attempt = 0u8;
                let (mut state, mut timed_out);
                // Shrink the wait toward the observed RTT once the limiter has
                // samples; the full `timeout_dur` is still used while warming up.
                let eff_timeout = crate::rate::adaptive_timeout(
                    timeout_dur,
                    lim_task.mean_rtt(),
                    lim_task.rtt_var(),
                    timeout_floor,
                );
                loop {
                    let res = dial(addr, eff_timeout).await;
                    let (s, to) = match res {
                        Ok(_s) => (PortState::Open, false),
                        Err(e) => match e.kind() {
                            std::io::ErrorKind::ConnectionRefused => (PortState::Closed, false),
                            std::io::ErrorKind::TimedOut => (PortState::Filtered, true),
                            _ => (PortState::Filtered, false),
                        },
                    };
                    state = s;
                    timed_out = to;
                    if state != PortState::Filtered || attempt >= max_retries {
                        break;
                    }
                    attempt += 1;
                }
                let rtt = t0.elapsed();
                lim_task.record(timed_out, rtt);
                crate::scan_stats::global().record_result(state);
                PortResult { port, state, rtt, service: None }
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(r) = h.await { out.push(r); }
        }
        out
    } else {
        // Default (non-adaptive) connect path: give it the same RTT-shrinking
        // per-probe timeout the --adaptive and raw paths already use, so a
        // filtered port on a responsive host no longer waits the full --timeout
        // (a full-port -sT behind a firewall was bounded by base-timeout ×
        // #filtered). A shared EWMA of the real connect latency drives it; the
        // floor keeps it from waiting so little it drops a slow-but-real reply.
        // No RTT yet (or a silent host) → full timeout, exactly as before.
        let rtt_ewma = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let rtt_samples = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // Seed the EWMA from the discovery (ping) RTT so the very first probes
        // already shrink instead of warming up cold across the whole first
        // buffer_unordered batch (their own open/refused samples only land
        // after every probe in that batch has been polled). Floor-bounded +
        // retry-backed on use, so the seed can only shorten within the same
        // safe limits as an in-scan sample. No discovery RTT (e.g. -Pn) → the
        // EWMA stays cold and warms up exactly as before.
        if let Some(d) = crate::rate::discovery_rtt() {
            let us = d.as_micros().min(u64::MAX as u128) as u64;
            if us != 0 {
                rtt_ewma.store(us, Ordering::Relaxed);
                rtt_samples.store(2, Ordering::Relaxed); // satisfies the >=2 gate
            }
        }
        let tfloor = crate::rate::timeout_floor(timeout_dur);
        stream::iter(ports.iter().copied())
            .map(|port| {
                let cancel = Arc::clone(&cancel);
                let rtt_ewma = Arc::clone(&rtt_ewma);
                let rtt_samples = Arc::clone(&rtt_samples);
                async move {
                if !scan_delay.is_zero() { tokio::time::sleep(scan_delay).await; }
                if cancel.load(Ordering::Relaxed) {
                    return PortResult { port, state: PortState::Filtered, rtt: Duration::from_millis(0), service: None };
                }
                // Opt-in global fd budget (`--host-parallel`): held across the
                // connect so the TOTAL in-flight connects across all sweep hosts
                // stay under the OS limit. `None` (default) → no throttle.
                let _fd_permit = match SWEEP_FD_BUDGET.get() {
                    Some(b) => b.clone().acquire_owned().await.ok(),
                    None => None,
                };
                let addr = SocketAddr::new(ip, port);
                let t0 = Instant::now();
                // Retry only on Filtered (timeout) up to MAX_RETRIES — closed
                // and open are terminal. Total attempts = 1 + MAX_RETRIES.
                let max_retries = MAX_RETRIES.load(Ordering::Relaxed);
                let mut attempt = 0u8;
                let mut state;
                loop {
                    // First attempt: shrink the wait toward the observed RTT once
                    // a couple of probes have completed, so a genuinely filtered
                    // port is rejected fast instead of burning the full --timeout.
                    // Retries keep the FULL timeout: a slow-but-real service (a
                    // warmed-up VirtualBox-Slirp forward, lab bug B12) still gets
                    // the whole window on its second chance, and that same retry
                    // is the safety net if the shrunk first attempt ever clips a
                    // slow reply. Early/silent probes (no RTT yet) keep full too.
                    let eff = if attempt == 0 {
                        let mean = if rtt_samples.load(Ordering::Relaxed) >= 2 {
                            let us = rtt_ewma.load(Ordering::Relaxed);
                            (us != 0).then(|| Duration::from_micros(us))
                        } else {
                            None
                        };
                        crate::rate::adaptive_timeout(timeout_dur, mean, None, tfloor)
                    } else {
                        timeout_dur
                    };
                    let res = dial(addr, eff).await;
                    state = match res {
                        Ok(_stream) => PortState::Open,
                        Err(e) => match e.kind() {
                            std::io::ErrorKind::ConnectionRefused => PortState::Closed,
                            _ => PortState::Filtered,
                        },
                    };
                    if state != PortState::Filtered || attempt >= max_retries {
                        break;
                    }
                    attempt += 1;
                }
                let rtt = t0.elapsed();
                // A completed connect (open OR refused) measured a real RTT → feed
                // the shared EWMA so later probes shrink their wait.
                if state != PortState::Filtered {
                    let sample = rtt.as_micros().min(u64::MAX as u128) as u64;
                    let prev = rtt_ewma.load(Ordering::Relaxed);
                    let next = if prev == 0 { sample } else { (prev * 3 + sample) / 4 };
                    rtt_ewma.store(next, Ordering::Relaxed);
                    rtt_samples.fetch_add(1, Ordering::Relaxed);
                }
                crate::scan_stats::global().record_result(state);
                PortResult { port, state, rtt, service: None }
                }
            })
            .buffer_unordered(parallel)
            .collect()
            .await
    };

    let mut ports_out: Vec<PortResult> = if show_closed {
        results
    } else {
        results.into_iter().filter(|r| r.state == PortState::Open).collect()
    };
    ports_out.sort_by_key(|r| r.port);

    HostResult {
        up: !ports_out.is_empty() || show_closed,
        target,
        ports: ports_out,
        elapsed: start.elapsed(),
        os: None,
        device: None,
        mac: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_fd_budget_is_set_once_with_permit_count() {
        // Installing the budget exposes its permit count; a second install is
        // ignored (OnceCell set-once), so the first width wins. Nothing is
        // acquired in a unit test, so available == the installed size.
        set_sweep_fd_budget(123);
        assert_eq!(sweep_fd_budget_permits(), Some(123));
        set_sweep_fd_budget(7); // ignored
        assert_eq!(sweep_fd_budget_permits(), Some(123));
    }
}
