//! Startup check on the number of CPUs `ph` can use.
//!
//! The rule (org-zpr/zl-zipline#363; operator decision, 2026-12-14): with
//! fewer than [MIN_CPUS] CPUs, `ph` refuses to start on Windows, and logs a
//! warning and keeps running on every other operating system.
//!
//! - **Windows:** with one CPU, a Zode livelocks. Its management plane freezes
//!   10 to 20 s after the TLS handshake with the visa service, the pings time
//!   out, the link is ended, and the Zode starts over, silently. A single-CPU
//!   Windows VM stopped doing this when it was given a second CPU. The
//!   suspected cause is a re-register loop between tokio and mio's Windows
//!   backend, but that is unverified.
//! - **Linux:** five integration scripts passed with every `ph` pinned to one
//!   CPU, with the same durations and ping errors as unpinned runs. So one CPU
//!   is unsupported there, but no reason to refuse.
//! - **macOS** and other systems are untested with one CPU.
//!
//! Known limit: the caller counts CPUs with
//! [std::thread::available_parallelism], which on Windows may overcount when a
//! process affinity mask or a job object limits the process. Such a process
//! passes this check although it can use only one CPU.

/// The fewest CPUs `ph` supports. The async runtime (management plane) and the
/// fastpath threads need to make progress side by side; on Windows they were
/// seen to livelock when they share one CPU (see the module documentation).
pub const MIN_CPUS: usize = 2;

/// What `ph` does at startup about the number of CPUs it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuCheck {
    /// Enough CPUs: start normally.
    Ok,
    /// Too few CPUs, on a system where `ph` is not known to fail: log a
    /// warning and start.
    Warn,
    /// Too few CPUs, on a system where `ph` livelocks: log an error and exit.
    Refuse,
}

/// Decides whether `ph` may start with `cpus` usable CPUs on
/// `operating_system`, which takes the values of [std::env::consts::OS]
/// ("windows", "linux", "macos", ...).
///
/// Below [MIN_CPUS] the answer is [CpuCheck::Refuse] on Windows and
/// [CpuCheck::Warn] on every other system, unknown ones included. The module
/// documentation gives the evidence.
pub fn cpu_check(cpus: usize, operating_system: &str) -> CpuCheck {
    if cpus >= MIN_CPUS {
        CpuCheck::Ok
    } else if operating_system == "windows" {
        CpuCheck::Refuse
    } else {
        CpuCheck::Warn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows refuses to start below two CPUs.
    #[test]
    fn windows_refuses_below_two_cpus() {
        assert_eq!(cpu_check(0, "windows"), CpuCheck::Refuse);
        assert_eq!(cpu_check(1, "windows"), CpuCheck::Refuse);
        assert_eq!(cpu_check(2, "windows"), CpuCheck::Ok);
    }

    /// Linux and macOS warn below two CPUs, and still start.
    #[test]
    fn linux_and_macos_warn_below_two_cpus() {
        for operating_system in ["linux", "macos"] {
            assert_eq!(cpu_check(1, operating_system), CpuCheck::Warn);
            assert_eq!(cpu_check(2, operating_system), CpuCheck::Ok);
        }
    }

    /// An operating system the check does not know warns; only Windows refuses.
    #[test]
    fn unknown_operating_system_warns_below_two_cpus() {
        assert_eq!(cpu_check(1, "some-other-os"), CpuCheck::Warn);
    }
}
