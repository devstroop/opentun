use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

pub type CircuitBreakerState = CircuitState;
pub type BreakerState = CircuitState;

#[derive(Debug)]
pub struct CircuitBreaker {
    failure_threshold: usize,
    reset_timeout: Duration,
    state: Mutex<CircuitState>,
    failures: AtomicUsize,
    opened_at: Mutex<Option<Instant>>,
    successes: AtomicUsize,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: usize, reset_timeout: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            reset_timeout,
            state: Mutex::new(CircuitState::Closed),
            failures: AtomicUsize::new(0),
            opened_at: Mutex::new(None),
            successes: AtomicUsize::new(0),
        }
    }
    pub fn with_threshold(failure_threshold: usize) -> Self {
        Self::new(failure_threshold, Duration::from_secs(30))
    }
    pub fn state(&self) -> CircuitState {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *st == CircuitState::Open {
            if let Some(opened) = *self.opened_at.lock().unwrap_or_else(|e| e.into_inner()) {
                if opened.elapsed() >= self.reset_timeout {
                    *st = CircuitState::HalfOpen;
                }
            }
        }
        *st
    }
    pub fn allow_request(&self) -> bool {
        match self.state() {
            CircuitState::Closed | CircuitState::HalfOpen => true,
            CircuitState::Open => false,
        }
    }
    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.successes.fetch_add(1, Ordering::Relaxed);
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = CircuitState::Closed;
        *self.opened_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    pub fn record_failure(&self) {
        let f = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if f >= self.failure_threshold {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = CircuitState::Open;
            *self.opened_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        }
    }
    pub fn reset(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.successes.store(0, Ordering::Relaxed);
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = CircuitState::Closed;
        *self.opened_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    pub fn failures(&self) -> usize {
        self.failures.load(Ordering::Relaxed)
    }
    pub fn successes(&self) -> usize {
        self.successes.load(Ordering::Relaxed)
    }
    pub fn failure_threshold(&self) -> usize {
        self.failure_threshold
    }
    pub fn reset_timeout(&self) -> Duration {
        self.reset_timeout
    }
}

pub type Breaker = CircuitBreaker;
pub type CircuitBreakerHandle = CircuitBreaker;
pub type Circuit = CircuitBreaker;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_transitions() {
        let cb = CircuitBreaker::new(2, std::time::Duration::from_millis(10));
        assert_eq!(cb.state(), CircuitState::Closed);
        assert!(cb.allow_request());
        cb.record_failure();
        assert_eq!(cb.failures(), 1);
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        assert!(!cb.allow_request());
        // wait reset timeout
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        assert!(cb.allow_request());
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
        assert_eq!(cb.successes(), 1);
        assert_eq!(cb.failures(), 0);
    }

    #[test]
    fn reset() {
        let cb = CircuitBreaker::with_threshold(1);
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        cb.reset();
        assert_eq!(cb.state(), CircuitState::Closed);
        assert_eq!(cb.failures(), 0);
        assert_eq!(cb.successes(), 0);
    }

    #[test]
    fn getters_clamp_zero_threshold_and_half_open_failure_reopens() {
        let cb = CircuitBreaker::new(0, Duration::from_millis(10));
        assert_eq!(cb.failure_threshold(), 1);
        assert_eq!(cb.reset_timeout(), Duration::from_millis(10));

        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        assert!(!cb.allow_request());

        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        assert!(cb.allow_request());

        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        assert!(!cb.allow_request());
    }

    #[test]
    fn success_in_closed_resets_failure_count() {
        let cb = CircuitBreaker::new(3, Duration::from_secs(5));
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.failures(), 2);
        assert_eq!(cb.state(), CircuitState::Closed);

        cb.record_success();
        assert_eq!(cb.failures(), 0);
        assert_eq!(cb.successes(), 1);
        assert_eq!(cb.state(), CircuitState::Closed);
    }
}
