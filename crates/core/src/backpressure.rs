use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Semaphore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropPolicy {
    DropNewest,
    DropOldest,
    Block,
    Reject,
}

pub type QueuePolicy = DropPolicy;
pub type BackpressurePolicy = DropPolicy;
pub type OverflowPolicy = DropPolicy;

#[derive(Debug)]
pub struct BoundedQueue<T> {
    tx: mpsc::Sender<T>,
    rx: mpsc::Receiver<T>,
    capacity: usize,
    policy: DropPolicy,
    len: Arc<AtomicUsize>,
}

impl<T: Send + 'static> BoundedQueue<T> {
    pub fn new(capacity: usize, policy: DropPolicy) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        Self {
            tx,
            rx,
            capacity: capacity.max(1),
            policy,
            len: Arc::new(AtomicUsize::new(0)),
        }
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self::new(capacity, DropPolicy::Reject)
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn is_full(&self) -> bool {
        self.len() >= self.capacity
    }
    pub fn policy(&self) -> DropPolicy {
        self.policy
    }
    pub fn try_push(&mut self, item: T) -> Result<(), T> {
        match self.tx.try_send(item) {
            Ok(()) => {
                self.len.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => Err(v),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => Err(v),
        }
    }
    pub async fn push(&mut self, item: T) -> Result<(), T> {
        match self.policy {
            DropPolicy::Reject | DropPolicy::DropNewest => match self.tx.try_send(item) {
                Ok(()) => {
                    self.len.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => Err(v),
                Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => Err(v),
            },
            DropPolicy::Block => match self.tx.send(item).await {
                Ok(()) => {
                    self.len.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(tokio::sync::mpsc::error::SendError(v)) => Err(v),
            },
            DropPolicy::DropOldest => {
                match self.tx.try_send(item) {
                    Ok(()) => {
                        self.len.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(item)) => {
                        // Drop the oldest item to make room, but only commit the
                        // accounting once the replacement send has succeeded.
                        // Decrementing before confirming the send can drift the
                        // counter downward if the replacement send fails (race or
                        // closed channel); roll the decrement back in that case.
                        let dropped = self.rx.try_recv().is_ok();
                        if dropped {
                            self.len
                                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                                    Some(n.saturating_sub(1))
                                })
                                .ok();
                        }
                        match self.tx.try_send(item) {
                            Ok(()) => {
                                self.len.fetch_add(1, Ordering::Relaxed);
                                Ok(())
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => {
                                if dropped {
                                    self.len.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(v)
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => {
                                if dropped {
                                    self.len.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(v)
                            }
                        }
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => Err(v),
                }
            }
        }
    }
    pub async fn pop(&mut self) -> Option<T> {
        let v = self.rx.recv().await;
        if v.is_some() {
            self.len
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_sub(1))
                })
                .ok();
        }
        v
    }
    pub fn try_pop(&mut self) -> Option<T> {
        let v = self.rx.try_recv().ok();
        if v.is_some() {
            self.len
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_sub(1))
                })
                .ok();
        }
        v
    }
    /// Split into the raw sender/receiver. This forfeits occupancy accounting:
    /// `len`/`is_full` are no longer maintained once split.
    pub fn split(self) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
        (self.tx, self.rx)
    }
    pub fn sender(&self) -> mpsc::Sender<T> {
        self.tx.clone()
    }
}

pub type BoundedChannel<T> = BoundedQueue<T>;
pub type BoundedSender<T> = mpsc::Sender<T>;
pub type BoundedReceiver<T> = mpsc::Receiver<T>;

pub fn bounded_channel<T>(capacity: usize) -> (BoundedSender<T>, BoundedReceiver<T>) {
    mpsc::channel(capacity.max(1))
}
pub fn bounded_channel_with_policy<T: Send + 'static>(
    capacity: usize,
    policy: DropPolicy,
) -> (BoundedSender<T>, BoundedReceiver<T>) {
    // Construct with the requested policy, then split. Note: after splitting,
    // the raw sender/receiver bypass policy enforcement and occupancy accounting.
    BoundedQueue::new(capacity, policy).split()
}

#[derive(Debug)]
pub struct FlowController {
    window: AtomicUsize,
    max_window: usize,
    sem: Arc<Semaphore>,
}
impl FlowController {
    pub fn new(max_window: usize) -> Self {
        Self {
            window: AtomicUsize::new(0),
            max_window: max_window.max(1),
            sem: Arc::new(Semaphore::new(max_window.max(1))),
        }
    }
    pub async fn acquire(&self, n: usize) -> Result<(), crate::error::CoreError> {
        if n == 0 {
            return Ok(());
        }
        if n > u32::MAX as usize || n > self.max_window {
            return Err(crate::error::CoreError::Backpressure(
                "request size exceeds limit".into(),
            ));
        }
        let permit = self
            .sem
            .acquire_many(n as u32)
            .await
            .map_err(|_| crate::error::CoreError::Closed)?;
        permit.forget();
        self.window.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }
    pub fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        // Use a CAS loop to ensure the window is always updated and permits
        // are returned even under contention. try_update fails silently on
        // contention, which would leak permits permanently.
        loop {
            let current = self.window.load(Ordering::Relaxed);
            let new_val = current.saturating_sub(n);
            match self.window.compare_exchange(
                current,
                new_val,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(prev) => {
                    let released = n.min(prev);
                    if released > 0 {
                        self.sem.add_permits(released);
                    }
                    break;
                }
                Err(_) => {
                    // Contention - retry the update
                    continue;
                }
            }
        }
    }
    pub fn in_flight(&self) -> usize {
        self.window.load(Ordering::Relaxed)
    }
    pub fn capacity(&self) -> usize {
        self.max_window
    }
}
pub type StreamFlowController = FlowController;
pub type FlowControl = FlowController;

#[derive(Debug)]
pub struct StreamLimiter {
    max: usize,
    current: AtomicUsize,
}
impl StreamLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            current: AtomicUsize::new(0),
        }
    }
    pub fn try_acquire(&self) -> bool {
        let mut cur = self.current.load(Ordering::Relaxed);
        loop {
            if cur >= self.max {
                return false;
            }
            match self
                .current
                .compare_exchange(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }
    pub fn release(&self) {
        // Use a CAS loop to ensure the counter is always decremented even
        // under contention. try_update fails silently on contention.
        loop {
            let current = self.current.load(Ordering::Relaxed);
            let new_val = current.saturating_sub(1);
            match self.current.compare_exchange(
                current,
                new_val,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(_) => continue,
            }
        }
    }
    pub fn current(&self) -> usize {
        self.current.load(Ordering::Relaxed)
    }
    pub fn max(&self) -> usize {
        self.max
    }
}
pub type ConcurrencyLimiter = StreamLimiter;
pub type BackpressureController = StreamLimiter;

#[derive(Debug)]
pub struct BackpressureGuard {
    limiter: Arc<StreamLimiter>,
    acquired: bool,
}
impl BackpressureGuard {
    pub fn new(limiter: Arc<StreamLimiter>) -> Self {
        let acquired = limiter.try_acquire();
        Self { limiter, acquired }
    }
    pub fn acquired(&self) -> bool {
        self.acquired
    }
}
impl Drop for BackpressureGuard {
    fn drop(&mut self) {
        if self.acquired {
            self.limiter.release();
        }
    }
}

pub type Backpressure = BackpressureGuard;
pub type FlowGuard = BackpressureGuard;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_queue_reject() {
        let mut q = BoundedQueue::new(1, DropPolicy::Reject);
        assert!(q.try_push(1).is_ok());
        assert!(q.try_push(2).is_err());
        assert_eq!(q.len(), 1);
        assert!(q.is_full());
        assert_eq!(q.pop().await, Some(1));
        assert!(q.is_empty());
    }

    #[tokio::test]
    async fn bounded_queue_block_policy_push() {
        // Verify the blocking push: when the queue is full, push waits until
        // space becomes available.
        let mut q = BoundedQueue::new(1, DropPolicy::Block);
        assert!(q.push(1).await.is_ok());
        assert!(q.is_full());

        // Confirm that a push to a full queue blocks (does not return immediately).
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            // Signal that we're about to block
            let _ = tx.send(());
            // This push will block until space is available
            let res = q.push(2).await;
            res
        });

        // Wait for the spawned task to reach the blocking point
        rx.await.unwrap();

        // Give it a moment to ensure it's actually blocked
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // The spawned task should still be blocked (not completed)
        assert!(!handle.is_finished());

        // Abort the blocked task to clean up
        handle.abort();
        let _ = handle.await;

        // Verify that push succeeds when space is available
        let mut q = BoundedQueue::new(1, DropPolicy::Block);
        assert!(q.push(1).await.is_ok());
        assert!(q.is_full());
        assert_eq!(q.pop().await, Some(1));
        assert!(q.push(2).await.is_ok());
        assert_eq!(q.pop().await, Some(2));
    }

    #[tokio::test]
    async fn bounded_queue_drop_oldest() {
        let mut q = BoundedQueue::new(1, DropPolicy::DropOldest);
        assert!(q.push(1).await.is_ok());
        assert!(q.push(2).await.is_ok());
        assert_eq!(q.pop().await, Some(2));
    }

    #[tokio::test]
    async fn bounded_queue_try_pop() {
        let mut q = BoundedQueue::with_capacity(2);
        q.try_push(5).unwrap();
        assert_eq!(q.try_pop(), Some(5));
        assert_eq!(q.try_pop(), None);
    }

    #[test]
    fn flow_controller_basic() {
        let fc = FlowController::new(2);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            assert!(fc.acquire(1).await.is_ok());
            assert_eq!(fc.in_flight(), 1);
            // exceeds max window
            let fc2 = FlowController::new(2);
            assert!(fc2.acquire(3).await.is_err());
            fc.release(1);
            assert_eq!(fc.in_flight(), 0);
            assert!(fc.acquire(0).await.is_ok());
            assert_eq!(fc.in_flight(), 0);
            assert!(fc.acquire(0).await.is_ok());
        });
    }

    #[test]
    fn stream_limiter_and_guard() {
        let sl = Arc::new(StreamLimiter::new(1));
        assert!(sl.try_acquire());
        assert!(!sl.try_acquire());
        assert_eq!(sl.current(), 1);
        {
            let g = BackpressureGuard::new(sl.clone());
            assert!(!g.acquired());
        }
        sl.release();
        assert_eq!(sl.current(), 0);
        {
            let g = BackpressureGuard::new(sl.clone());
            assert!(g.acquired());
            assert_eq!(sl.current(), 1);
        }
        assert_eq!(sl.current(), 0);
    }

    #[test]
    fn bounded_channel_helper() {
        let (tx, mut rx) = bounded_channel::<i32>(2);
        tx.try_send(1).unwrap();
        assert_eq!(rx.try_recv().unwrap(), 1);
    }

    #[tokio::test]
    async fn bounded_queue_metadata_drop_newest_and_split() {
        let mut q = BoundedQueue::new(0, DropPolicy::DropNewest);
        assert_eq!(q.capacity(), 1);
        assert_eq!(q.policy(), DropPolicy::DropNewest);
        assert!(q.push(10).await.is_ok());
        assert_eq!(q.push(20).await, Err(20));
        assert_eq!(q.len(), 1);

        let sender = q.sender();
        assert!(sender.try_send(30).is_err());
        assert_eq!(q.pop().await, Some(10));

        let (tx, mut rx) = q.split();
        assert!(tx.try_send(42).is_ok());
        assert_eq!(rx.recv().await, Some(42));
    }

    #[tokio::test]
    async fn bounded_queue_drop_oldest_keeps_len_accurate() {
        let mut q = BoundedQueue::new(1, DropPolicy::DropOldest);
        assert!(q.push(1).await.is_ok());
        assert!(q.push(2).await.is_ok());
        assert!(q.push(3).await.is_ok());
        assert_eq!(q.len(), 1);
        assert_eq!(q.try_pop(), Some(3));
        assert_eq!(q.len(), 0);
        assert!(q.is_empty());

        let (tx, rx) = bounded_channel_with_policy::<i32>(0, DropPolicy::Reject);
        drop(rx);
        assert_eq!(tx.try_send(99).unwrap_err().into_inner(), 99);
    }

    #[tokio::test]
    async fn flow_controller_clamps_and_waits_for_permits() {
        let fc = Arc::new(FlowController::new(0));
        assert_eq!(fc.capacity(), 1);
        assert!(fc.acquire(1).await.is_ok());
        assert_eq!(fc.in_flight(), 1);

        let fc_clone = fc.clone();
        let waiter = tokio::spawn(async move { fc_clone.acquire(1).await });
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        assert!(!waiter.is_finished());

        fc.release(1);
        assert!(waiter.await.unwrap().is_ok());
        assert_eq!(fc.in_flight(), 1);
        fc.release(5);
        assert_eq!(fc.in_flight(), 0);
    }

    #[test]
    fn stream_limiter_clamps_zero_and_saturates_release() {
        let sl = StreamLimiter::new(0);
        assert_eq!(sl.max(), 1);
        sl.release();
        assert_eq!(sl.current(), 0);
        assert!(sl.try_acquire());
        assert_eq!(sl.current(), 1);
        sl.release();
        assert_eq!(sl.current(), 0);
    }
}
