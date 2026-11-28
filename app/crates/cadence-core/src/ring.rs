//! Wait-free single-producer / single-consumer ring buffer.
//!
//! The producer lives inside the OS hook callback, which must return within a
//! few hundred microseconds or the OS silently unhooks us (Windows'
//! `LowLevelHooksTimeout`). `push` therefore never blocks, never allocates and
//! drops the event (counting it) when full.

use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

#[repr(align(128))]
struct CachePadded<T>(T);

struct Inner<T> {
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    /// Next slot the consumer will read. Written only by the consumer.
    head: CachePadded<AtomicUsize>,
    /// Next slot the producer will write. Written only by the producer.
    tail: CachePadded<AtomicUsize>,
    dropped: AtomicU64,
}

// SAFETY: slots are handed off between exactly one producer and one consumer
// using acquire/release on head/tail; T: Send is sufficient.
unsafe impl<T: Send> Sync for Inner<T> {}
unsafe impl<T: Send> Send for Inner<T> {}

pub struct Producer<T> {
    inner: Arc<Inner<T>>,
    cached_head: usize,
}

pub struct Consumer<T> {
    inner: Arc<Inner<T>>,
    cached_tail: usize,
}

/// Create a ring with capacity rounded up to a power of two (min 2).
pub fn ring<T: Copy + Send>(capacity: usize) -> (Producer<T>, Consumer<T>) {
    let cap = capacity.max(2).next_power_of_two();
    let buf: Box<[UnsafeCell<MaybeUninit<T>>]> = (0..cap).map(|_| UnsafeCell::new(MaybeUninit::uninit())).collect();
    let inner = Arc::new(Inner {
        buf,
        mask: cap - 1,
        head: CachePadded(AtomicUsize::new(0)),
        tail: CachePadded(AtomicUsize::new(0)),
        dropped: AtomicU64::new(0),
    });
    (Producer { inner: inner.clone(), cached_head: 0 }, Consumer { inner, cached_tail: 0 })
}

impl<T: Copy + Send> Producer<T> {
    /// Push without blocking. Returns `false` (and counts a drop) if full.
    #[inline]
    pub fn push(&mut self, value: T) -> bool {
        let inner = &*self.inner;
        let tail = inner.tail.0.load(Ordering::Relaxed);
        if tail.wrapping_sub(self.cached_head) > inner.mask {
            self.cached_head = inner.head.0.load(Ordering::Acquire);
            if tail.wrapping_sub(self.cached_head) > inner.mask {
                inner.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        // SAFETY: slot `tail` is not visible to the consumer until we publish tail+1,
        // and the consumer has finished with it (checked against head above).
        unsafe { (*inner.buf[tail & inner.mask].get()).write(value) };
        inner.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }
}

impl<T: Copy + Send> Consumer<T> {
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        let inner = &*self.inner;
        let head = inner.head.0.load(Ordering::Relaxed);
        if head == self.cached_tail {
            self.cached_tail = inner.tail.0.load(Ordering::Acquire);
            if head == self.cached_tail {
                return None;
            }
        }
        // SAFETY: producer published this slot with Release; we read it before
        // releasing it back via head+1.
        let v = unsafe { (*inner.buf[head & inner.mask].get()).assume_init_read() };
        inner.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(v)
    }

    /// Drain everything currently queued into `f`.
    pub fn drain(&mut self, mut f: impl FnMut(T)) -> usize {
        let mut n = 0;
        while let Some(v) = self.pop() {
            f(v);
            n += 1;
        }
        n
    }

    /// Discard everything currently queued (used after a lock to throw away
    /// potentially-impostor data).
    pub fn clear(&mut self) -> usize {
        self.drain(|_| {})
    }

    pub fn len(&self) -> usize {
        let inner = &*self.inner;
        inner.tail.0.load(Ordering::Acquire).wrapping_sub(inner.head.0.load(Ordering::Acquire))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_and_full() {
        let (mut p, mut c) = ring::<u32>(4);
        for i in 0..4 {
            assert!(p.push(i));
        }
        assert!(!p.push(99));
        assert_eq!(p.dropped(), 1);
        for i in 0..4 {
            assert_eq!(c.pop(), Some(i));
        }
        assert_eq!(c.pop(), None);
    }

    #[test]
    fn concurrent_transfer_preserves_order() {
        let (mut p, mut c) = ring::<u64>(1024);
        const N: u64 = 500_000;
        let t = std::thread::spawn(move || {
            let mut i = 0;
            while i < N {
                if p.push(i) {
                    i += 1;
                } else {
                    std::hint::spin_loop();
                }
            }
        });
        let mut expect = 0;
        while expect < N {
            if let Some(v) = c.pop() {
                assert_eq!(v, expect);
                expect += 1;
            }
        }
        t.join().unwrap();
    }
}
