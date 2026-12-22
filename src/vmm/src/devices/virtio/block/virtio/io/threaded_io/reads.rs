// Copyright 2026 Fly.io, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Bounded positional reads for read-only NBD drives. Only the queue owner
//! accesses guest memory. A reader cannot accept another job until the owner
//! has consumed its previous result and returned its buffer.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, mpsc};
use std::thread;

const DEPTH: usize = 4;
const PAGE: usize = 4096;
const MAX_LEN: usize = 128 * 1024;

#[derive(Debug)]
struct Slot {
    lane: usize,
    bytes: Vec<u8>,
}

impl Slot {
    fn buffer(&mut self, len: usize) -> &mut [u8] {
        let skip = self.bytes.as_ptr().align_offset(PAGE);
        &mut self.bytes[skip..skip + len]
    }
}

#[derive(Debug)]
struct Job<T> {
    slot: Slot,
    offset: u64,
    len: usize,
    tag: T,
}

#[derive(Debug)]
struct Lane<T> {
    jobs: mpsc::Sender<Job<T>>,
    worker: thread::JoinHandle<()>,
}

#[derive(Debug)]
pub(super) struct Readers<T> {
    lanes: Vec<Lane<T>>,
    free: Vec<Slot>,
    done: mpsc::Receiver<(Job<T>, io::Result<()>)>,
}

pub(super) fn eligible(offset: u64, len: usize) -> bool {
    (1..=MAX_LEN).contains(&len)
        && offset.is_multiple_of(PAGE as u64)
        && len.is_multiple_of(PAGE)
}

impl<T: Send + 'static> Readers<T> {
    pub(super) fn new(
        init: fn(),
        read: impl Fn(&T, u64, &mut [u8]) -> io::Result<()> + Send + Sync + 'static,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let (finished, done) = mpsc::channel();
        let mut pool = Readers {
            lanes: Vec::with_capacity(DEPTH),
            free: Vec::with_capacity(DEPTH),
            done,
        };
        let read = Arc::new(read);
        let wake = Arc::new(wake);
        for lane in 0..DEPTH {
            let (jobs, inbox) = mpsc::channel::<Job<T>>();
            let (read, wake, finished) = (read.clone(), wake.clone(), finished.clone());
            let worker = thread::Builder::new()
                .name(format!("blk_nbd_{lane}"))
                .stack_size(256 * 1024)
                .spawn(move || {
                    init();
                    while let Ok(mut job) = inbox.recv() {
                        let result = read(&job.tag, job.offset, job.slot.buffer(job.len));
                        if finished.send((job, result)).is_err() {
                            break;
                        }
                        wake();
                    }
                })?;
            pool.lanes.push(Lane { jobs, worker });
            pool.free.push(Slot {
                lane,
                bytes: vec![0; MAX_LEN + PAGE - 1],
            });
        }
        Ok(pool)
    }

    pub(super) fn full(&self) -> bool {
        self.free.is_empty()
    }

    pub(super) fn submit(&mut self, offset: u64, len: usize, tag: T) {
        let slot = self.free.pop().expect("checked capacity before queue pop");
        self.lanes[slot.lane]
            .jobs
            .send(Job {
                slot,
                offset,
                len,
                tag,
            })
            .expect("NBD reader stopped");
    }

    pub(super) fn complete(
        &mut self,
        drain: bool,
        mut publish: impl FnMut(T, io::Result<&[u8]>),
    ) -> bool {
        let mut completed = false;
        while self.free.len() < self.lanes.len() {
            let (mut job, result) = if drain {
                self.done.recv().expect("NBD readers stopped")
            } else if let Ok(done) = self.done.try_recv() {
                done
            } else {
                break;
            };
            publish(job.tag, result.map(|()| &*job.slot.buffer(job.len)));
            self.free.push(job.slot);
            completed = true;
        }
        completed
    }
}

impl<T> Drop for Readers<T> {
    fn drop(&mut self) {
        for lane in self.lanes.drain(..) {
            drop(lane.jobs);
            let _ = lane.worker.join();
        }
    }
}

// Use the same syscall as the threaded engine. A short direct read must never
// expose bytes left in the slot by an earlier request.
pub(super) fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let offset = libc::off_t::try_from(offset)
        .map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))?;
    let iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    loop {
        // SAFETY: the iovec covers only the exclusive buffer held for this call.
        let n = unsafe { libc::preadv(file.as_raw_fd(), &iov, 1, offset) };
        if n >= 0 {
            return if usize::try_from(n) == Ok(buf.len()) {
                Ok(())
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Duration;

    use super::*;

    #[test]
    fn independent_completions_and_drain() {
        // Block the first request until all other readers have reported.
        let gate = Arc::new(Barrier::new(2));
        let blocked = gate.clone();
        let (wake, event) = mpsc::channel();
        let mut readers = Readers::new(
            || {},
            move |&tag: &u8, _, buf| {
                assert_eq!(buf.as_ptr().align_offset(PAGE), 0);
                if tag == 0 {
                    blocked.wait();
                }
                buf.fill(tag);
                Ok(())
            },
            move || wake.send(()).unwrap(),
        )
        .unwrap();
        for tag in 0..DEPTH {
            assert!(!readers.full());
            readers.submit(0, PAGE, u8::try_from(tag).unwrap());
        }
        assert!(readers.full());
        let woke = (1..DEPTH).all(|_| event.recv_timeout(Duration::from_secs(3)).is_ok());
        let mut order = Vec::new();
        let mut record = |tag, bytes: io::Result<&[u8]>| {
            order.push((tag, bytes.unwrap().iter().all(|&v| v == tag)));
        };
        readers.complete(false, &mut record);
        gate.wait();
        assert!(woke);
        assert!(readers.complete(true, &mut record));
        assert!(!readers.complete(false, &mut record));
        assert_eq!(order.last(), Some(&(0, true)));
        order.sort_unstable();
        for (tag, value) in (0..DEPTH).zip(&order) {
            assert_eq!(*value, (u8::try_from(tag).unwrap(), true));
        }
        assert_eq!(order.len(), DEPTH);
    }

    #[test]
    fn direct_read_bounds() {
        assert!(eligible(0, PAGE));
        assert!(eligible(PAGE as u64, MAX_LEN));
        assert!(!eligible(512, PAGE));
        for len in [0, 512, MAX_LEN + PAGE] {
            assert!(!eligible(0, len));
        }
    }
}
