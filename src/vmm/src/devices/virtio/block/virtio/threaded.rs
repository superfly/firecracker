// Copyright 2026 Fly.io, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Requests with several data buffers, for drives that use the Threaded IO engine.
//!
//! The block device otherwise takes one data buffer per request, so a guest has to send one
//! request per physically contiguous piece of memory, which for page cache writeback means one
//! per 4 KiB page. A Threaded drive offers `VIRTIO_BLK_F_SEG_MAX` instead: a read or write may
//! carry up to [`THREADED_SEG_MAX`] buffers, which the drive's worker transfers with a single
//! `preadv` or `pwritev`, and which the rate limiter accounts for as one operation.

use std::fs::File;
use std::os::unix::io::AsRawFd;

use vm_memory::{GuestMemoryBackend, GuestMemoryError};

use super::device::{FileEngineType, VirtioBlock};
use super::io::{
    BlockIoError, DiskImageFormat, FileEngine, FileEngineOk, RequestError, RequestOk, SyncIoError,
};
use super::request::{PendingRequest, Request, RequestHeader, RequestType};
use super::{SECTOR_SHIFT, SECTOR_SIZE, VirtioBlockError};
use crate::devices::virtio::generated::virtio_blk::VIRTIO_BLK_F_SEG_MAX;
use crate::devices::virtio::queue::DescriptorChain;
use crate::utils::{u64_to_usize, usize_to_u64};
use crate::vstate::memory::{Bytes, GuestAddress, GuestMemoryExtension, GuestMemoryMmap};

/// Maximum number of data buffers in one request, advertised to the guest as `seg_max`.
///
/// Indirect descriptors are not supported, so a request takes this many entries of the 256-entry
/// queue, plus two.
pub const THREADED_SEG_MAX: u32 = 32;

/// A guest buffer: its address and length.
pub type Segment = (GuestAddress, u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Read,
    Write,
}

fn io_error(err: std::io::Error) -> GuestMemoryError {
    GuestMemoryError::IOError(err)
}

/// Mark dirty the first `transferred` bytes of `segments`, which a read wrote to.
fn mark_dirty(mem: &GuestMemoryMmap, segments: &[Segment], mut transferred: usize) {
    for &(addr, len) in segments {
        if transferred == 0 {
            break;
        }
        let written = transferred.min(len as usize);
        mem.mark_dirty(addr, written);
        transferred -= written;
    }
}

/// Transfer `segments` from or to `file` at `offset` with positioned, vectored IO: one system
/// call, unless the kernel transfers less than asked.
fn transfer(
    file: &File,
    direction: Direction,
    offset: u64,
    mem: &GuestMemoryMmap,
    segments: &[Segment],
) -> Result<u32, GuestMemoryError> {
    let mut iovecs = Vec::with_capacity(segments.len());
    let mut total: u32 = 0;
    for &(addr, len) in segments {
        let slice = mem.get_slice(addr, len as usize)?;
        iovecs.push(libc::iovec {
            iov_base: slice.ptr_guard_mut().as_ptr().cast(),
            iov_len: len as usize,
        });
        total = total
            .checked_add(len)
            .ok_or(GuestMemoryError::GuestAddressOverflow)?;
    }

    let mut transferred = 0;
    let result = transfer_iovecs(file, direction, offset, &mut iovecs, &mut transferred);
    if direction == Direction::Read {
        // The guest memory was written from here, so account for it in the dirty bitmap before
        // the guest gets to see the completion, whether or not all of it was read.
        mark_dirty(mem, segments, transferred);
    }
    result.map(|()| total).map_err(io_error)
}

/// Transfer all of `iovecs`, adding what was transferred to `transferred` as it goes.
fn transfer_iovecs(
    file: &File,
    direction: Direction,
    offset: u64,
    mut iovecs: &mut [libc::iovec],
    transferred: &mut usize,
) -> Result<(), std::io::Error> {
    while !iovecs.is_empty() {
        let iovcnt = libc::c_int::try_from(iovecs.len()).unwrap_or(libc::c_int::MAX);
        let offset = offset
            .checked_add(usize_to_u64(*transferred))
            .and_then(|offset| libc::off_t::try_from(offset).ok())
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        // SAFETY: the iovecs point into guest memory that `mem`, which outlives the call, keeps
        // mapped, each within the bounds `get_slice` checked.
        let ret = unsafe {
            match direction {
                Direction::Read => libc::preadv(file.as_raw_fd(), iovecs.as_ptr(), iovcnt, offset),
                Direction::Write => {
                    libc::pwritev(file.as_raw_fd(), iovecs.as_ptr(), iovcnt, offset)
                }
            }
        };
        let mut done = match usize::try_from(ret) {
            Ok(0) => {
                return Err(match direction {
                    Direction::Read => std::io::ErrorKind::UnexpectedEof.into(),
                    Direction::Write => std::io::ErrorKind::WriteZero.into(),
                });
            }
            Ok(done) => done,
            Err(_) => {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        };
        *transferred += done;

        // Skip what was transferred: whole buffers first, then the start of the next one.
        while let Some(first) = iovecs.first_mut() {
            if done < first.iov_len {
                // SAFETY: `done` is within the buffer.
                first.iov_base = unsafe { first.iov_base.add(done) };
                first.iov_len -= done;
                break;
            }
            done -= first.iov_len;
            iovecs = &mut iovecs[1..];
        }
    }

    Ok(())
}

impl FileEngine {
    /// Read `segments` from the backing file at `offset`.
    pub fn read_segments(
        &mut self,
        offset: u64,
        mem: &GuestMemoryMmap,
        segments: &[Segment],
        req: PendingRequest,
    ) -> Result<FileEngineOk, RequestError<BlockIoError>> {
        self.transfer_segments(Direction::Read, offset, mem, segments, req)
    }

    /// Write `segments` to the backing file at `offset`.
    pub fn write_segments(
        &mut self,
        offset: u64,
        mem: &GuestMemoryMmap,
        segments: &[Segment],
        req: PendingRequest,
    ) -> Result<FileEngineOk, RequestError<BlockIoError>> {
        self.transfer_segments(Direction::Write, offset, mem, segments, req)
    }

    fn transfer_segments(
        &mut self,
        direction: Direction,
        offset: u64,
        mem: &GuestMemoryMmap,
        segments: &[Segment],
        req: PendingRequest,
    ) -> Result<FileEngineOk, RequestError<BlockIoError>> {
        let result = match self {
            FileEngine::Sync(engine) => transfer(engine.file(), direction, offset, mem, segments),
            // Only drives on the Sync engine offer the feature, see `threaded_features`.
            FileEngine::Async(_) | FileEngine::Vmdk(_) => {
                Err(io_error(std::io::ErrorKind::Unsupported.into()))
            }
        };
        match result {
            Ok(count) => Ok(FileEngineOk::Executed(RequestOk { req, count })),
            Err(err) => Err(RequestError {
                req,
                error: BlockIoError::Sync(SyncIoError::Transfer(err)),
            }),
        }
    }
}

impl Request {
    /// Parse a request, with any number of data buffers if `segmented`.
    pub fn parse_any(
        avail_desc: &DescriptorChain,
        mem: &GuestMemoryMmap,
        num_disk_sectors: u64,
        segmented: bool,
    ) -> Result<Request, VirtioBlockError> {
        if segmented {
            Self::parse_segmented(avail_desc, mem, num_disk_sectors)
        } else {
            Self::parse(avail_desc, mem, num_disk_sectors)
        }
    }

    /// Parse a request whose data may come in several buffers: every descriptor between the
    /// header and the status is one. Requests that are not reads or writes are left to `parse`.
    pub fn parse_segmented(
        avail_desc: &DescriptorChain,
        mem: &GuestMemoryMmap,
        num_disk_sectors: u64,
    ) -> Result<Request, VirtioBlockError> {
        // The head contains the request type which MUST be readable.
        if avail_desc.is_write_only() {
            return Err(VirtioBlockError::UnexpectedWriteOnlyDescriptor);
        }
        let header: RequestHeader = mem
            .read_obj(avail_desc.addr)
            .map_err(VirtioBlockError::GuestMemory)?;
        let (r#type, sector) = header.type_and_sector();
        if r#type != RequestType::In && r#type != RequestType::Out {
            return Self::parse(avail_desc, mem, num_disk_sectors);
        }

        let mut segments = Vec::new();
        let mut data_len: u32 = 0;
        let mut desc = avail_desc
            .next_descriptor()
            .ok_or(VirtioBlockError::DescriptorChainTooShort)?;
        // The last descriptor is the status, the ones before it are data.
        while let Some(next) = desc.next_descriptor() {
            // This also bounds the walk, should the chain loop.
            if segments.len() >= u64_to_usize(u64::from(THREADED_SEG_MAX)) {
                return Err(VirtioBlockError::TooManySegments);
            }
            if desc.is_write_only() && r#type == RequestType::Out {
                return Err(VirtioBlockError::UnexpectedWriteOnlyDescriptor);
            }
            if !desc.is_write_only() && r#type == RequestType::In {
                return Err(VirtioBlockError::UnexpectedReadOnlyDescriptor);
            }
            data_len = data_len
                .checked_add(desc.len)
                .ok_or(VirtioBlockError::InvalidDataLength)?;
            segments.push((desc.addr, desc.len));
            desc = next;
        }
        let status_desc = desc;
        if segments.is_empty() {
            return Err(VirtioBlockError::DescriptorChainTooShort);
        }

        // Check that the data length is a multiple of 512 as specified in the virtio standard.
        if !data_len.is_multiple_of(SECTOR_SIZE) {
            return Err(VirtioBlockError::InvalidDataLength);
        }
        let top_sector = sector
            .checked_add(u64::from(data_len) >> SECTOR_SHIFT)
            .ok_or(VirtioBlockError::InvalidOffset)?;
        if top_sector > num_disk_sectors {
            return Err(VirtioBlockError::InvalidOffset);
        }

        // The status MUST always be writable.
        if !status_desc.is_write_only() {
            return Err(VirtioBlockError::UnexpectedReadOnlyDescriptor);
        }
        if status_desc.len < 1 {
            return Err(VirtioBlockError::DescriptorLengthTooSmall);
        }

        Ok(Request {
            r#type,
            data_len,
            status_addr: status_desc.addr,
            sector,
            data_addr: segments[0].0,
            segments,
        })
    }
}

impl VirtioBlock {
    /// Features only the Threaded engine offers. Formatted images have their own engine, which
    /// takes one buffer per request.
    pub(super) fn threaded_features(
        engine_type: FileEngineType,
        image_format: DiskImageFormat,
    ) -> u64 {
        match (engine_type, image_format) {
            (FileEngineType::Threaded, DiskImageFormat::Raw) => 1u64 << VIRTIO_BLK_F_SEG_MAX,
            _ => 0,
        }
    }

    /// Whether requests may have several data buffers. Decided by what the device offered, not
    /// by what the driver accepted: a driver that did not accept it sends one buffer anyway.
    pub(super) fn accepts_segments(&self) -> bool {
        self.avail_features & (1u64 << VIRTIO_BLK_F_SEG_MAX) != 0
    }

    /// The `seg_max` to put in the config space of a device offering `avail_features`.
    pub(super) fn threaded_seg_max(avail_features: u64) -> u32 {
        if avail_features & (1u64 << VIRTIO_BLK_F_SEG_MAX) != 0 {
            THREADED_SEG_MAX
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]
    use std::os::unix::fs::FileExt;
    use std::sync::Arc;

    use vm_memory::GuestMemoryRegion;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::devices::virtio::block::persist::BlockConstructorArgs;
    use crate::devices::virtio::block::virtio::io::format::vmdk::tests::create_test_vmdk;
    use crate::devices::virtio::block::virtio::test_utils::{
        default_block, default_block_with_path, default_config, set_queue,
    };
    use crate::devices::virtio::block::virtio::{
        VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
    };
    use crate::devices::virtio::device::VirtioDevice;
    use crate::devices::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt, default_mem};
    use crate::logger::IncMetric;
    use crate::snapshot::Persist;
    use crate::vmm_config::machine_config::HugePageConfig;
    use crate::vstate::memory;
    use crate::vstate::memory::{Bitmap, GuestRegionMmapExt};

    const MEM_LEN: usize = 16384;

    fn create_mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_regions(
            memory::anonymous(&[(GuestAddress(0), MEM_LEN)], true, HugePageConfig::None)
                .unwrap()
                .into_iter()
                .map(|region| GuestRegionMmapExt::dram_from_mmap_region(region, 0))
                .collect(),
        )
        .unwrap()
    }

    fn is_dirty(mem: &GuestMemoryMmap, addr: GuestAddress) -> bool {
        mem.find_region(addr)
            .unwrap()
            .bitmap()
            .dirty_at(u64_to_usize(addr.0))
    }

    #[test]
    fn test_transfer() {
        let file = TempFile::new().unwrap().into_file();
        let data: Vec<u8> = (0..3072u32).map(|i| (i % 251) as u8).collect();

        // Write three buffers that are neither adjacent nor in order in guest memory.
        let mem = create_mem();
        mem.write_slice(&data[..1024], GuestAddress(4096)).unwrap();
        mem.write_slice(&data[1024..1536], GuestAddress(0)).unwrap();
        mem.write_slice(&data[1536..], GuestAddress(2048)).unwrap();
        let segments = [
            (GuestAddress(4096), 1024),
            (GuestAddress(0), 512),
            (GuestAddress(2048), 1536),
        ];
        assert_eq!(
            transfer(&file, Direction::Write, 512, &mem, &segments).unwrap(),
            3072
        );

        // Read them back into different buffers, which become dirty.
        let mem = create_mem();
        let segments = [(GuestAddress(0), 2048), (GuestAddress(10240), 1024)];
        assert_eq!(
            transfer(&file, Direction::Read, 512, &mem, &segments).unwrap(),
            3072
        );
        let mut buf = vec![0u8; 3072];
        mem.read_slice(&mut buf[..2048], GuestAddress(0)).unwrap();
        mem.read_slice(&mut buf[2048..], GuestAddress(10240))
            .unwrap();
        assert_eq!(buf, data);
        assert!(is_dirty(&mem, GuestAddress(0)));
        assert!(!is_dirty(&mem, GuestAddress(4096)));
        assert!(is_dirty(&mem, GuestAddress(8192)));
        assert!(!is_dirty(&mem, GuestAddress(12288)));
    }

    #[test]
    fn test_transfer_errors() {
        let file = TempFile::new().unwrap().into_file();
        file.set_len(4096).unwrap();
        let mem = create_mem();

        // One bad buffer fails the whole request, before any of it is transferred.
        let segments = [(GuestAddress(0), 512), (GuestAddress(MEM_LEN as u64), 512)];
        transfer(&file, Direction::Read, 0, &mem, &segments).unwrap_err();
        assert!(!is_dirty(&mem, GuestAddress(0)));

        // Reading past the end of the file is an error, not a short read, and what was read
        // before it is dirty.
        let segments = [(GuestAddress(0), 512), (GuestAddress(4096), 512)];
        let err = transfer(&file, Direction::Read, 3584, &mem, &segments).unwrap_err();
        assert!(matches!(
            err,
            GuestMemoryError::IOError(err) if err.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        assert!(is_dirty(&mem, GuestAddress(0)));
        assert!(!is_dirty(&mem, GuestAddress(4096)));

        // An offset that does not fit in `off_t` is rejected before any system call.
        let err = transfer(&file, Direction::Write, u64::MAX, &mem, &segments).unwrap_err();
        assert!(matches!(
            err,
            GuestMemoryError::IOError(err) if err.raw_os_error() == Some(libc::EOVERFLOW)
        ));
    }

    /// Chain a header, `segments` data buffers and a status, from descriptor 0 on.
    fn set_request(
        vq: &VirtQueue,
        request_type: u32,
        sector: u64,
        segments: &[(u64, u32)],
    ) -> GuestAddress {
        let (header_addr, status_addr) = (0x1000, 0x1800);
        vq.memory()
            .write_obj(
                RequestHeader::new(request_type, sector),
                GuestAddress(header_addr),
            )
            .unwrap();
        vq.dtable[0].set(header_addr, 16, VIRTQ_DESC_F_NEXT, 1);
        let data_flags = match request_type {
            VIRTIO_BLK_T_IN => VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE,
            _ => VIRTQ_DESC_F_NEXT,
        };
        let mut idx = 1;
        for &(addr, len) in segments {
            vq.dtable[usize::from(idx)].set(addr, len, data_flags, idx + 1);
            idx += 1;
        }
        vq.dtable[usize::from(idx)].set(status_addr, 1, VIRTQ_DESC_F_WRITE, 0);
        vq.memory()
            .write_obj(0xffu8, GuestAddress(status_addr))
            .unwrap();
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);
        vq.used.idx.set(0);
        GuestAddress(status_addr)
    }

    #[test]
    fn test_features_and_config_space() {
        let block = default_block(FileEngineType::Threaded);
        assert_ne!(block.avail_features() & (1 << VIRTIO_BLK_F_SEG_MAX), 0);
        assert!(block.accepts_segments());

        // capacity (8 sectors), size_max, seg_max
        let mut config = [0xffu8; 16];
        block.read_config(0, &mut config);
        assert_eq!(config[..8], 8u64.to_le_bytes());
        assert_eq!(config[8..12], 0u32.to_le_bytes());
        assert_eq!(config[12..], THREADED_SEG_MAX.to_le_bytes());
        // Partial reads, as the guest does them.
        let mut seg_max = [0u8; 4];
        block.read_config(12, &mut seg_max);
        assert_eq!(seg_max, THREADED_SEG_MAX.to_le_bytes());

        // The other engines do not offer the feature, and leave seg_max zero.
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let block = default_block(engine);
            assert_eq!(block.avail_features() & (1 << VIRTIO_BLK_F_SEG_MAX), 0);
            assert!(!block.accepts_segments());
            let mut config = [0xffu8; 16];
            block.read_config(0, &mut config);
            assert_eq!(config[..8], 8u64.to_le_bytes());
            assert_eq!(config[8..], [0; 8]);
        }

        // Nor does a formatted image, whose engine takes one buffer per request.
        let (_dir, descriptor) = create_test_vmdk("extent", 0);
        let mut config = default_config(
            descriptor.to_string_lossy().into_owned(),
            FileEngineType::Threaded,
        );
        config.is_read_only = true;
        config.image_format = DiskImageFormat::Vmdk;
        let block = VirtioBlock::new(config).unwrap();
        assert!(!block.accepts_segments());
        assert_eq!(block.config_space.seg_max, 0);
    }

    #[test]
    fn test_read_write() {
        let disk = TempFile::new().unwrap();
        disk.as_file().set_len(0x1000).unwrap();
        let mut block = default_block_with_path(
            disk.as_path().to_str().unwrap().to_string(),
            FileEngineType::Threaded,
        );
        block.spawn_worker(Arc::new(vec![])).unwrap();
        let mem = default_mem();
        let interrupt = default_interrupt();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);

        // The backing file is 8 sectors. Write 4 of them from three scattered buffers.
        let data: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        mem.write_slice(&data[..512], GuestAddress(0x4000)).unwrap();
        mem.write_slice(&data[512..1536], GuestAddress(0x2000))
            .unwrap();
        mem.write_slice(&data[1536..], GuestAddress(0x6000))
            .unwrap();
        let status_addr = set_request(
            &vq,
            VIRTIO_BLK_T_OUT,
            2,
            &[(0x4000, 512), (0x2000, 1024), (0x6000, 512)],
        );
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem.clone(), interrupt.clone()).unwrap();
        assert!(block.is_threaded_active());

        // Control messages are handled in order: the worker serves the queue for the kick
        // before it replies to the pause.
        block.kick();
        block.prepare_save();
        assert_eq!(vq.used.idx.get(), 1);
        assert_eq!(vq.used.ring[0].get().id, 0);
        assert_eq!(vq.used.ring[0].get().len, 1);
        assert_eq!(
            u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
            VIRTIO_BLK_S_OK
        );
        let mut written = vec![0u8; 2048];
        disk.as_file().read_exact_at(&mut written, 1024).unwrap();
        assert_eq!(written, data);
        // One request, however many buffers it had.
        assert_eq!(block.metrics.write_count.count(), 1);
        assert_eq!(block.metrics.write_bytes.count(), 2048);

        // Read them back as two buffers.
        let status_addr = set_request(&vq, VIRTIO_BLK_T_IN, 2, &[(0x8000, 1536), (0xa000, 512)]);
        vq.avail.ring[1].set(0);
        vq.avail.idx.set(2);
        vq.used.idx.set(1);
        block.kick();
        block.prepare_save();
        assert_eq!(vq.used.idx.get(), 2);
        assert_eq!(vq.used.ring[1].get().len, 2049);
        assert_eq!(
            u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
            VIRTIO_BLK_S_OK
        );
        let mut buf = vec![0u8; 2048];
        mem.read_slice(&mut buf[..1536], GuestAddress(0x8000))
            .unwrap();
        mem.read_slice(&mut buf[1536..], GuestAddress(0xa000))
            .unwrap();
        assert_eq!(buf, data);

        // A read that fails part way is an IO error.
        disk.as_file().set_len(0x800).unwrap();
        let status_addr = set_request(&vq, VIRTIO_BLK_T_IN, 2, &[(0x8000, 1536), (0xa000, 512)]);
        vq.avail.ring[2].set(0);
        vq.avail.idx.set(3);
        vq.used.idx.set(2);
        block.kick();
        block.prepare_save();
        assert_eq!(vq.used.idx.get(), 3);
        assert_eq!(vq.used.ring[2].get().len, 1);
        assert_eq!(
            u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
            VIRTIO_BLK_S_IOERR
        );
    }

    #[test]
    fn test_single_buffer_engines_take_one_buffer() {
        // A drive that does not offer the feature fails a request with two data buffers: its
        // second one is taken for the status, which has to be writable.
        let mut block = default_block(FileEngineType::Sync);
        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let status_addr = set_request(&vq, VIRTIO_BLK_T_OUT, 0, &[(0x2000, 512), (0x4000, 512)]);
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem.clone(), default_interrupt()).unwrap();
        block.process_virtio_queues().unwrap();
        assert_eq!(vq.used.idx.get(), 1);
        assert_eq!(vq.used.ring[0].get().len, 0);
        assert_eq!(mem.read_obj::<u8>(status_addr).unwrap(), 0xff);
    }

    #[test]
    fn test_segmented_parse_failures() {
        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 64);
        let parse = |request_type, sector, segments: &[(u64, u32)]| {
            set_request(&vq, request_type, sector, segments);
            let mut queue = vq.create_queue();
            let head = queue.pop().unwrap().unwrap();
            Request::parse_segmented(&head, &mem, 8)
        };

        // As many buffers as advertised, but no more.
        let max = usize::try_from(THREADED_SEG_MAX).unwrap();
        let segments: Vec<(u64, u32)> = (0..=max).map(|i| (0x2000 + 512 * i as u64, 0)).collect();
        let request = parse(VIRTIO_BLK_T_OUT, 0, &segments[..max]).unwrap();
        assert_eq!(request.segments.len(), max);
        assert!(matches!(
            parse(VIRTIO_BLK_T_OUT, 0, &segments),
            Err(VirtioBlockError::TooManySegments)
        ));

        // The total length counts: a multiple of the sector size, within the disk.
        parse(VIRTIO_BLK_T_OUT, 0, &[(0x2000, 256), (0x3000, 256)]).unwrap();
        assert!(matches!(
            parse(VIRTIO_BLK_T_OUT, 0, &[(0x2000, 512), (0x3000, 256)]),
            Err(VirtioBlockError::InvalidDataLength)
        ));
        assert!(matches!(
            parse(VIRTIO_BLK_T_OUT, 6, &[(0x2000, 512), (0x3000, 1024)]),
            Err(VirtioBlockError::InvalidOffset)
        ));
        assert!(matches!(
            parse(VIRTIO_BLK_T_OUT, 0, &[(0x2000, u32::MAX), (0x3000, 512)]),
            Err(VirtioBlockError::InvalidDataLength)
        ));
        // No data at all.
        assert!(matches!(
            parse(VIRTIO_BLK_T_IN, 0, &[]),
            Err(VirtioBlockError::DescriptorChainTooShort)
        ));

        // Every buffer has to have the direction of the request.
        set_request(&vq, VIRTIO_BLK_T_IN, 0, &[(0x2000, 512), (0x3000, 512)]);
        vq.dtable[2].flags.set(VIRTQ_DESC_F_NEXT);
        let mut queue = vq.create_queue();
        let head = queue.pop().unwrap().unwrap();
        assert!(matches!(
            Request::parse_segmented(&head, &mem, 8),
            Err(VirtioBlockError::UnexpectedReadOnlyDescriptor)
        ));
    }

    #[test]
    fn test_persistence() {
        let disk = TempFile::new().unwrap();
        disk.as_file().set_len(0x1000).unwrap();
        let disk_path = disk.as_path().to_str().unwrap().to_string();
        let block = default_block_with_path(disk_path.clone(), FileEngineType::Threaded);

        let serialized = bitcode::serialize(&block.save()).unwrap();
        let restored = VirtioBlock::restore(
            BlockConstructorArgs { mem: default_mem() },
            &bitcode::deserialize(&serialized).unwrap(),
        )
        .unwrap();
        assert!(restored.accepts_segments());
        assert_eq!(
            u32::from_le(restored.config_space.seg_max),
            THREADED_SEG_MAX
        );

        // A drive that did not offer the feature when its snapshot was taken keeps taking one
        // buffer per request.
        let block = default_block_with_path(disk_path, FileEngineType::Sync);
        let serialized = bitcode::serialize(&block.save()).unwrap();
        let restored = VirtioBlock::restore(
            BlockConstructorArgs { mem: default_mem() },
            &bitcode::deserialize(&serialized).unwrap(),
        )
        .unwrap();
        assert!(!restored.accepts_segments());
        assert_eq!(restored.config_space.seg_max, 0);
    }
}
