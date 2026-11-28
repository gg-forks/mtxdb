//! Immutable sorted runs that hold their values inline (`MTXRUN01`).
//!
//! A run is one file for one collection: entries in strictly increasing id
//! order, each carrying the LSN that wrote it and either a fixed-width value or
//! a delete. Unlike a locator cache, a run is **authoritative**: nothing else
//! can rebuild it. Damage is therefore always reported as an error and never as
//! an absent key.
//!
//! Version 1 is little-endian, and is laid out for **hash** ids:
//!
//! ```text
//! [64-byte header]
//! [entries, fixed stride, in id order]
//! [metadata: collection id, bucket bitmap, tags]
//! ```
//!
//! An id, read as a big-endian 128-bit number, is split into its top
//! `bucket_bits` (the bucket), the next `tag_bits` (the tag, 8 or 16), and the
//! rest. The metadata holds the bucket and tag of every entry; an entry on disk
//! holds the rest.
//!
//! - **Header:** magic `MTXRUN01`, version `u32`, value length `u16`, flags
//!   `u16` (zero), bucket bits `u32`, tag bits `u32`, entry count `u64`,
//!   metadata offset `u64`, metadata length `u64`, maximum LSN `u64`, metadata
//!   CRC32 `u32`, and a zero `u32`. The CRC covers the header (with the CRC
//!   field zeroed) and the metadata.
//! - **Entry:** the id's low `ceil((128 - bucket_bits - tag_bits) / 8)` bytes,
//!   LSN `u64`, kind `u8` (0 put, 1 delete), the value (zero for a delete), and
//!   a CRC32 over the **whole** id followed by the LSN, kind and value. Bits
//!   that the suffix repeats from the bucket or tag must agree with them.
//! - **Bitmap:** for each bucket, one 1-bit per entry and then a 0-bit, packed
//!   into `u64` words, lowest bit first. Unused bits are zero.
//! - **Tags:** one per entry, in entry order.
//!
//! A lookup finds its bucket in the bitmap and binary-searches the bucket's
//! tags. With no equal tag the id is absent, with **no disk read**; this is
//! safe because the metadata checksum was verified at open. Otherwise it reads
//! the equal-tag entries, which are adjacent, and verifies each one it uses.
//! A large equal-tag range is binary-searched on disk, so ids ground to share a
//! bucket and tag cost a logarithmic number of reads, not a scan. There is no
//! interpolation search. Reads use positioned I/O, not a mapping.
//!
//! The header's maximum LSN is the largest LSN of an entry in the file. It is
//! **not** a statement about what the run covers: a merge may drop the newest
//! delete. Coverage belongs to whatever records the set of live runs.
//!
//! See `docs/docs/2026-11-28-o4-compacted-runs-design.md`. The engine does not
//! use this format yet.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// File magic of a run.
pub const SORTED_RUN_MAGIC: [u8; 8] = *b"MTXRUN01";
/// Format version written by [`SortedRunWriter`].
pub const SORTED_RUN_VERSION: u32 = 1;
/// Largest accepted value length in bytes.
pub const MAX_VALUE_LEN: u16 = 1024;

const HEADER_LEN: usize = 64;
const CRC_AT: usize = 56;
const ID_LEN: usize = 16;
const ID_BITS: u32 = 128;
const ENTRY_CRC_LEN: usize = 4;
const KIND_PUT: u8 = 0;
const KIND_DELETE: u8 = 1;

/// Most bucket bits a run uses; beyond this, buckets just hold more entries.
const MAX_BUCKET_BITS: u32 = 28;
/// Runs expected to hold fewer entries than this use 16-bit tags, whose extra
/// byte is cheap there and rejects far more absent ids.
const WIDE_TAG_BELOW: u64 = 1 << 20;
/// Zero bits between the positions remembered for selecting a bucket.
const SELECT_STRIDE: u64 = 256;
/// Most equal-tag entries read in one piece.
const MAX_SCAN: u64 = 64;
/// Batched reads join entry ranges separated by at most this many bytes.
const COALESCE_GAP: u64 = 4096;
/// Largest joined batch read, in bytes.
const MAX_READ: u64 = 256 * 1024;
/// Target bytes for one sequential iteration read. Chunking by bytes, not
/// slots, keeps a run with a large value from reading megabytes at a time.
const ITER_CHUNK_BYTES: u64 = 128 * 1024;

/// Identity of an entry.
pub type RunId = [u8; ID_LEN];

/// Why a run could not be written, read or merged.
#[derive(Debug)]
pub enum SortedRunError {
    /// An I/O operation failed.
    Io(io::Error),
    /// The file is not a well-formed, intact run.
    Corrupt(&'static str),
    /// Entries were not pushed in strictly increasing id order.
    OutOfOrder,
    /// A value's length differs from the run's value length.
    ValueLength {
        /// Length the run was created with.
        expected: usize,
        /// Length that was supplied.
        actual: usize,
    },
    /// The writer or merge was configured with unusable parameters.
    InvalidConfig(&'static str),
    /// Two inputs hold different entries for one id at the same LSN.
    Conflict(RunId),
    /// An earlier write failed, so the writer cannot publish.
    Poisoned,
}

impl fmt::Display for SortedRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "sorted run I/O error: {error}"),
            Self::Corrupt(what) => write!(f, "corrupt sorted run: {what}"),
            Self::OutOfOrder => f.write_str("sorted run entries are out of order"),
            Self::ValueLength { expected, actual } => write!(
                f,
                "sorted run value length is {actual}, expected {expected}"
            ),
            Self::InvalidConfig(what) => write!(f, "invalid sorted run configuration: {what}"),
            Self::Conflict(id) => {
                write!(f, "conflicting entries at one LSN for id {id:02x?}")
            }
            Self::Poisoned => f.write_str("sorted run writer failed earlier"),
        }
    }
}

impl std::error::Error for SortedRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SortedRunError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What an entry does to its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOp {
    /// The id maps to this value.
    Put(Vec<u8>),
    /// The id has no value; older runs must not be consulted.
    Delete,
}

/// The newest state one run holds for an id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRecord {
    /// LSN of the write that produced this state.
    pub lsn: u64,
    /// The write itself.
    pub op: RunOp,
}

/// One entry of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEntry {
    /// The entry's identity.
    pub id: RunId,
    /// The entry's state.
    pub record: RunRecord,
}

/// Facts about a published run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSummary {
    /// Entries in the run, deletes included.
    pub entry_count: u64,
    /// Id bits that select a bucket.
    pub bucket_bits: u32,
    /// Id bits kept in memory per entry besides the bucket.
    pub tag_bits: u32,
    /// Largest entry LSN. Not a coverage claim.
    pub max_lsn: u64,
    /// File length in bytes.
    pub file_len: u64,
}

/// How a run splits ids between memory and disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shape {
    bucket_bits: u32,
    tag_bits: u32,
    value_len: u16,
}

impl Shape {
    /// The shape for a run expected to hold `expected` entries: about one entry
    /// per bucket.
    fn for_entries(expected: u64, value_len: u16) -> Self {
        let bucket_bits = u64::BITS
            .saturating_sub(expected.max(1).saturating_sub(1).leading_zeros())
            .min(MAX_BUCKET_BITS);
        Self {
            bucket_bits,
            tag_bits: if expected < WIDE_TAG_BELOW { 16 } else { 8 },
            value_len,
        }
    }

    /// Id bits not held by the bucket or the tag. Between 84 and 120.
    fn rest_bits(self) -> u32 {
        ID_BITS
            .saturating_sub(self.bucket_bits)
            .saturating_sub(self.tag_bits)
    }

    fn suffix_len(self) -> usize {
        self.rest_bits().div_ceil(8) as usize
    }

    fn tag_len(self) -> usize {
        (self.tag_bits / 8) as usize
    }

    fn stride(self) -> usize {
        self.suffix_len()
            .saturating_add(8 + 1 + ENTRY_CRC_LEN)
            .saturating_add(usize::from(self.value_len))
    }

    fn buckets(self) -> u64 {
        1_u64 << self.bucket_bits
    }

    fn bucket_of(self, id: &RunId) -> u64 {
        let number = u128::from_be_bytes(*id);
        let top = number
            .checked_shr(ID_BITS.saturating_sub(self.bucket_bits))
            .unwrap_or(0);
        u64::try_from(top).expect("bucket bits fit in u64")
    }

    fn tag_of(self, id: &RunId) -> u16 {
        let number = u128::from_be_bytes(*id) >> self.rest_bits();
        let mask = (1_u128 << self.tag_bits).saturating_sub(1);
        u16::try_from(number & mask).expect("a tag is at most 16 bits")
    }

    /// The id a stored suffix stands for in `bucket` with `tag`, or `None` if
    /// the suffix disagrees with them on a bit it repeats.
    fn rebuild_id(self, bucket: u64, tag: u16, suffix: &[u8]) -> Option<RunId> {
        let mut wide = [0_u8; ID_LEN];
        wide[ID_LEN.saturating_sub(suffix.len())..].copy_from_slice(suffix);
        let stored = u128::from_be_bytes(wide);
        let rest = self.rest_bits();
        let high = u128::from(bucket)
            .checked_shl(ID_BITS.saturating_sub(self.bucket_bits))
            .unwrap_or(0)
            | (u128::from(tag) << rest);
        let id = high | (stored & (1_u128 << rest).saturating_sub(1));
        let id = id.to_be_bytes();
        (id[ID_LEN.saturating_sub(suffix.len())..] == *suffix).then_some(id)
    }
}

fn temp_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(".tmp");
    PathBuf::from(name)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    crate::shard::sync_directory(parent)
}

/// Positioned read of exactly `buf.len()` bytes at `offset`.
///
/// Unix has `FileExt::read_exact_at`; Windows has no exact variant, so loop
/// over `seek_read` (which also takes the offset, leaving the file pointer
/// untouched and keeping concurrent readers lock-free).
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as _;
        let mut buf = buf;
        let mut offset = offset;
        while !buf.is_empty() {
            let written = file.seek_read(buf, offset)?;
            if written == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
            }
            buf = &mut buf[written..];
            offset = offset.saturating_add(written as u64);
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Fallback for exotic targets: `&File` implements `Read`/`Seek`, but
        // this shares the file cursor, so it is not safe for concurrent reads.
        let mut file = file;
        io::Seek::seek(&mut file, io::SeekFrom::Start(offset))?;
        io::Read::read_exact(&mut file, buf)
    }
}

/// Map a run's metadata tail read-only.
///
/// The mapping is shared by every process that opens the run, and the file is
/// immutable once published, so no copy is needed.
#[allow(unsafe_code)]
fn map_metadata(file: &File, offset: u64, len: usize) -> io::Result<memmap2::Mmap> {
    // SAFETY: `offset..offset+len` was just bounded against the file length by
    // the caller, the file is only ever read after publication, and the
    // mapping keeps the pages alive for its own lifetime.
    unsafe {
        memmap2::MmapOptions::new()
            .offset(offset)
            .len(len)
            .map(file)
    }
}

fn entry_crc(id: &RunId, body: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(id);
    hasher.update(body);
    hasher.finalize()
}

/// Append bit `value` at position `len` of a packed bitmap.
fn push_bit(words: &mut Vec<u64>, len: &mut u64, value: bool) {
    let shift = *len % 64;
    if shift == 0 {
        words.push(0);
    }
    if value {
        if let Some(word) = words.last_mut() {
            *word |= 1 << shift;
        }
    }
    *len = len.saturating_add(1);
}

/// Streaming writer of one run.
///
/// Nothing is visible at the destination until [`Self::finish`] succeeds.
/// Dropping an unfinished writer removes its temporary file. Publication never
/// replaces an existing file.
///
/// Entry data streams to disk. The index (one tag per entry plus the bucket
/// bitmap) stays in memory until [`Self::finish`].
#[derive(Debug)]
pub struct SortedRunWriter {
    file: BufWriter<File>,
    path: PathBuf,
    temp: PathBuf,
    collection_id: [u8; 16],
    shape: Shape,
    bitmap: Vec<u64>,
    bitmap_len: u64,
    /// The bucket whose entries are being appended to the bitmap.
    open_bucket: u64,
    tags: Vec<u8>,
    entry: Vec<u8>,
    last_id: Option<RunId>,
    entry_count: u64,
    max_lsn: u64,
    poisoned: bool,
}

impl SortedRunWriter {
    /// Start a run that will be published at `path`. `expected_entries` sizes
    /// the index and should be the entry count or a close upper bound; any
    /// number of entries may be pushed.
    ///
    /// # Errors
    /// Returns [`SortedRunError::InvalidConfig`] for a value length outside the
    /// accepted range, or an I/O error, including when the temporary file
    /// `<path>.tmp` already exists.
    pub fn create(
        path: &Path,
        collection_id: [u8; 16],
        value_len: u16,
        expected_entries: u64,
    ) -> Result<Self, SortedRunError> {
        if value_len == 0 || value_len > MAX_VALUE_LEN {
            return Err(SortedRunError::InvalidConfig("value length"));
        }
        let temp = temp_path(path);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let mut writer = Self {
            file: BufWriter::new(file),
            path: path.to_path_buf(),
            temp,
            collection_id,
            shape: Shape::for_entries(expected_entries, value_len),
            bitmap: Vec::new(),
            bitmap_len: 0,
            open_bucket: 0,
            tags: Vec::new(),
            entry: Vec::new(),
            last_id: None,
            entry_count: 0,
            max_lsn: 0,
            poisoned: false,
        };
        // The real header is written last, so a partial file has no magic.
        writer.file.write_all(&[0; HEADER_LEN])?;
        Ok(writer)
    }

    /// Append one entry. Ids must be strictly increasing.
    ///
    /// # Errors
    /// Returns [`SortedRunError::OutOfOrder`] or
    /// [`SortedRunError::ValueLength`] for rejected input, which leaves the
    /// writer usable, or an I/O error, after which it cannot publish.
    pub fn push(&mut self, entry: &RunEntry) -> Result<(), SortedRunError> {
        if self.poisoned {
            return Err(SortedRunError::Poisoned);
        }
        if self.last_id.is_some_and(|last| last >= entry.id) {
            return Err(SortedRunError::OutOfOrder);
        }
        let value_len = usize::from(self.shape.value_len);
        if let RunOp::Put(value) = &entry.record.op {
            if value.len() != value_len {
                return Err(SortedRunError::ValueLength {
                    expected: value_len,
                    actual: value.len(),
                });
            }
        }
        let suffix_len = self.shape.suffix_len();
        self.entry.clear();
        self.entry
            .extend_from_slice(&entry.id[ID_LEN.saturating_sub(suffix_len)..]);
        self.entry
            .extend_from_slice(&entry.record.lsn.to_le_bytes());
        match &entry.record.op {
            RunOp::Put(value) => {
                self.entry.push(KIND_PUT);
                self.entry.extend_from_slice(value);
            }
            RunOp::Delete => {
                self.entry.push(KIND_DELETE);
                self.entry
                    .resize(self.entry.len().saturating_add(value_len), 0);
            }
        }
        let crc = entry_crc(&entry.id, &self.entry[suffix_len..]);
        self.entry.extend_from_slice(&crc.to_le_bytes());
        if let Err(error) = self.file.write_all(&self.entry) {
            self.poisoned = true;
            return Err(error.into());
        }

        let bucket = self.shape.bucket_of(&entry.id);
        while self.open_bucket < bucket {
            push_bit(&mut self.bitmap, &mut self.bitmap_len, false);
            self.open_bucket = self.open_bucket.saturating_add(1);
        }
        push_bit(&mut self.bitmap, &mut self.bitmap_len, true);
        let tag = self.shape.tag_of(&entry.id).to_le_bytes();
        self.tags.extend_from_slice(&tag[..self.shape.tag_len()]);

        self.entry_count = self.entry_count.saturating_add(1);
        self.max_lsn = self.max_lsn.max(entry.record.lsn);
        self.last_id = Some(entry.id);
        Ok(())
    }

    /// Make the run durable and publish it. Returns `None`, publishing nothing,
    /// when no entry was pushed.
    ///
    /// # Errors
    /// Returns an I/O error, including [`io::ErrorKind::AlreadyExists`] when
    /// the destination exists. If only the final directory sync fails, the file
    /// is at its destination but its publication is not known to be durable,
    /// and the caller must not rely on it.
    pub fn finish(mut self) -> Result<Option<RunSummary>, SortedRunError> {
        if self.poisoned {
            return Err(SortedRunError::Poisoned);
        }
        if self.entry_count == 0 {
            return Ok(None);
        }
        while self.open_bucket < self.shape.buckets() {
            push_bit(&mut self.bitmap, &mut self.bitmap_len, false);
            self.open_bucket = self.open_bucket.saturating_add(1);
        }

        let mut meta = Vec::with_capacity(
            self.bitmap
                .len()
                .saturating_mul(8)
                .saturating_add(self.tags.len())
                .saturating_add(ID_LEN),
        );
        meta.extend_from_slice(&self.collection_id);
        for word in &self.bitmap {
            meta.extend_from_slice(&word.to_le_bytes());
        }
        meta.extend_from_slice(&self.tags);

        let meta_offset = self
            .entry_count
            .saturating_mul(self.shape.stride() as u64)
            .saturating_add(HEADER_LEN as u64);
        let mut header = [0_u8; HEADER_LEN];
        header[0..8].copy_from_slice(&SORTED_RUN_MAGIC);
        header[8..12].copy_from_slice(&SORTED_RUN_VERSION.to_le_bytes());
        header[12..14].copy_from_slice(&self.shape.value_len.to_le_bytes());
        header[16..20].copy_from_slice(&self.shape.bucket_bits.to_le_bytes());
        header[20..24].copy_from_slice(&self.shape.tag_bits.to_le_bytes());
        header[24..32].copy_from_slice(&self.entry_count.to_le_bytes());
        header[32..40].copy_from_slice(&meta_offset.to_le_bytes());
        header[40..48].copy_from_slice(&(meta.len() as u64).to_le_bytes());
        header[48..56].copy_from_slice(&self.max_lsn.to_le_bytes());
        let crc = meta_crc(&header, &meta);
        header[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());

        self.file.write_all(&meta)?;
        self.file.flush()?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&header)?;
        self.file.flush()?;
        self.file.get_ref().sync_all()?;
        // A hard link publishes atomically and, unlike rename, refuses to
        // replace a published run. Drop removes the temporary name.
        fs::hard_link(&self.temp, &self.path)?;
        fs::remove_file(&self.temp)?;
        sync_parent(&self.path)?;

        Ok(Some(RunSummary {
            entry_count: self.entry_count,
            bucket_bits: self.shape.bucket_bits,
            tag_bits: self.shape.tag_bits,
            max_lsn: self.max_lsn,
            file_len: meta_offset.saturating_add(meta.len() as u64),
        }))
    }
}

impl Drop for SortedRunWriter {
    fn drop(&mut self) {
        // Already gone after a successful publication.
        let _ = fs::remove_file(&self.temp);
    }
}

fn meta_crc(header: &[u8; HEADER_LEN], meta: &[u8]) -> u32 {
    let mut zeroed = *header;
    zeroed[CRC_AT..CRC_AT + 4].fill(0);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&zeroed);
    hasher.update(meta);
    hasher.finalize()
}

fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().expect("two-byte field"))
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four-byte field"))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight-byte field"))
}

/// Record the position of every zero bit whose rank is a multiple of
/// [`SELECT_STRIDE`]. `first_rank` is the rank of the zero at `start`, and
/// `count` is the number of consecutive zeros beginning there. Returns
/// `count` so the caller can advance its zero counter.
fn record_zero_selects(selects: &mut Vec<u64>, first_rank: u64, start: u64, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    let remainder = first_rank
        .checked_rem(SELECT_STRIDE)
        .expect("the select stride is nonzero");
    let mut offset = if remainder == 0 {
        0
    } else {
        SELECT_STRIDE.saturating_sub(remainder)
    };
    while offset < count {
        selects.push(start.saturating_add(offset));
        offset = offset.saturating_add(SELECT_STRIDE);
    }
    count
}

/// A published run opened for reading.
///
/// The collection id, bucket bitmap and tags are a read-only mapping of the
/// run's metadata tail, so every process sharing the file shares one copy in
/// the page cache instead of copying it into private heap. Only the select
/// positions are derived at open and held per process. Entry data stays on
/// disk.
#[derive(Debug)]
pub struct SortedRun {
    /// Lookup descriptor, advised random: point reads must not drag in
    /// readahead on a spinning disk.
    file: File,
    /// A second descriptor, advised sequential, used only by [`Self::entries`]
    /// and merges so compaction keeps full streaming throughput.
    sequential: File,
    collection_id: [u8; 16],
    shape: Shape,
    entry_count: u64,
    max_lsn: u64,
    file_len: u64,
    meta_crc: u32,
    /// `meta_offset..file_len`: collection id, bitmap words, then tags.
    meta: memmap2::Mmap,
    bitmap_words: usize,
    tags_offset: usize,
    /// `selects[i]` is the position of zero bit number `i * SELECT_STRIDE`.
    selects: Vec<u64>,
    reads: AtomicU64,
}

impl SortedRun {
    /// Open a run and check its header, metadata checksum and index. Each entry
    /// is checked when it is read.
    ///
    /// # Errors
    /// Returns [`SortedRunError::Corrupt`] for a damaged or foreign file, or an
    /// I/O error.
    ///
    /// # Panics
    /// Does not panic: the fixed-width conversions follow the length checks.
    ///
    /// The eager tag-order scan is part of open on purpose: [`Self::get`]
    /// narrows a search with the tag bounds, so unsorted tags could make it
    /// report an existing id as missing **without reading any entry**. The
    /// metadata checksum proves the bytes are the ones the writer stored, not
    /// that the writer sorted them. The benchmark keeps its own copy of this
    /// open for measuring the scan's cost; the library never skips it.
    pub fn open(path: &Path) -> Result<Self, SortedRunError> {
        use SortedRunError::Corrupt;

        let file = File::open(path)?;
        // Deliberately *not* advised random yet: `RANDOM` sets `FMODE_RANDOM`
        // on the file description, which also turns off sequential page-fault
        // readahead for mappings of this descriptor. The checksum and
        // `index_bitmap` below fault the metadata tail in sequentially, so the
        // advice goes on only after they have run.
        let sequential = File::open(path)?;
        crate::io::advise_sequential(&sequential);
        let file_len = file.metadata()?.len();
        if file_len < HEADER_LEN as u64 {
            return Err(Corrupt("shorter than the header"));
        }
        let mut header = [0_u8; HEADER_LEN];
        read_exact_at(&file, &mut header, 0)?;
        if header[0..8] != SORTED_RUN_MAGIC {
            return Err(Corrupt("magic"));
        }
        if le_u32(&header[8..12]) != SORTED_RUN_VERSION {
            return Err(Corrupt("version"));
        }
        let shape = Shape {
            value_len: le_u16(&header[12..14]),
            bucket_bits: le_u32(&header[16..20]),
            tag_bits: le_u32(&header[20..24]),
        };
        let entry_count = le_u64(&header[24..32]);
        let meta_offset = le_u64(&header[32..40]);
        let meta_len = le_u64(&header[40..48]);
        let max_lsn = le_u64(&header[48..56]);
        if le_u16(&header[14..16]) != 0 || le_u32(&header[60..64]) != 0 {
            return Err(Corrupt("reserved field"));
        }
        if shape.value_len == 0
            || shape.value_len > MAX_VALUE_LEN
            || shape.bucket_bits > MAX_BUCKET_BITS
            || !matches!(shape.tag_bits, 8 | 16)
            || entry_count == 0
        {
            return Err(Corrupt("header parameters"));
        }
        let data_end = entry_count
            .checked_mul(shape.stride() as u64)
            .and_then(|len| len.checked_add(HEADER_LEN as u64));
        if data_end != Some(meta_offset) || meta_offset.checked_add(meta_len) != Some(file_len) {
            return Err(Corrupt("metadata bounds"));
        }
        // With the bounds above, this ties the allocation to the file length.
        let bitmap_bits = entry_count.saturating_add(shape.buckets());
        let word_count = bitmap_bits.div_ceil(64);
        let expected_meta_len = entry_count
            .checked_mul(shape.tag_len() as u64)
            .and_then(|tags| tags.checked_add(word_count.saturating_mul(8)))
            .and_then(|len| len.checked_add(ID_LEN as u64));
        if expected_meta_len != Some(meta_len) {
            return Err(Corrupt("metadata length"));
        }
        let meta_len = usize::try_from(meta_len).map_err(|_| Corrupt("metadata length"))?;
        let bitmap_words = usize::try_from(word_count).map_err(|_| Corrupt("metadata length"))?;
        let tags_offset = ID_LEN
            .checked_add(bitmap_words.saturating_mul(8))
            .ok_or(Corrupt("metadata length"))?;
        let meta = map_metadata(&file, meta_offset, meta_len)?;
        // Open walks the whole mapping twice (checksum, then bitmap scan).
        // Ask for one sequential prefetch instead of letting each fault pull a
        // readahead window past the mapping; at eight runs that overshoot was
        // 3.5x the metadata size.
        let _ = meta.advise(memmap2::Advice::WillNeed);
        if meta_crc(&header, &meta) != le_u32(&header[CRC_AT..CRC_AT + 4]) {
            return Err(Corrupt("metadata checksum"));
        }

        let collection_id: [u8; 16] = meta[..ID_LEN].try_into().expect("collection id width");

        let mut run = Self {
            file,
            sequential,
            collection_id,
            shape,
            entry_count,
            max_lsn,
            file_len,
            meta_crc: le_u32(&header[CRC_AT..CRC_AT + 4]),
            meta,
            bitmap_words,
            tags_offset,
            // Exactly one checkpoint per `SELECT_STRIDE` zeros.
            selects: Vec::with_capacity(
                usize::try_from(shape.buckets().div_ceil(SELECT_STRIDE)).unwrap_or(0),
            ),
            reads: AtomicU64::new(0),
        };
        run.index_bitmap(bitmap_bits)?;
        // The metadata mapping has been faulted in sequentially. From here the
        // descriptor is used for scattered point reads, so suppress readahead
        // on it (and on the mapping, which shares this file description).
        crate::io::advise_random(&run.file);
        Ok(run)
    }

    /// The run's metadata, mapped read-only and shared through the page cache.
    #[must_use]
    pub fn mapped_bytes(&self) -> u64 {
        self.meta.len() as u64
    }

    fn word_at(&self, index: usize) -> Option<u64> {
        let start = ID_LEN.checked_add(index.checked_mul(8)?)?;
        let bytes = self.meta.get(start..start.checked_add(8)?)?;
        Some(u64::from_le_bytes(
            bytes.try_into().expect("eight-byte bitmap word"),
        ))
    }

    fn word(&self, index: usize) -> u64 {
        self.word_at(index).expect("validated bitmap word")
    }

    /// Check the bitmap against the header, check that tags rise within each
    /// bucket, and remember one select position per [`SELECT_STRIDE`] zeros.
    ///
    /// Scan whole words, not bits: a 10M-entry run has ~27M bitmap positions,
    /// and a per-bit loop makes every cold open pay for all of them.
    fn index_bitmap(&mut self, bitmap_bits: u64) -> Result<(), SortedRunError> {
        use SortedRunError::Corrupt;

        let (mut entries, mut zeros) = (0_u64, 0_u64);
        let mut previous_tag = None;
        let words = self.bitmap_words as u64;
        let mut word_index = 0_u64;
        while word_index < words {
            let word_start = word_index.saturating_mul(64);
            if word_start >= bitmap_bits {
                break;
            }
            let bits_in_word = bitmap_bits.saturating_sub(word_start).min(64);
            let mask = if bits_in_word == 64 {
                u64::MAX
            } else {
                let shift = u32::try_from(bits_in_word).expect("bits in a word fit u32");
                1_u64
                    .checked_shl(shift)
                    .expect("a partial word shifts by less than 64")
                    .saturating_sub(1)
            };
            let index = usize::try_from(word_index).expect("word fits");
            let Some(word) = self.word_at(index) else {
                return Err(Corrupt("bitmap length"));
            };
            let mut remaining = word & mask;
            let mut cursor = 0_u64;
            loop {
                if remaining == 0 {
                    if cursor < bits_in_word {
                        zeros = zeros.saturating_add(record_zero_selects(
                            &mut self.selects,
                            zeros,
                            word_start.saturating_add(cursor),
                            bits_in_word.saturating_sub(cursor),
                        ));
                        previous_tag = None;
                    }
                    break;
                }
                let offset = u64::from(remaining.trailing_zeros());
                if offset > cursor {
                    zeros = zeros.saturating_add(record_zero_selects(
                        &mut self.selects,
                        zeros,
                        word_start.saturating_add(cursor),
                        offset.saturating_sub(cursor),
                    ));
                    previous_tag = None;
                }
                if entries == self.entry_count {
                    return Err(Corrupt("bitmap entry count"));
                }
                let tag = self.tag(entries);
                if previous_tag.is_some_and(|previous| previous > tag) {
                    return Err(Corrupt("tag order"));
                }
                previous_tag = Some(tag);
                entries = entries.saturating_add(1);
                remaining &= remaining.saturating_sub(1);
                cursor = offset.saturating_add(1);
            }
            word_index = word_index.saturating_add(1);
        }

        let ends_closed = bitmap_bits
            .checked_sub(1)
            .is_some_and(|last| !self.bit(last));
        // Every bit past the declared length must be zero. Only the last
        // partial word needs a mask; the rest are whole words.
        let split = usize::try_from(bitmap_bits / 64).expect("word offset fits");
        let tail = bitmap_bits % 64;
        let mut padding_clear = tail == 0
            || self
                .word_at(split)
                .is_none_or(|word| word & (u64::MAX << tail) == 0);
        if padding_clear {
            let after = if tail == 0 {
                split
            } else {
                split.saturating_add(1)
            };
            padding_clear = (after..self.bitmap_words)
                .all(|index| self.word_at(index).is_some_and(|word| word == 0));
        }
        if entries != self.entry_count
            || zeros != self.shape.buckets()
            || !ends_closed
            || !padding_clear
        {
            return Err(Corrupt("bitmap shape"));
        }
        Ok(())
    }

    fn bit(&self, position: u64) -> bool {
        usize::try_from(position / 64)
            .ok()
            .and_then(|word| self.word_at(word))
            .is_some_and(|word| word >> (position % 64) & 1 == 1)
    }

    fn tag(&self, slot: u64) -> u16 {
        let len = self.shape.tag_len();
        let start = usize::try_from(slot)
            .expect("slots fit the tags")
            .saturating_mul(len)
            .saturating_add(self.tags_offset);
        let end = start.saturating_add(len);
        let mut tag = [0_u8; 2];
        tag[..len].copy_from_slice(&self.meta[start..end]);
        u16::from_le_bytes(tag)
    }

    /// Position of zero bit number `rank`, which must exist.
    fn select_zero(&self, rank: u64) -> u64 {
        let sample = usize::try_from(rank / SELECT_STRIDE).expect("sample index fits");
        let start = self.selects[sample];
        let mut remaining = rank % SELECT_STRIDE;
        if remaining == 0 {
            return start;
        }
        // Look for the `remaining`-th zero after `start`, a word at a time.
        let mut word = usize::try_from(start / 64).expect("word index fits");
        let mut zeros = !self.word(word) & (u64::MAX << (start % 64)) & !(1 << (start % 64));
        loop {
            let found = u64::from(zeros.count_ones());
            if found >= remaining {
                for _ in 1..remaining {
                    zeros &= zeros.wrapping_sub(1);
                }
                return (word as u64)
                    .saturating_mul(64)
                    .saturating_add(u64::from(zeros.trailing_zeros()));
            }
            remaining = remaining.saturating_sub(found);
            word = word.saturating_add(1);
            zeros = !self.word(word);
        }
    }

    /// The entry slots of `bucket`.
    fn bucket_slots(&self, bucket: u64) -> Range<u64> {
        // The bucket's ones start after zero number `bucket - 1`. Before them
        // there are `bucket` zeros; every other earlier bit is an entry.
        let first_bit = bucket
            .checked_sub(1)
            .map_or(0, |previous| self.select_zero(previous).saturating_add(1));
        let start = first_bit.saturating_sub(bucket);
        start..start.saturating_add(self.ones_from(first_bit))
    }

    /// Length of the run of one-bits at `position`. The bitmap ends in a zero.
    fn ones_from(&self, position: u64) -> u64 {
        let mut word = usize::try_from(position / 64).expect("word index fits");
        let mut shift = position % 64;
        let mut count = 0_u64;
        loop {
            // Shifting in zeros keeps the result within the word.
            let ones = u64::from((!(self.word(word) >> shift)).trailing_zeros());
            count = count.saturating_add(ones);
            if ones < 64_u64.saturating_sub(shift) {
                return count;
            }
            word = word.saturating_add(1);
            shift = 0;
        }
    }

    /// First slot in `slots` whose tag is not below (`past` false) or is above
    /// (`past` true) `tag`.
    fn tag_bound(&self, slots: Range<u64>, tag: u16, past: bool) -> u64 {
        let (mut low, mut high) = (slots.start, slots.end);
        while low < high {
            let middle = low.midpoint(high);
            let held = self.tag(middle);
            if held < tag || (past && held == tag) {
                low = middle.saturating_add(1);
            } else {
                high = middle;
            }
        }
        low
    }

    /// The adjacent slots that could hold `id`. Empty means the run lacks it.
    fn candidates(&self, id: &RunId) -> Range<u64> {
        let slots = self.bucket_slots(self.shape.bucket_of(id));
        let tag = self.shape.tag_of(id);
        let start = self.tag_bound(slots.clone(), tag, false);
        start..self.tag_bound(start..slots.end, tag, true)
    }

    fn read_slots(&self, slots: Range<u64>) -> Result<Vec<u8>, SortedRunError> {
        self.read_slots_on(&self.file, slots)
    }

    fn read_slots_on(&self, file: &File, slots: Range<u64>) -> Result<Vec<u8>, SortedRunError> {
        let stride = self.shape.stride() as u64;
        let len = slots.end.saturating_sub(slots.start).saturating_mul(stride);
        let mut bytes = vec![0_u8; usize::try_from(len).expect("read length fits")];
        let offset = slots
            .start
            .saturating_mul(stride)
            .saturating_add(HEADER_LEN as u64);
        read_exact_at(file, &mut bytes, offset)?;
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(bytes)
    }

    /// Verify one stored entry whose index says it is in `bucket` with `tag`.
    fn decode(&self, bucket: u64, tag: u16, bytes: &[u8]) -> Result<RunEntry, SortedRunError> {
        use SortedRunError::Corrupt;

        let suffix_len = self.shape.suffix_len();
        let crc_at = bytes.len().saturating_sub(ENTRY_CRC_LEN);
        let id = self
            .shape
            .rebuild_id(bucket, tag, &bytes[..suffix_len])
            .ok_or(Corrupt("entry disagrees with the index"))?;
        let body = &bytes[suffix_len..crc_at];
        if entry_crc(&id, body) != le_u32(&bytes[crc_at..]) {
            return Err(Corrupt("entry checksum"));
        }
        let lsn = le_u64(&body[..8]);
        if lsn > self.max_lsn {
            return Err(Corrupt("entry LSN above the maximum"));
        }
        let value = &body[9..];
        let op = match body[8] {
            KIND_PUT => RunOp::Put(value.to_vec()),
            KIND_DELETE if value.iter().all(|&byte| byte == 0) => RunOp::Delete,
            _ => return Err(Corrupt("entry kind")),
        };
        Ok(RunEntry {
            id,
            record: RunRecord { lsn, op },
        })
    }

    /// Find `id` among `candidates`, whose bytes are `bytes`.
    fn scan(
        &self,
        id: &RunId,
        candidates: Range<u64>,
        bytes: &[u8],
    ) -> Result<Option<RunRecord>, SortedRunError> {
        let bucket = self.shape.bucket_of(id);
        let tag = self.shape.tag_of(id);
        let mut found = None;
        let mut previous: Option<RunId> = None;
        // Every candidate is verified, so damage to the one that should match
        // is an error rather than a miss.
        for (_, entry) in candidates.zip(bytes.chunks_exact(self.shape.stride())) {
            let entry = self.decode(bucket, tag, entry)?;
            if previous.is_some_and(|previous| previous >= entry.id) {
                return Err(SortedRunError::Corrupt("entry order"));
            }
            previous = Some(entry.id);
            if entry.id == *id {
                found = Some(entry.record);
            }
        }
        Ok(found)
    }

    /// [`Self::scan`] for a range too large to read: binary search on disk.
    fn search_disk(
        &self,
        id: &RunId,
        candidates: Range<u64>,
    ) -> Result<Option<RunRecord>, SortedRunError> {
        let bucket = self.shape.bucket_of(id);
        let tag = self.shape.tag_of(id);
        let (mut low, mut high) = (candidates.start, candidates.end);
        while high.saturating_sub(low) > MAX_SCAN {
            let middle = low.midpoint(high);
            let bytes = self.read_slots(middle..middle.saturating_add(1))?;
            let entry = self.decode(bucket, tag, &bytes)?;
            match entry.id.cmp(id) {
                std::cmp::Ordering::Less => low = middle.saturating_add(1),
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(Some(entry.record)),
            }
        }
        let bytes = self.read_slots(low..high)?;
        self.scan(id, low..high, &bytes)
    }

    /// The run's state for `id`. `None` means this run says nothing about it,
    /// so older runs still apply; [`RunOp::Delete`] means they do not.
    ///
    /// # Errors
    /// Returns [`SortedRunError::Corrupt`] if a needed entry is damaged, or an
    /// I/O error.
    pub fn get(&self, id: &RunId) -> Result<Option<RunRecord>, SortedRunError> {
        let candidates = self.candidates(id);
        match candidates.end.saturating_sub(candidates.start) {
            0 => Ok(None),
            count if count > MAX_SCAN => self.search_disk(id, candidates),
            _ => {
                let bytes = self.read_slots(candidates.clone())?;
                self.scan(id, candidates, &bytes)
            }
        }
    }

    /// [`Self::get`] for many ids, in request order. Reads run in file order,
    /// and nearby entries share one read. Duplicate ids are allowed.
    ///
    /// # Errors
    /// As [`Self::get`]; no partial result is returned.
    ///
    /// # Panics
    /// Does not panic: a joined read is bounded, so its offsets fit in memory.
    pub fn get_many(&self, ids: &[RunId]) -> Result<Vec<Option<RunRecord>>, SortedRunError> {
        let mut results = vec![None; ids.len()];
        let mut wanted: Vec<(Range<u64>, usize)> = Vec::new();
        for (position, id) in ids.iter().enumerate() {
            let candidates = self.candidates(id);
            match candidates.end.saturating_sub(candidates.start) {
                0 => {}
                count if count > MAX_SCAN => {
                    results[position] = self.search_disk(id, candidates)?;
                }
                _ => wanted.push((candidates, position)),
            }
        }
        wanted.sort_unstable_by_key(|(slots, _)| (slots.start, slots.end));

        let stride = self.shape.stride() as u64;
        let mut groups: Vec<(Range<u64>, usize, usize)> = Vec::new();
        let mut first = 0;
        while first < wanted.len() {
            let start = wanted[first].0.start;
            let mut end = wanted[first].0.end;
            let mut next = first.saturating_add(1);
            while let Some((slots, _)) = wanted.get(next) {
                let gap = slots.start.saturating_sub(end).saturating_mul(stride);
                let joined = slots
                    .end
                    .max(end)
                    .saturating_sub(start)
                    .saturating_mul(stride);
                if gap > COALESCE_GAP || joined > MAX_READ {
                    break;
                }
                end = end.max(slots.end);
                next = next.saturating_add(1);
            }
            groups.push((start..end, first, next));
            first = next;
        }
        // Ask for every joined range before reading any of them, so a batch
        // presents one queue of I/O instead of a seek per coalesced group.
        for (range, _, _) in &groups {
            let len = range.end.saturating_sub(range.start).saturating_mul(stride);
            crate::io::advise_willneed(
                &self.file,
                range
                    .start
                    .saturating_mul(stride)
                    .saturating_add(HEADER_LEN as u64),
                len,
            );
        }
        for (range, first, next) in groups {
            let start = range.start;
            let bytes = self.read_slots(range)?;
            for (slots, position) in &wanted[first..next] {
                let skip =
                    usize::try_from(slots.start.saturating_sub(start).saturating_mul(stride))
                        .expect("offset within the read");
                results[*position] = self.scan(&ids[*position], slots.clone(), &bytes[skip..])?;
            }
        }
        Ok(results)
    }

    /// Every entry in id order. The iterator ends after its first error.
    #[must_use]
    pub fn entries(&self) -> RunEntries<'_> {
        RunEntries {
            run: self,
            sequential: &self.sequential,
            slot: 0,
            bit: 0,
            bucket: 0,
            chunk: Vec::new(),
            chunk_start: 0,
            previous: None,
            failed: false,
        }
    }

    /// The collection this run belongs to.
    #[must_use]
    pub fn collection_id(&self) -> [u8; 16] {
        self.collection_id
    }

    /// Length of every put value.
    #[must_use]
    pub fn value_len(&self) -> u16 {
        self.shape.value_len
    }

    /// Entries in the run, deletes included.
    #[must_use]
    pub fn entry_count(&self) -> u64 {
        self.entry_count
    }

    /// Largest entry LSN. Not a coverage claim.
    #[must_use]
    pub fn max_lsn(&self) -> u64 {
        self.max_lsn
    }

    /// Length of the file.
    #[must_use]
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Checksum of the header and index. Together with the length it tells one
    /// published run from another.
    #[must_use]
    pub fn meta_crc(&self) -> u32 {
        self.meta_crc
    }

    /// Heap bytes held by the in-memory index.
    #[must_use]
    pub fn index_bytes(&self) -> u64 {
        // The bitmap and tags are mapped, not owned: only the select
        // checkpoints are private heap now.
        self.selects.capacity().saturating_mul(8) as u64
    }

    /// Entry reads issued since the run was opened.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

/// Iterator over a run's entries, from [`SortedRun::entries`].
#[derive(Debug)]
pub struct RunEntries<'a> {
    run: &'a SortedRun,
    /// The sequential-advised descriptor; iteration must not disturb the
    /// random hint on the lookup descriptor.
    sequential: &'a File,
    slot: u64,
    /// Next bitmap position, and the bucket it belongs to.
    bit: u64,
    bucket: u64,
    chunk: Vec<u8>,
    chunk_start: u64,
    previous: Option<RunId>,
    failed: bool,
}

impl RunEntries<'_> {
    fn advance(&mut self) -> Result<RunEntry, SortedRunError> {
        while !self.run.bit(self.bit) {
            self.bit = self.bit.saturating_add(1);
            self.bucket = self.bucket.saturating_add(1);
        }
        self.bit = self.bit.saturating_add(1);

        let stride = self.run.shape.stride();
        let mut at = usize::try_from(self.slot.saturating_sub(self.chunk_start))
            .expect("chunk offset fits")
            .saturating_mul(stride);
        if at >= self.chunk.len() {
            let bytes_per_entry = u64::try_from(stride).expect("stride fits u64").max(1);
            let per_chunk = ITER_CHUNK_BYTES
                .checked_div(bytes_per_entry)
                .unwrap_or(1)
                .max(1);
            let end = self
                .slot
                .saturating_add(per_chunk.max(1))
                .min(self.run.entry_count);
            self.chunk = self.run.read_slots_on(self.sequential, self.slot..end)?;
            self.chunk_start = self.slot;
            at = 0;
        }
        let entry = self.run.decode(
            self.bucket,
            self.run.tag(self.slot),
            &self.chunk[at..at.saturating_add(stride)],
        )?;
        if self.previous.is_some_and(|previous| previous >= entry.id) {
            return Err(SortedRunError::Corrupt("entry order"));
        }
        self.previous = Some(entry.id);
        self.slot = self.slot.saturating_add(1);
        Ok(entry)
    }
}

impl Iterator for RunEntries<'_> {
    type Item = Result<RunEntry, SortedRunError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.slot >= self.run.entry_count {
            return None;
        }
        let item = self.advance();
        self.failed = item.is_err();
        Some(item)
    }
}

/// What a merge does with deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteRetention {
    /// Keep them. Required whenever an older source outside this merge could
    /// still hold the id.
    Keep,
    /// Drop them. The caller asserts that the inputs include every older source
    /// that could hold any of the deleted ids.
    Drop,
}

/// Merge `inputs` into `output` and publish it. For each id the entry with the
/// highest LSN wins, whatever the order of the inputs. Memory use is one read
/// chunk per input plus the output's index.
///
/// Returns `None`, publishing nothing, when no entry survives.
///
/// # Errors
/// Returns [`SortedRunError::InvalidConfig`] if an input's collection or value
/// length differs from the output's, [`SortedRunError::Conflict`] if inputs
/// disagree about one id at one LSN, and any read or write error. On error
/// nothing is published, subject to the directory-sync case described at
/// [`SortedRunWriter::finish`].
pub fn merge_runs(
    inputs: &[&SortedRun],
    output: SortedRunWriter,
    deletes: DeleteRetention,
) -> Result<Option<RunSummary>, SortedRunError> {
    merge_runs_tracked(inputs, output, deletes).map(|(summary, _)| summary)
}

/// [`merge_runs`], also reporting the highest LSN whose delete was dropped.
/// The caller stores that as its delete floor, so a later replay cannot
/// resurrect the deleted version.
///
/// # Errors
/// As [`merge_runs`].
pub(crate) fn merge_runs_tracked(
    inputs: &[&SortedRun],
    mut output: SortedRunWriter,
    deletes: DeleteRetention,
) -> Result<(Option<RunSummary>, u64), SortedRunError> {
    if inputs.iter().any(|run| {
        run.collection_id != output.collection_id || run.shape.value_len != output.shape.value_len
    }) {
        return Err(SortedRunError::InvalidConfig(
            "inputs and output differ in collection or value length",
        ));
    }
    let mut sources: Vec<RunEntries<'_>> = inputs.iter().map(|run| run.entries()).collect();
    let mut heads = Vec::with_capacity(sources.len());
    for source in &mut sources {
        heads.push(source.next().transpose()?);
    }
    let mut dropped_delete_lsn = 0;
    while let Some(id) = heads.iter().flatten().map(|entry| entry.id).min() {
        let mut winner: Option<RunEntry> = None;
        // Only disagreement at the winning LSN matters, so the outcome does not
        // depend on input order.
        let mut conflicted = false;
        for (head, source) in heads.iter_mut().zip(&mut sources) {
            if head.as_ref().is_none_or(|entry| entry.id != id) {
                continue;
            }
            let Some(candidate) = std::mem::replace(head, source.next().transpose()?) else {
                continue;
            };
            match &winner {
                Some(current) if candidate.record.lsn < current.record.lsn => {}
                Some(current) if candidate.record.lsn == current.record.lsn => {
                    conflicted |= candidate != *current;
                }
                _ => {
                    winner = Some(candidate);
                    conflicted = false;
                }
            }
        }
        if conflicted {
            return Err(SortedRunError::Conflict(id));
        }
        if let Some(entry) = winner {
            if deletes == DeleteRetention::Keep || entry.record.op != RunOp::Delete {
                output.push(&entry)?;
            } else {
                dropped_delete_lsn = dropped_delete_lsn.max(entry.record.lsn);
            }
        }
    }
    Ok((output.finish()?, dropped_delete_lsn))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "test_sorted_run.rs"]
mod tests;
