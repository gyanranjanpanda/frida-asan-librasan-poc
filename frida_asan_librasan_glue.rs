//! Phase 1 glue layer: replaces `libafl_frida/src/allocator.rs` by delegating
//! to librasan's `Shadow`, `Tracking`, and `AllocatorFrontend` traits.
//!
//! Stalker dynasm blobs, Interceptor hook macros, reentrancy guards, and
//! platform-specific hooks (Windows/C++/macOS) are unchanged.
//!
//! Add to libafl_frida/Cargo.toml:
//!   libafl_asan = { path = "../libafl_asan", features = ["guest", "test"] }

use core::fmt;
use std::collections::BTreeMap;

use backtrace::Backtrace;
use serde::{Deserialize, Serialize};

use libafl_asan::GuestAddr;
use libafl_asan::shadow::{PoisonType, Shadow};
use libafl_asan::tracking::Tracking;
use libafl_asan::tracking::guest_fast::{GuestFastTracking, GuestFastTrackingError};

// NOTE: The full Frida error model (AsanError, AsanReadWriteError) carries
// register dumps, PC, module info, and fault tuples. This PoC does not
// integrate that — Phase 2 will map FridaShadowError/GuestFastTrackingError
// into AsanError variants for the existing report_error() pipeline.
use crate::asan::errors::{AsanError, AsanErrors};

// Kept identical to allocator.rs:99-115 — AsanError variants carry this type.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllocationMetadata {
    pub address: usize,
    pub size: usize,
    pub actual_size: usize,
    pub allocation_site_backtrace: Option<Backtrace>,
    pub release_site_backtrace: Option<Backtrace>,
    pub freed: bool,
    pub is_malloc_zero: bool,
}

/// Implements librasan `Shadow` using Frida's bitmask encoding.
/// Shadow memory layout is unchanged — Stalker dynasm reads it directly.
#[derive(Debug)]
pub struct FridaShadow {
    shadow_offset: usize,
    shadow_bit: usize,
}

#[derive(Debug)]
pub enum FridaShadowError {
    Poisoned { addr: GuestAddr, len: usize },
}

impl fmt::Display for FridaShadowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Poisoned { addr, len } => {
                write!(f, "poisoned memory at {addr:#x}, len {len:#x}")
            }
        }
    }
}

impl FridaShadow {
    pub fn new(shadow_offset: usize, shadow_bit: usize) -> Self {
        Self { shadow_offset, shadow_bit }
    }

    // Identical to map_to_shadow! macro in allocator.rs:91-93.
    #[inline]
    fn map_to_shadow(&self, address: usize) -> usize {
        self.shadow_offset + ((address >> 3) & ((1 << (self.shadow_bit + 1)) - 1))
    }

    pub fn shadow_bit(&self) -> u32 {
        self.shadow_bit as u32
    }

    // Frida encoding: bit set = valid, bit clear = poisoned. MSB-first.
    //
    // NOTE: Simplified vs production allocator.rs:520-584 which has separate
    // aligned/unaligned fast paths and u128 alignment tricks. This linear scan
    // is correct but Phase 2 should adopt the split-path strategy for perf.
    fn check_poisoned(&self, start: GuestAddr, len: usize) -> bool {
        if len == 0 {
            return false;
        }

        let mut remaining = len;
        let mut addr = start;

        while remaining > 0 {
            let offset = addr & 7;
            let check = remaining.min(8 - offset);
            let shadow_byte = unsafe { *(self.map_to_shadow(addr) as *const u8) };
            let mask: u8 = ((1u16 << check) - 1) as u8;
            let shifted = mask << (8 - check - offset);

            if (shadow_byte & shifted) != shifted {
                return true;
            }

            addr += check;
            remaining -= check;
        }

        false
    }
}

impl Shadow for FridaShadow {
    type Error = FridaShadowError;

    fn load(&self, start: GuestAddr, len: usize) -> Result<(), Self::Error> {
        if self.check_poisoned(start, len) {
            Err(FridaShadowError::Poisoned { addr: start, len })
        } else {
            Ok(())
        }
    }

    fn store(&self, start: GuestAddr, len: usize) -> Result<(), Self::Error> {
        self.load(start, len)
    }

    // Clear bits to 0. Matches Allocator::poison() at allocator.rs:403-416.
    fn poison(&mut self, start: GuestAddr, len: usize, _val: PoisonType) -> Result<(), Self::Error> {
        let shadow_start = self.map_to_shadow(start);
        let full = len / 8;
        let rem = len % 8;

        unsafe {
            core::slice::from_raw_parts_mut(shadow_start as *mut u8, full).fill(0x00);
            if rem > 0 {
                let p = (shadow_start + full) as *mut u8;
                p.write(p.read() & !(0xffu8 << (8 - rem)));
            }
        }
        Ok(())
    }

    // Set bits to 1. Matches Allocator::unpoison() at allocator.rs:386-397.
    fn unpoison(&mut self, start: GuestAddr, len: usize) -> Result<(), Self::Error> {
        let shadow_start = self.map_to_shadow(start);
        let full = len / 8;
        let rem = len % 8;

        unsafe {
            core::slice::from_raw_parts_mut(shadow_start as *mut u8, full).fill(0xff);
            if rem > 0 {
                let p = (shadow_start + full) as *mut u8;
                p.write(p.read() | (0xffu8 << (8 - rem)));
            }
        }
        Ok(())
    }

    fn is_poison(&self, start: GuestAddr, len: usize) -> Result<bool, Self::Error> {
        Ok(self.check_poisoned(start, len))
    }
}

/// Composes `GuestFastTracking` (O(1) HashSet) with `AllocationMetadata`
/// for Frida error reporting. Metadata survives free for UAF reports.
#[derive(Debug)]
pub struct FridaTracking {
    inner: GuestFastTracking,
    metadata: BTreeMap<usize, AllocationMetadata>,
    allocation_backtraces: bool,
}

impl Tracking for FridaTracking {
    type Error = GuestFastTrackingError;

    fn track(&mut self, start: GuestAddr, len: usize) -> Result<(), Self::Error> {
        self.inner.track(start, len)?;

        let mut meta = AllocationMetadata {
            address: start,
            size: len,
            ..AllocationMetadata::default()
        };
        if self.allocation_backtraces {
            meta.allocation_site_backtrace = Some(Backtrace::new_unresolved());
        }
        self.metadata.insert(start, meta);
        Ok(())
    }

    fn untrack(&mut self, start: GuestAddr) -> Result<(), Self::Error> {
        self.inner.untrack(start)?;

        if let Some(meta) = self.metadata.get_mut(&start) {
            meta.freed = true;
            if self.allocation_backtraces {
                meta.release_site_backtrace = Some(Backtrace::new_unresolved());
            }
        }
        Ok(())
    }
}

impl FridaTracking {
    pub fn new(allocation_backtraces: bool) -> Result<Self, GuestFastTrackingError> {
        Ok(Self {
            inner: GuestFastTracking::new()?,
            metadata: BTreeMap::new(),
            allocation_backtraces,
        })
    }

    pub fn get_metadata(&self, addr: usize) -> Option<&AllocationMetadata> {
        self.metadata.get(&addr)
    }

    pub fn get_metadata_mut(&mut self, addr: usize) -> Option<&mut AllocationMetadata> {
        self.metadata.get_mut(&addr)
    }

    // Find the allocation containing `addr` (for OOB error reports).
    pub fn find_containing(&self, addr: usize) -> Option<&AllocationMetadata> {
        self.metadata
            .range(..=addr)
            .next_back()
            .map(|(_, meta)| meta)
            .filter(|meta| addr < meta.address + meta.actual_size)
    }

    pub fn is_managed(&self, addr: usize) -> bool {
        self.metadata.contains_key(&addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn track_stores_metadata() {
        let mut t = FridaTracking::new(true).unwrap();
        t.track(0x1000, 1024).unwrap();

        let m = t.get_metadata(0x1000).unwrap();
        assert_eq!(m.address, 0x1000);
        assert_eq!(m.size, 1024);
        assert!(!m.freed);
        assert!(m.allocation_site_backtrace.is_some());
    }

    #[test]
    fn untrack_preserves_metadata_as_freed() {
        let mut t = FridaTracking::new(true).unwrap();
        t.track(0x2000, 512).unwrap();
        t.untrack(0x2000).unwrap();

        let m = t.get_metadata(0x2000).unwrap();
        assert!(m.freed);
        assert!(m.release_site_backtrace.is_some());
    }

    #[test]
    fn double_free_returns_allocation_not_found() {
        let mut t = FridaTracking::new(false).unwrap();
        t.track(0x3000, 256).unwrap();
        t.untrack(0x3000).unwrap();

        match t.untrack(0x3000) {
            Err(GuestFastTrackingError::AllocationNotFound(0x3000)) => {}
            other => panic!("expected AllocationNotFound(0x3000), got {other:?}"),
        }
    }

    #[test]
    fn zero_length_rejected() {
        let mut t = FridaTracking::new(false).unwrap();
        match t.track(0x4000, 0) {
            Err(GuestFastTrackingError::ZeroLength(0x4000)) => {}
            other => panic!("expected ZeroLength(0x4000), got {other:?}"),
        }
    }

    #[test]
    fn duplicate_track_rejected() {
        let mut t = FridaTracking::new(false).unwrap();
        t.track(0x5000, 100).unwrap();

        match t.track(0x5000, 200) {
            Err(GuestFastTrackingError::TrackingConflict(0x5000, _)) => {}
            other => panic!("expected TrackingConflict(0x5000, _), got {other:?}"),
        }
    }

    #[test]
    fn find_containing_range_check() {
        let mut t = FridaTracking::new(false).unwrap();
        t.track(0x6000, 512).unwrap();
        t.get_metadata_mut(0x6000).unwrap().actual_size = 512;

        assert!(t.find_containing(0x6000).is_some());
        assert!(t.find_containing(0x6100).is_some());
        assert!(t.find_containing(0x61FF).is_some());
        assert!(t.find_containing(0x6200).is_none());
        assert!(t.find_containing(0x5FFF).is_none());
    }

    #[test]
    fn is_managed_exact_address_only() {
        let mut t = FridaTracking::new(false).unwrap();
        t.track(0x7000, 64).unwrap();

        assert!(t.is_managed(0x7000));
        assert!(!t.is_managed(0x7001));
    }

    #[test]
    fn backtraces_respect_config() {
        let mut t = FridaTracking::new(false).unwrap();
        t.track(0x8000, 128).unwrap();
        assert!(t.get_metadata(0x8000).unwrap().allocation_site_backtrace.is_none());

        t.untrack(0x8000).unwrap();
        assert!(t.get_metadata(0x8000).unwrap().release_site_backtrace.is_none());
    }
}
