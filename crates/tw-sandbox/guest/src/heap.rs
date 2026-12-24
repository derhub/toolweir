//! The QuickJS memory cap. It lives in the allocator instead of `JS_SetMemoryLimit`,
//! which refuses an allocation without a trace: a script's `catch` can then receive
//! `null` and carry on. Here every refusal is remembered, and the host fails the run.

use std::cell::Cell;

use rquickjs::allocator::{Allocator, RustAllocator};

/// Bytes QuickJS may hold at once.
const CAP: usize = 64 << 20;

thread_local! {
    static EXHAUSTED: Cell<bool> = const { Cell::new(false) };
}

/// Whether any allocation was refused since the module was instantiated.
pub fn exhausted() -> bool {
    EXHAUSTED.get()
}

#[derive(Default)]
pub struct CappedAllocator {
    used: usize,
}

impl CappedAllocator {
    fn admits(&self, freed: usize, size: usize) -> bool {
        let admitted = (self.used - freed)
            .checked_add(size)
            .is_some_and(|total| total <= CAP);
        if !admitted {
            EXHAUSTED.set(true);
        }
        admitted
    }

    fn count(&mut self, ptr: *mut u8) -> *mut u8 {
        if ptr.is_null() {
            EXHAUSTED.set(true);
        } else {
            // SAFETY: `ptr` was just returned by `RustAllocator`.
            self.used += unsafe { RustAllocator::usable_size(ptr) };
        }
        ptr
    }
}

// SAFETY: every block comes from and returns to `RustAllocator`; this type only counts
// and refuses with null, which the trait allows.
unsafe impl Allocator for CappedAllocator {
    fn alloc(&mut self, size: usize) -> *mut u8 {
        if !self.admits(0, size) {
            return std::ptr::null_mut();
        }
        let ptr = RustAllocator.alloc(size);
        self.count(ptr)
    }

    fn calloc(&mut self, count: usize, size: usize) -> *mut u8 {
        if !self.admits(0, count.saturating_mul(size)) {
            return std::ptr::null_mut();
        }
        let ptr = RustAllocator.calloc(count, size);
        self.count(ptr)
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8) {
        // SAFETY: the caller passes a block of this allocator.
        unsafe {
            self.used -= RustAllocator::usable_size(ptr);
            RustAllocator.dealloc(ptr);
        }
    }

    unsafe fn realloc(&mut self, ptr: *mut u8, new_size: usize) -> *mut u8 {
        // SAFETY: the caller passes a block of this allocator.
        let old = unsafe { RustAllocator::usable_size(ptr) };
        if !self.admits(old, new_size) {
            return std::ptr::null_mut();
        }
        // SAFETY: as above; on failure the old block stays valid and counted.
        let moved = unsafe { RustAllocator.realloc(ptr, new_size) };
        if !moved.is_null() {
            self.used -= old;
        }
        self.count(moved)
    }

    unsafe fn usable_size(ptr: *mut u8) -> usize {
        // SAFETY: the caller passes a block of this allocator.
        unsafe { RustAllocator::usable_size(ptr) }
    }
}
