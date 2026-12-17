use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

struct CountingAlloc;

thread_local! {
    static MEASUREMENT: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

fn record(size: usize) {
    // Other test threads and allocations outside the measured call are ignored.
    let _ = MEASUREMENT.try_with(|measurement| {
        if let Some((target, count)) = measurement.get()
            && size == target
        {
            measurement.set(Some((target, count.saturating_add(1))));
        }
    });
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: All allocations are forwarded to System with the same layout.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forward the System allocation and caller's layouts unchanged.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !ptr.is_null() {
            record(new_size);
        }
        ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;
