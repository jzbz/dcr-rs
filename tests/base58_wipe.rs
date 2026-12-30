// SPDX-License-Identifier: ISC
//
//! A base58 string that fails to decode must not leave a partial decode behind
//! in freed memory.
//!
//! The decoders wipe their buffer on every exit, because a `dprv…` handed to
//! any of them puts a raw secret in it. The exit that used to escape was the
//! base58 decode itself failing: the buffer then belonged to `bs58`, which
//! drops it as it is when it meets a character outside the alphabet. By that
//! point it holds the value of every character before the bad one, so for a
//! `dprv…` whose LAST character is mistyped that is the chain code and all but
//! a few bits of the private key.
//!
//! Freed memory cannot be inspected from safe code, so this test binary
//! installs an allocator that looks at every block as it is released. That is
//! process-global, which is why the test lives in a file of its own.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use dcr_rs::hd::{ExtPrivKey, ExtPubKey};
use dcr_rs::{Address, Error};

/// Counts blocks released with a non-zero byte in them, on threads that have
/// armed it. Everything is allocated zeroed so that a block's unused tail reads
/// as zero rather than as whatever the allocator handed over.
struct Recording;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}
static DIRTY_FREES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            let dirty = (0..layout.size()).any(|i| unsafe { ptr.add(i).read_volatile() } != 0);
            if dirty {
                DIRTY_FREES.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Recording = Recording;

/// Run `f` and return how many blocks it released with data still in them.
fn dirty_frees<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = DIRTY_FREES.load(Ordering::SeqCst);
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (out, DIRTY_FREES.load(Ordering::SeqCst) - before)
}

/// dcrd's BIP32 test-vector-1 master key (the first chain in
/// `tests/vectors.rs`) with its final character replaced by `l`, which is not
/// in the base58 alphabet. Every character before it decodes.
const MISTYPED_DPRV: &str = "dprv3hCznBesA6jBtmoyVFPfyMSZ1qYZ3WdjdebquvkEfmRfxC9VFEFi2YDaJqHnx7uGe75eGSa3Mn3oHK11hBW7KZUrPxwbCPBmuCi1nwm182l";

#[test]
fn a_failed_base58_decode_leaves_nothing_in_freed_memory() {
    // The allocator really does see data in a released block. Without this
    // the assertions below would pass just as well with the recorder broken.
    let ((), seen) = dirty_frees(|| drop(vec![0xa5u8; 82]));
    assert_eq!(seen, 1, "the recorder must notice a block freed with data");

    // The private-key parser: the string a user is most likely to mistype.
    let (res, dirty) = dirty_frees(|| ExtPrivKey::from_base58(MISTYPED_DPRV).err());
    assert_eq!(res, Some(Error::Base58));
    assert_eq!(
        dirty, 0,
        "ExtPrivKey::from_base58 freed a partial decode of the key unwiped"
    );

    // The same string where a dpub belongs...
    let (res, dirty) = dirty_frees(|| ExtPubKey::from_base58(MISTYPED_DPRV));
    assert_eq!(res, Err(Error::Base58));
    assert_eq!(
        dirty, 0,
        "ExtPubKey::from_base58 freed a partial decode of the key unwiped"
    );

    // ...and where an address belongs.
    let (res, dirty) = dirty_frees(|| Address::decode(MISTYPED_DPRV));
    assert_eq!(res, Err(Error::Base58));
    assert_eq!(
        dirty, 0,
        "Address::decode freed a partial decode of the key unwiped"
    );

    // An intact, checksum-valid dprv passed to Address::decode must also wipe
    // its decoded payload before returning UnknownPrefix.
    const VALID_DPRV: &str = "dprv3hCznBesA6jBtmoyVFPfyMSZ1qYZ3WdjdebquvkEfmRfxC9VFEFi2YDaJqHnx7uGe75eGSa3Mn3oHK11hBW7KZUrPxwbCPBmuCi1nwm182s";
    let (res, dirty) = dirty_frees(|| Address::decode(VALID_DPRV));
    assert_eq!(res, Err(Error::UnknownPrefix));
    assert_eq!(
        dirty, 0,
        "Address::decode freed a valid dprv payload unwiped on UnknownPrefix"
    );

    // Serializing an extended private key must not leave secret bytes in any
    // temporary heap allocation either (only the returned String is allocated).
    let key = ExtPrivKey::from_base58(VALID_DPRV).unwrap();
    let (encoded, dirty) = dirty_frees(|| key.to_base58());
    assert_eq!(encoded, VALID_DPRV);
    assert_eq!(
        dirty, 0,
        "ExtPrivKey::to_base58 freed a temporary buffer with secret bytes unwiped"
    );
}
