//! Contains the various proofs proving certain behaviour for this library.

use crate::{ELF64EHDR_SIZE, Elf64Ehdr, ParseError};

/// Proves that, for all possible input bytes, and different sizes and
/// alignments of input bytes, [`Elf64Ehdr::parse`]
///
/// - does not encounter undefined behaviour,
/// - does not panic,
/// - returns [`ParseError::InputTooShort`] if and only if the input bytes are
///   too short,
/// - rejects at least one invalid byte sequence,
/// - produces at least one legal [`Elf64Ehdr`], and
/// - is truly zero-copy.
#[kani::proof]
fn prove_parse_inputs() {
    const RANGE: usize = 8;
    const TOTAL: usize = ELF64EHDR_SIZE + RANGE;

    // Check all possible combinations of input bytes
    let bytes: [u8; TOTAL] = kani::any();
    // Check alignments via offsets 0..=8
    let start: usize = kani::any();
    // Check different sizes of input bytes
    let end: usize = kani::any();

    // These restrictions allow
    // - zero-width slices (start == end)
    // - slices larger than 64 (e.g. start = 0, end = TOTAL)
    // - slices smaller than 64 (e.g. start = 4, end = 7)
    // - offset slices (e.g. start = 1)
    kani::assume(start <= RANGE);
    kani::assume(start <= end);
    kani::assume(end <= TOTAL);

    let hdr_result = Elf64Ehdr::parse(&bytes[start..end]);

    // Ensure both `Ok(_)` and `Err(_)` are returned at least once
    kani::cover!(hdr_result.is_ok());
    kani::cover!(!hdr_result.is_ok());

    let slice_too_short = end - start < ELF64EHDR_SIZE;

    match (hdr_result, slice_too_short) {
        (Err(e), true) => {
            // Any slice that's too short must return
            // `ParseError::InputTooShort(_)`
            assert_eq!(e, ParseError::InputTooShort(end - start));
        }
        (Err(e), false) => {
            // Any slice that's not too short must never return
            // `ParseError::InputTooShort(_)`
            assert!(!matches!(e, ParseError::InputTooShort(_)));
        }
        (Ok(_), true) => {
            // Ok(_) must never be returned if the provided byte slice was too short.
            panic!(
                "Elf64Ehdr::parse returned Ok(_) even though the provided byte slice was too short"
            );
        }
        (Ok(hdr), false) => {
            // Pointers for all valid headers should be equal to the pointer provided
            assert!(core::ptr::eq(
                core::ptr::from_ref(hdr).cast::<u8>(),
                bytes[start..end].as_ptr()
            ));
        }
    }
}
