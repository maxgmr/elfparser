//! Contains the various proofs proving certain behaviour for this library.

use crate::{
    ELF64EHDR_SIZE, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, EV_CURRENT, Elf64Ehdr,
    ParseError,
};

/// Proves that, for all possible input bytes, and sizes 0..=72 and
/// alignments 0..=8 of input bytes, [`Elf64Ehdr::parse`]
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

/// Proves the soundness and completeness of [`Elf64Ehdr::parse`]'s validation
/// by proving that, for any combination of input bytes, [`Elf64Ehdr::parse`]
///
/// - returns `Ok(_)` if and only if *all* the following header invariants hold:
///   1. The ELF header magic number is present and valid.
///   2. `EI_CLASS` is `ELFCLASS64`.
///   3. `EI_DATA` is either `ELFDATA2LSB` or `ELFDATA2MSB`.
///   4. `EI_VERSION` is `EV_CURRENT`.
///   5. `e_version` is `EV_CURRENT`.
///   6. `e_ehsize` is [`ELF64EHDR_SIZE`].
/// - returns [`ParseError::MissingElfMagicNumber`] if and only if the given
///   bytes don't begin with `ELFMAG`,
/// - returns [`ParseError::HeaderIs32Bit`] if and only if no error criteria
///   described above have been met *and* `EI_CLASS` is `ELFCLASS32`,
/// - returns [`ParseError::InvalidEiClass`] if and only if no error criteria
///   described above have been met *and* `EI_CLASS` is not `ELFCLASS64`.
/// - returns [`ParseError::UnknownEiData`] if and only if no error criteria
///   described above have been met *and* `EI_DATA` is not `ELFDATA2LSB` or
///   `ELFDATA2MSB`,
/// - returns [`ParseError::InvalidEiVersion`] if and only if no error criteria
///   described above have been met *and* `EI_VERSION` is not `EV_CURRENT`,
/// - returns [`ParseError::InvalidFileVersion`] if and only if no error
///   criteria described above have been met *and* `e_version` is not
///   `EV_CURRENT`, and
/// - returns [`ParseError::WrongHeaderSize`] if and only if no error criteria
///   described above have been met *and* `e_ehsize` is not [`ELF64EHDR_SIZE`].
///
/// [`prove_parse_inputs`] already proves that `&bytes[start..end]` with
/// `len >= 64` casts soundly to `&RawElf64Ehdr` at `bytes[start..end].as_ptr()`
/// and never reads past byte 64. After that, *nothing* in
/// [`Elf64Ehdr::parse`]'s validation or getters uses `bytes.len()` or pointer
/// alignment. Hence, there is no point varying slice length / alignment for
/// this proof, as we know that it won't change the functionality being proven
/// here.
#[kani::proof]
fn prove_parse_validation_sound_complete() {
    // Check all possible combinations of 64 input bytes
    let bytes: [u8; ELF64EHDR_SIZE] = kani::any();
    let hdr_result = Elf64Ehdr::parse(&bytes);

    // Ensure both `Ok(_)` and `Err(_)` are returned at least once
    kani::cover!(hdr_result.is_ok());
    kani::cover!(!hdr_result.is_ok());

    match hdr_result {
        // Ensure `Ok(_)` is returned if and only if all invariants hold
        Ok(_) => {
            // ELF header magic number must be present and valid.
            assert!(bytes[0] == 0x7f);
            assert!(bytes[1] == 0x45);
            assert!(bytes[2] == 0x4c);
            assert!(bytes[3] == 0x46);

            // EI_CLASS must be `ELFCLASS64`.
            assert!(bytes[4] == ELFCLASS64);

            // `EI_DATA` is either `ELFDATA2LSB` or `ELFDATA2MSB`.
            assert!(matches!(bytes[5], ELFDATA2LSB | ELFDATA2MSB));
            // bytes[5] is valid, can check endianness
            let is_little_endian = bytes[5] == ELFDATA2LSB;

            // `EI_VERSION` is `EV_CURRENT`.
            assert!(bytes[6] == EV_CURRENT);

            // `e_version` is `EV_CURRENT`.
            let e_version = spec_u32(&bytes, 20, is_little_endian);
            assert!(e_version == u32::from(EV_CURRENT));

            // `e_ehsize` is [`ELF64EHDR_SIZE`].
            let e_ehsize = spec_u16(&bytes, 52, is_little_endian);
            assert!(usize::from(e_ehsize) == ELF64EHDR_SIZE);
        }
        Err(e) => {
            // Must return `ParseError::MissingElfMagicNumber` iff bytes don't
            // begin with `ELFMAG`.
            if bytes[0] != 0x7f || bytes[1] != 0x45 || bytes[2] != 0x4c || bytes[3] != 0x46 {
                assert!(
                    e == ParseError::MissingElfMagicNumber([
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    ])
                );
                return;
            }

            // If not above, must return `ParseError::HeaderIs32Bit` iff
            // `EI_CLASS` is `ELFCLASS32`.
            if bytes[4] == ELFCLASS32 {
                assert!(e == ParseError::HeaderIs32Bit);
                return;
            }

            // If not above, must return `ParseError::InvalidEiClass` iff
            // `EI_CLASS` is not `ELFCLASS64`.
            if bytes[4] != ELFCLASS64 {
                assert!(e == ParseError::InvalidEiClass(bytes[4]));
                return;
            }

            // If not above, must return `ParseError::UnknownEiData` iff
            // `EI_DATA` is not `ELFDATA2LSB` or `ELFDATA2MSB`.
            if bytes[5] != ELFDATA2LSB && bytes[5] != ELFDATA2MSB {
                assert!(e == ParseError::UnknownEiData(bytes[5]));
                return;
            }
            // bytes[5] is valid, can check endianness
            let is_little_endian = bytes[5] == ELFDATA2LSB;

            // If not above, must return `ParseError::InvalidEiVersion` iff
            // `EI_VERSION` is not `EV_CURRENT`.
            if bytes[6] != EV_CURRENT {
                assert!(e == ParseError::InvalidEiVersion(bytes[6]));
                return;
            }

            // If not above, must return `ParseError::InvalidFileVersion` iff
            // `e_version` is not `EV_CURRENT`.
            let e_version = spec_u32(&bytes, 20, is_little_endian);
            if e_version != u32::from(EV_CURRENT) {
                assert!(e == ParseError::InvalidFileVersion(e_version));
                return;
            }

            // If not above, must return `ParseError::WrongHeaderSize` iff
            // `e_ehsize` is not `ELF64EHDR_SIZE`.
            let e_ehsize = spec_u16(&bytes, 52, is_little_endian);
            if usize::from(e_ehsize) != ELF64EHDR_SIZE {
                assert!(e == ParseError::WrongHeaderSize(e_ehsize));
                return;
            }

            // Returned an Err in spite of none of the disqualifying criteria
            // being met
            panic!("an Err(_) was returned but none of the disqualifying criteria were met")
        }
    }
}

// -------
// Helpers
// -------

/// Translates a raw byte offset into a `u16` based on the given endianness.
fn spec_u16(bytes: &[u8; ELF64EHDR_SIZE], offset: usize, is_le: bool) -> u16 {
    let raw = [bytes[offset], bytes[offset + 1]];
    if is_le {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    }
}

/// Translates a raw byte offset into a `u32` based on the given endianness.
fn spec_u32(bytes: &[u8; ELF64EHDR_SIZE], offset: usize, is_le: bool) -> u32 {
    let raw = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ];
    if is_le {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

/// Translates a raw byte offset into a `u64` based on the given endianness.
fn spec_u64(bytes: &[u8; ELF64EHDR_SIZE], offset: usize, is_le: bool) -> u64 {
    let raw = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ];
    if is_le {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    }
}
