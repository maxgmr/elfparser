//! Contains the various proofs proving certain behaviour for this library.

use crate::{
    ELF64EHDR_SIZE, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, EV_CURRENT, Elf64Ehdr,
    ElfData, ElfDataConversionError, ElfMachine, ElfOsAbi, ElfType, ParseError,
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
    // Adding the extra space allows testing oversized arrays of all tested
    // alignments.
    const TOTAL: usize = ELF64EHDR_SIZE + RANGE + RANGE;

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

/// Proves that, for all possible field values, in both big-endian and
/// little-endian encoding, [`Elf64Ehdr`] getter functions return the accurate
/// value.
#[kani::proof]
fn prove_getter_accuracy() {
    // Check all possible combinations of 64 input bytes
    let bytes: [u8; ELF64EHDR_SIZE] = kani::any();
    let hdr_result = Elf64Ehdr::parse(&bytes);

    // Ensure both `Ok(_)` and `Err(_)` are returned at least once
    kani::cover!(hdr_result.is_ok());
    kani::cover!(!hdr_result.is_ok());

    if let Ok(hdr) = hdr_result {
        // Ensure both little-endian and big-endian headers are returned at
        // least once each
        kani::cover!(bytes[5] == ELFDATA2LSB && u8::from(hdr.ei_data()) == ELFDATA2LSB);
        kani::cover!(bytes[5] == ELFDATA2MSB && u8::from(hdr.ei_data()) == ELFDATA2MSB);

        // Get endianness
        let is_little_endian = bytes[5] == ELFDATA2LSB;

        // Ensure getters match ELF header
        assert!(hdr.ei_mag0() == bytes[0]);
        assert!(hdr.ei_mag1() == bytes[1]);
        assert!(hdr.ei_mag2() == bytes[2]);
        assert!(hdr.ei_mag3() == bytes[3]);
        assert!(hdr.ei_mag() == [bytes[0], bytes[1], bytes[2], bytes[3]]);

        // Ensure architecture matches
        assert!(hdr.ei_class() == bytes[4]);

        // Ensure data encoding matches
        assert!(u8::from(hdr.ei_data()) == bytes[5]);

        // Ensure ELF spec version number matches
        assert!(hdr.ei_version() == bytes[6]);

        // Ensure OS and ABI matches
        assert!(u8::from(hdr.ei_osabi()) == bytes[7]);

        // Ensure ABI version matches
        assert!(hdr.ei_abiversion() == bytes[8]);

        // Ensure object file type matches
        assert!(u16::from(hdr.e_type()) == spec_u16(&bytes, 16, is_little_endian));

        // Ensure architecture matches
        assert!(u16::from(hdr.e_machine()) == spec_u16(&bytes, 18, is_little_endian));

        // Ensure version matches
        assert!(hdr.e_version() == spec_u32(&bytes, 20, is_little_endian));

        // Ensure entry point matches
        assert!(hdr.e_entry() == spec_u64(&bytes, 24, is_little_endian));

        // Ensure program header table offset matches
        assert!(hdr.e_phoff() == spec_u64(&bytes, 32, is_little_endian));

        // Ensure section header table offset matches
        assert!(hdr.e_shoff() == spec_u64(&bytes, 40, is_little_endian));

        // Ensure processor flags match
        assert!(hdr.e_flags() == spec_u32(&bytes, 48, is_little_endian));

        // Ensure ELF header size matches
        assert!(hdr.e_ehsize() == spec_u16(&bytes, 52, is_little_endian));

        // Ensure program header entry size matches
        assert!(hdr.e_phentsize() == spec_u16(&bytes, 54, is_little_endian));

        // Ensure program header entry count matches
        assert!(hdr.e_phnum() == spec_u16(&bytes, 56, is_little_endian));

        // Ensure section header entry size matches
        assert!(hdr.e_shentsize() == spec_u16(&bytes, 58, is_little_endian));

        // Ensure section header entry count matches
        assert!(hdr.e_shnum() == spec_u16(&bytes, 60, is_little_endian));

        // Ensure section name string table index matches
        assert!(hdr.e_shstrndx() == spec_u16(&bytes, 62, is_little_endian));
    }
}

/// Proves, for [`ElfData`], that
///
/// - [`ElfData::try_from_raw`] returns `Ok(_)` if and only if the input value
///   is valid; i.e., all valid values are accepted and all invalid values are
///   rejected,
/// - If [`ElfData::try_from_raw`] returns `Ok(val)`, `val` is always the value
///   corresponding to the input,
/// - If [`ElfData::try_from_raw`] returns `Err(e)`, `e` is
///   [`ElfDataConversionError(b)`] where `b` is the original input value,
/// - [`ElfData::into_raw`] always returns the correct value, and
/// - All valid [`ElfData`] variants can be converted back and forth losslessly.
#[kani::proof]
fn prove_elfdata_conversion() {
    let byte: u8 = kani::any();
    let elf_data: ElfData = kani::any();

    // Ensure that kani generated both variants
    kani::cover!(matches!(elf_data, ElfData::LittleEndian));
    kani::cover!(matches!(elf_data, ElfData::BigEndian));

    // Ensure that `ElfData::try_from_raw` can produce both valid variants and
    // reject with an error
    kani::cover!(ElfData::try_from_raw(byte).is_ok());
    kani::cover!(ElfData::try_from_raw(byte).is_err());

    // Ensure that valid `ElfData`s can be converted to `u8`s and back again
    assert!(ElfData::try_from_raw(elf_data.into_raw()) == Ok(elf_data));

    // Ensure that `ElfData::try_from_raw` is sound and complete
    match ElfData::try_from_raw(byte) {
        Ok(ed) => {
            // If it returns `Ok(_)`, the value must be valid
            match ed {
                // If if returns `Ok(_)`, the value must match the input
                ElfData::LittleEndian => assert!(byte == ELFDATA2LSB),
                ElfData::BigEndian => assert!(byte == ELFDATA2MSB),
            }

            // Ensure that `u8`s which were converted to `ElfData`s can be
            // converted back again
            assert!(ed.into_raw() == byte);
        }
        Err(e) => {
            // If it returns `Err(_)`, the value must be invalid
            assert!(!matches!(byte, ELFDATA2LSB | ELFDATA2MSB));
            // If it returns `Err(e)`, `e` is `ElfDataConversionError(b)` where
            // `b` is the original input value
            assert!(e == ElfDataConversionError(byte));
        }
    }
}

/// Proves the following for [`ElfOsAbi`]:
///
/// - Every `u8` can be converted to its corresponding [`ElfOsAbi`] and back
///   again losslessly,
/// - Every possible [`ElfOsAbi`] value, except for [`ElfOsAbi::Other(n)`] where
///   `n` corresponds to a non-`Other` variant, can be converted to its
///   corresponding `u8` and back again losslessly,
/// - Every [`ElfOsAbi::Other(n)`] where `n` corresponds to a non-`Other`
///   variant will be converted to that variant when converted to a `u8` and
///   back again,
/// - [`ElfOsAbi::from_raw`] never returns [`ElfOsAbi::Other`] over a named
///   variant,
/// - [`ElfOsAbi::from_raw`] can produce all named variants and at least one
///   non-zero `Other`.
///
/// Note that this merely proves algebraic consistency, not the external ELF
/// numeric assignment table.
#[kani::proof]
fn prove_elfosabi_conversion() {
    // --------------------
    // u8 -> ElfOsAbi -> u8
    // --------------------
    let byte: u8 = kani::any();
    let eoa_from_byte = ElfOsAbi::from_raw(byte);

    // Prove `from_raw` can produce all named variants
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::None));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::HpUx));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::NetBsd));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Gnu));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Solaris));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Aix));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Irix));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::FreeBsd));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Tru64));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Modesto));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::OpenBsd));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::ArmAeabi));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Arm));
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Standalone));
    // Prove `from_raw` can produce at least one non-zero `Other`
    kani::cover!(matches!(eoa_from_byte, ElfOsAbi::Other(n) if n > 0));

    // Prove lossless `u8` -> `ElfOsAbi` -> `u8` conversion
    assert!(eoa_from_byte.into_raw() == byte);

    // --------------------------
    // ElfOsAbi -> u8 -> ElfOsAbi
    // --------------------------

    let eoa: ElfOsAbi = kani::any();
    // Ensure both `Other`s and named variants are represented
    kani::cover!(matches!(eoa, ElfOsAbi::Other(_)));
    kani::cover!(!matches!(eoa, ElfOsAbi::Other(_)));

    let byte_from_eoa = eoa.into_raw();
    let eoa_byte_eoa = ElfOsAbi::from_raw(byte_from_eoa);
    match eoa {
        ElfOsAbi::Other(n) => {
            // Prove that `Other(n)`s either get preserved losslessly when `n`
            // doesn't correspond to a named variant or get converted to that
            // named variant otherwise
            assert!(byte_from_eoa == n);
            assert!(eoa_byte_eoa == ElfOsAbi::from_raw(n));
        }
        _ => {
            // Prove lossless `ElfOsAbi` -> `u8` -> `ElfOsAbi` conversion
            assert!(eoa_byte_eoa == eoa);
        }
    }
}

/// Proves the following for [`ElfType`]:
///
/// - Every `u16` can be converted to its corresponding [`ElfType`] and back
///   again losslessly,
/// - Every possible [`ElfType`] value, except for [`ElfType::Other(n)`] where
///   `n` corresponds to a non-`Other` variant, can be converted to its
///   corresponding `u16` and back again losslessly,
/// - Every [`ElfType::Other(n)`] where `n` corresponds to a non-`Other`
///   variant will be converted to that variant when converted to a `u16` and
///   back again,
/// - [`ElfType::from_raw`] never returns [`ElfType::Other`] over a named
///   variant,
/// - [`ElfType::from_raw`] can produce all named variants and at least one
///   non-zero `Other`.
///
/// Note that this merely proves algebraic consistency, not the external ELF
/// numeric assignment table.
#[kani::proof]
fn prove_elftype_conversion() {
    // --------------------
    // u16 -> ElfType -> u16
    // --------------------
    let input: u16 = kani::any();
    let et_from_input = ElfType::from_raw(input);

    // Prove `from_raw` can produce all named variants
    kani::cover!(matches!(et_from_input, ElfType::None));
    kani::cover!(matches!(et_from_input, ElfType::Rel));
    kani::cover!(matches!(et_from_input, ElfType::Exec));
    kani::cover!(matches!(et_from_input, ElfType::Dyn));
    kani::cover!(matches!(et_from_input, ElfType::Core));
    // Prove `from_raw` can produce at least one non-zero `Other`
    kani::cover!(matches!(et_from_input, ElfType::Other(n) if n > 0));

    // Prove lossless `u16` -> `ElfType` -> `u16` conversion
    assert!(et_from_input.into_raw() == input);

    // --------------------------
    // ElfType -> u16 -> ElfType
    // --------------------------

    let et: ElfType = kani::any();
    // Ensure both `Other`s and named variants are represented
    kani::cover!(matches!(et, ElfType::Other(_)));
    kani::cover!(!matches!(et, ElfType::Other(_)));

    let input_from_et = et.into_raw();
    let et_input_et = ElfType::from_raw(input_from_et);
    match et {
        ElfType::Other(n) => {
            // Prove that `Other(n)`s either get preserved losslessly when `n`
            // doesn't correspond to a named variant or get converted to that
            // named variant otherwise
            assert!(input_from_et == n);
            assert!(et_input_et == ElfType::from_raw(n));
        }
        _ => {
            // Prove lossless `ElfType` -> `u16` -> `ElfType` conversion
            assert!(et_input_et == et);
        }
    }
}

/// Proves the following for [`ElfMachine`]:
///
/// - Every `u16` can be converted to its corresponding [`ElfMachine`] and back
///   again losslessly,
/// - Every possible [`ElfMachine`] value, except for [`ElfMachine::Other(n)`]
///   where `n` corresponds to a non-`Other` variant, can be converted to its
///   corresponding `u16` and back again losslessly,
/// - Every [`ElfMachine::Other(n)`] where `n` corresponds to a non-`Other`
///   variant will be converted to that variant when converted to a `u16` and
///   back again,
/// - [`ElfMachine::from_raw`] never returns [`ElfMachine::Other`] over a named
///   variant,
/// - [`ElfMachine::from_raw`] can produce all named variants and at least one
///   non-zero `Other`.
///
/// Note that this merely proves algebraic consistency, not the external ELF
/// numeric assignment table.
#[kani::proof]
fn prove_elfmachine_conversion() {
    // --------------------
    // u16 -> ElfMachine -> u16
    // --------------------
    let input: u16 = kani::any();
    let em_from_input = ElfMachine::from_raw(input);

    // Prove lossless `u16` -> `ElfMachine` -> `u16` conversion
    assert!(em_from_input.into_raw() == input);

    // Prove `from_raw` produces at least one non-zero `Other`
    kani::cover!(matches!(em_from_input, ElfMachine::Other(n) if n > 0));

    // --------------------------
    // ElfMachine -> u16 -> ElfMachine
    // --------------------------

    // Using `kani::any` and performing a round-trip conversion ensures that
    // every single named variant is produced by `ElfMachine::from_raw` because
    // equality is checked with the original value
    let em: ElfMachine = kani::any();
    // Ensure both `Other`s and named variants are represented
    kani::cover!(matches!(em, ElfMachine::Other(_)));
    kani::cover!(!matches!(em, ElfMachine::Other(_)));

    let input_from_em = em.into_raw();
    let em_input_em = ElfMachine::from_raw(input_from_em);
    match em {
        ElfMachine::Other(n) => {
            // Prove that `Other(n)`s either get preserved losslessly when `n`
            // doesn't correspond to a named variant or get converted to that
            // named variant otherwise
            assert!(input_from_em == n);
            assert!(em_input_em == ElfMachine::from_raw(n));
        }
        _ => {
            // Prove lossless `ElfMachine` -> `u16` -> `ElfMachine` conversion
            assert!(em_input_em == em);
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
