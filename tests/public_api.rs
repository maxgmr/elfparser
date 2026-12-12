//! Integration tests for the public `heledh` API.
#![expect(clippy::tests_outside_test_module, reason = "redundant in tests/")]

use heledh::{Elf64Ehdr, ElfData};

#[test]
fn parse_error_display() {
    assert_parse_err_display(
        &[0u8; 3],
        "bytes are shorter than header size: expected >=64, found 3",
    );
    assert_mutated_err_display(
        true,
        |b| b[0] = 0x00,
        "invalid ELF magic number: expected [0x7f, 0x45, 0x4c, 0x46], found [0x00, 0x45, 0x4c, 0x46]",
    );
    assert_mutated_err_display(
        false,
        |b| b[4] = 0x01,
        "header is 32 bit: expected ELFCLASS64 for EI_CLASS, found ELFCLASS32",
    );
    assert_mutated_err_display(true, |b| b[4] = 0x09, "EI_CLASS is invalid class 0x09");
    assert_mutated_err_display(
        false,
        |b| b[5] = 0x03,
        "EI_DATA is unknown data format 0x03",
    );
    assert_mutated_err_display(true, |b| b[6] = 0x02, "EI_VERSION is invalid version 0x02");
    assert_mutated_err_display(
        false,
        |b| b[20..24].copy_from_slice(&2u32.to_be_bytes()),
        "e_version is invalid file version 0x00000002",
    );
    assert_mutated_err_display(
        true,
        |b| b[52..54].copy_from_slice(&32u16.to_le_bytes()),
        "wrong header size declared: expected 64, found 32",
    );
}

#[test]
#[expect(clippy::unwrap_used, reason = "test expects elf data conversion error")]
fn elf_data_conversion_error_display() {
    let err_1 = ElfData::try_from(0x03).unwrap_err();
    assert_eq!(
        format!("{err_1}"),
        "value 0x03 is not ELFDATA2LSB (1) or ELFDATA2MSB (2)"
    );

    let err_2 = ElfData::try_from_raw(0x00).unwrap_err();
    assert_eq!(
        format!("{err_2}"),
        "value 0x00 is not ELFDATA2LSB (1) or ELFDATA2MSB (2)"
    );
}

#[test]
#[expect(clippy::unwrap_used, reason = "test expects elf data conversion error")]
fn elf_data_conversions() {
    // into_raw and From<ElfData> for u8
    assert_eq!(ElfData::LittleEndian.into_raw(), 1);
    assert_eq!(ElfData::BigEndian.into_raw(), 2);
    assert_eq!(u8::from(ElfData::LittleEndian), 1);
    assert_eq!(u8::from(ElfData::BigEndian), 2);

    // try_from_raw and TryFrom<u8> for ElfData (valid inputs)
    assert_eq!(ElfData::try_from_raw(1), Ok(ElfData::LittleEndian));
    assert_eq!(ElfData::try_from_raw(2), Ok(ElfData::BigEndian));
    assert_eq!(ElfData::try_from(1), Ok(ElfData::LittleEndian));
    assert_eq!(ElfData::try_from(2), Ok(ElfData::BigEndian));

    // Invalid inputs (exhaustive over u8)
    for byte in 0u8..=u8::MAX {
        if byte == 1 || byte == 2 {
            continue;
        }
        let err_raw = ElfData::try_from_raw(byte).unwrap_err();
        let err_try = ElfData::try_from(byte).unwrap_err();
        assert_eq!(err_raw, err_try);
    }
}

// Compile-time regression tests ensuring const isn't accidentally dropped from
// public methods
const _: () = {
    assert!(
        ElfData::LittleEndian.into_raw() == 1,
        "LittleEndian must encode as 1"
    );
    assert!(
        ElfData::BigEndian.into_raw() == 2,
        "BigEndian must encode as 2"
    );
    assert!(
        matches!(ElfData::try_from_raw(1), Ok(ElfData::LittleEndian)),
        "1 must decode as LittleEndian"
    );
    assert!(
        matches!(ElfData::try_from_raw(2), Ok(ElfData::BigEndian)),
        "2 must decode as BigEndian"
    );
    assert!(
        ElfData::try_from_raw(0).is_err(),
        "0 must be rejected as invalid ElfData"
    );
};

/// Test LE correctness by choosing multi-byte values which catch byte-order
/// bugs.
#[test]
fn non_default_getters_le() {
    non_default_getter_vals(true, ElfData::LittleEndian);
}

/// Test BE correctness by choosing multi-byte values which catch byte-order
/// bugs.
#[test]
fn non_default_getters_be() {
    non_default_getter_vals(false, ElfData::BigEndian);
}

// -------
// Helpers
// -------

#[track_caller]
#[expect(
    clippy::unwrap_used,
    reason = "test helper expects working header parsing"
)]
fn non_default_getter_vals(is_le: bool, expected_data: ElfData) {
    let bytes = non_default_header_bytes(is_le);
    let hdr = Elf64Ehdr::parse(&bytes).unwrap();

    assert_eq!(hdr.ei_mag0(), 0x7f);
    assert_eq!(hdr.ei_mag1(), b'E');
    assert_eq!(hdr.ei_mag2(), b'L');
    assert_eq!(hdr.ei_mag3(), b'F');
    assert_eq!(hdr.ei_mag(), [0x7f, b'E', b'L', b'F']);
    assert_eq!(hdr.ei_class(), 2);
    assert_eq!(hdr.ei_data(), expected_data);
    assert_eq!(hdr.ei_version(), 1);
    assert_eq!(u8::from(hdr.ei_osabi()), 0xab);
    assert_eq!(hdr.ei_abiversion(), 0x2a);
    assert_eq!(u16::from(hdr.e_type()), 0x0102);
    assert_eq!(u16::from(hdr.e_machine()), 0x00b7);
    assert_eq!(hdr.e_version(), 1);
    assert_eq!(hdr.e_entry(), 0x0102_0304_0506_0708);
    assert_eq!(hdr.e_phoff(), 0x0000_0000_0001_0200);
    assert_eq!(hdr.e_shoff(), 0x0000_0000_0002_0400);
    assert_eq!(hdr.e_flags(), 0x1234_5678);
    assert_eq!(hdr.e_ehsize(), 64);
    assert_eq!(hdr.e_phentsize(), 56);
    assert_eq!(hdr.e_phnum(), 0x0102);
    assert_eq!(hdr.e_shentsize(), 64);
    assert_eq!(hdr.e_shnum(), 0x0304);
    assert_eq!(hdr.e_shstrndx(), 0x0506);
}

#[track_caller]
fn assert_mutated_err_display(
    is_little_endian: bool,
    mutate: impl FnOnce(&mut [u8; 64]),
    expected: &str,
) {
    let mut b = valid_header_bytes(is_little_endian);
    mutate(&mut b);
    assert_parse_err_display(&b, expected);
}

#[track_caller]
#[expect(clippy::unwrap_used, reason = "test helper expects parse error")]
fn assert_parse_err_display(bytes: &[u8], expected: &str) {
    let err = Elf64Ehdr::parse(bytes).unwrap_err();
    assert_eq!(format!("{err}"), expected);
}

fn non_default_header_bytes(is_little_endian: bool) -> [u8; 64] {
    let u16_b = if is_little_endian {
        u16::to_le_bytes
    } else {
        u16::to_be_bytes
    };
    let u32_b = if is_little_endian {
        u32::to_le_bytes
    } else {
        u32::to_be_bytes
    };
    let u64_b = if is_little_endian {
        u64::to_le_bytes
    } else {
        u64::to_be_bytes
    };

    let mut b = valid_header_bytes(is_little_endian);
    b[7] = 0xab; // ei_osabi
    b[8] = 0x2a; // ei_abiversion
    b[16..18].copy_from_slice(&u16_b(0x0102)); // e_type
    b[18..20].copy_from_slice(&u16_b(0x00b7)); // e_machine
    b[24..32].copy_from_slice(&u64_b(0x0102_0304_0506_0708)); // e_entry
    b[32..40].copy_from_slice(&u64_b(0x0000_0000_0001_0200)); // e_phoff
    b[40..48].copy_from_slice(&u64_b(0x0000_0000_0002_0400)); // e_shoff
    b[48..52].copy_from_slice(&u32_b(0x1234_5678)); // e_flags
    b[56..58].copy_from_slice(&u16_b(0x0102)); // e_phnum
    b[60..62].copy_from_slice(&u16_b(0x0304)); // e_shnum
    b[62..64].copy_from_slice(&u16_b(0x0506)); // e_shstrndx
    b
}

fn valid_header_bytes(is_little_endian: bool) -> [u8; 64] {
    let u16_b = if is_little_endian {
        u16::to_le_bytes
    } else {
        u16::to_be_bytes
    };
    let u32_b = if is_little_endian {
        u32::to_le_bytes
    } else {
        u32::to_be_bytes
    };
    let u64_b = if is_little_endian {
        u64::to_le_bytes
    } else {
        u64::to_be_bytes
    };

    let mut b = [0u8; 64];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 0x02; // EI_CLASS = ELFCLASS64
    b[5] = if is_little_endian { 0x01 } else { 0x02 };
    b[6] = 0x01; // EI_VERSION = EV_CURRENT
    b[16..18].copy_from_slice(&u16_b(2)); // e_type = ET_EXEC
    b[18..20].copy_from_slice(&u16_b(0x003e)); // e_machine = EM_X86_64
    b[20..24].copy_from_slice(&u32_b(1)); // e_version = EV_CURRENT
    b[32..40].copy_from_slice(&u64_b(64)); // e_phoff
    b[52..54].copy_from_slice(&u16_b(64)); // e_ehsize
    b[54..56].copy_from_slice(&u16_b(56)); // e_phentsize
    b[56..58].copy_from_slice(&u16_b(1)); // e_phnum
    b[58..60].copy_from_slice(&u16_b(64)); // e_shentsize
    b
}
