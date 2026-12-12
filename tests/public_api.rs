//! Integration tests for the public `heledh` API.

// -------
// Helpers
// -------

/// Creates a raw array of valid header bytes.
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
