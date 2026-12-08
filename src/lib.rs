//! Zero-copy ELF64 file header parser
//!
//! TODO better crate-level docs
#![no_std]

mod error;

pub use error::ParseError;

/// Size of [`Elf64Ehdr`].
pub const ELF64EHDR_SIZE: usize = 64;

/// Size of [`EIdent`].
const EI_NIDENT: usize = 16;

/// First byte of the ELF magic number.
pub const ELFMAG0: u8 = 0x7f;
/// Second byte of the ELF magic number.
pub const ELFMAG1: u8 = b'E';
/// Third byte of the ELF magic number.
pub const ELFMAG2: u8 = b'L';
/// Fourth byte of the ELF magic number.
pub const ELFMAG3: u8 = b'F';
/// The ELF magic number bytes. Every valid ELF header begins with these four
/// bytes in this order.
pub const ELFMAG: [u8; 4] = [ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3];

// TODO
pub struct Elf64Ehdr();

/// Field which specifies how to interpret the file.
#[repr(C)]
struct EIdent {
    // TODO
}
// Verify that EIdent has correct size and alignment at compile time
const _: () = {
    assert!(
        size_of::<EIdent>() == EI_NIDENT,
        "EIdent must be EI_NIDENT bytes"
    );
    assert!(align_of::<EIdent>() == 1, "EIdent must have alignment 1");
};
