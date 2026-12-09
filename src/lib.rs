//! Zero-copy ELF64 file header parser
//!
//! TODO better crate-level docs
#![no_std]

mod assertions;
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

/// A zero-copy, validated view of a 64-bit ELF file header (`Elf64_Ehdr`).
///
/// # Invariants
///
/// The following are guaranteed by instantiations of this struct:
///
/// - The ELF header magic number is present and valid.
/// - `EI_CLASS` is `ELFCLASS64`.
/// - `EI_DATA` is either `ELFDATA2LSB` or `ELFDATA2MSB`.
/// - `EI_VERSION` is `EV_CURRENT`.
/// - `e_version` is `EV_CURRENT`.
/// - `e_ehsize` is [`ELF64EHDR_SIZE`].
///
/// # Endianness and Alignment
///
/// Fields are decoded on demand according to the encoding defined by `e_ident`.
///
/// Alignment is 1, so it can borrow any byte slice without copying.
///
/// # Construction
///
/// This struct may be constructed by obtaining a reference via
/// [`Elf64Ehdr::parse`].
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "Field prefixes match original Elf64_Ehdr type"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf64Ehdr {
    e_ident: EIdent,
    e_type: [u8; 2],
    e_machine: [u8; 2],
    e_version: [u8; 4],
    e_entry: [u8; 8],
    e_phoff: [u8; 8],
    e_shoff: [u8; 8],
    e_flags: [u8; 4],
    e_ehsize: [u8; 2],
    e_phentsize: [u8; 2],
    e_phnum: [u8; 2],
    e_shentsize: [u8; 2],
    e_shnum: [u8; 2],
    e_shstrndx: [u8; 2],
}

/// Field which specifies how to interpret the file.
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "Prefixes match original e_ident type"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct EIdent {
    ei_mag: [u8; 4],
    ei_class: u8,
    ei_data: u8,
    ei_version: u8,
    ei_osabi: u8,
    ei_abiversion: u8,
    ei_pad: [u8; 7],
}
