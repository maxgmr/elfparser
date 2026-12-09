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
    e_type: EType,
    e_machine: EMachine,
    e_version: EVersion,
    e_entry: EEntry,
    e_phoff: EPhoff,
    e_shoff: EShoff,
    e_flags: EFlags,
    e_ehsize: EEhsize,
    e_phentsize: EPhentsize,
    e_phnum: EPhnum,
    e_shentsize: EShentsize,
    e_shnum: EShnum,
    e_shstrndx: EShstrndx,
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

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EType([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EMachine([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EVersion([u8; 4]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EEntry([u8; 8]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EPhoff([u8; 8]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EShoff([u8; 8]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EFlags([u8; 4]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EEhsize([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EPhentsize([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EPhnum([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EShentsize([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EShnum([u8; 2]);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct EShstrndx([u8; 2]);
