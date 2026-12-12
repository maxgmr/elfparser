//! Defines the various error types associated with this library.

use crate::{ELF64EHDR_SIZE, ELFDATA2LSB, ELFDATA2MSB, ELFMAG};

/// Represents the different errors which may occur when parsing a
/// [`crate::Elf64Ehdr`] from an array of bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// There aren't enough input bytes to parse a full header.
    InputTooShort(usize),
    /// The given bytes don't begin with [`ELFMAG`]
    /// (`[0x7f, b'E', b'L', b'F']`).
    MissingElfMagicNumber([u8; 4]),
    /// Header is 32-bit; `EI_CLASS` is `ELFCLASS32` (`0x01`) instead of
    /// `ELFCLASS64` (`0x02`).
    HeaderIs32Bit,
    /// `EI_CLASS` is an invalid class.
    InvalidEiClass(u8),
    /// `EI_DATA` is an unknown data format.
    UnknownEiData(u8),
    /// `EI_VERSION` is an invalid version.
    InvalidEiVersion(u8),
    /// `e_version` is an invalid file version.
    InvalidFileVersion(u32),
    /// Header is declared as wrong size (`e_ehsize` is not [`ELF64EHDR_SIZE`])
    WrongHeaderSize(u16),
}
impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::InputTooShort(len) => write!(
                f,
                "bytes are shorter than header size: expected >={ELF64EHDR_SIZE}, found {len}",
            ),
            ParseError::MissingElfMagicNumber([b0, b1, b2, b3]) => {
                let [m0, m1, m2, m3] = ELFMAG;
                write!(
                    f,
                    "invalid ELF magic number: expected [{m0:#04x}, {m1:#04x}, {m2:#04x}, {m3:#04x}], found [{b0:#04x}, {b1:#04x}, {b2:#04x}, {b3:#04x}]",
                )
            }
            ParseError::HeaderIs32Bit => write!(
                f,
                "header is 32 bit: expected ELFCLASS64 for EI_CLASS, found ELFCLASS32"
            ),
            ParseError::InvalidEiClass(value) => {
                write!(f, "EI_CLASS is invalid class {value:#04x}")
            }
            ParseError::UnknownEiData(value) => {
                write!(f, "EI_DATA is unknown data format {value:#04x}")
            }
            ParseError::InvalidEiVersion(value) => {
                write!(f, "EI_VERSION is invalid version {value:#04x}")
            }
            ParseError::InvalidFileVersion(value) => {
                write!(f, "e_version is invalid file version {value:#010x}")
            }
            ParseError::WrongHeaderSize(size) => {
                write!(
                    f,
                    "wrong header size declared: expected {ELF64EHDR_SIZE}, found {size}"
                )
            }
        }
    }
}
impl core::error::Error for ParseError {}

/// Triggered whenever conversion of a `u8` to a [`crate::ElfData`] fails. This
/// occurs whenever the `u8` value is not equal to `ELFDATA2LSB` (`0x01`) or
/// `ELFDATA2MSB` (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfDataConversionError(pub u8);
impl core::fmt::Display for ElfDataConversionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "value {:#04x} is not ELFDATA2LSB ({}) or ELFDATA2MSB ({})",
            self.0, ELFDATA2LSB, ELFDATA2MSB
        )
    }
}
impl core::error::Error for ElfDataConversionError {}
