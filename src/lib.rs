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
const ELFMAG0: u8 = 0x7f;
/// Second byte of the ELF magic number.
const ELFMAG1: u8 = b'E';
/// Third byte of the ELF magic number.
const ELFMAG2: u8 = b'L';
/// Fourth byte of the ELF magic number.
const ELFMAG3: u8 = b'F';
/// The ELF magic number bytes. Every valid ELF header begins with these four
/// bytes in this order.
pub const ELFMAG: [u8; 4] = [ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3];

/// 32-bit architecture.
const ELFCLASS32: u8 = 1;
/// 64-bit architecture.
const ELFCLASS64: u8 = 2;

/// Encoding is 2's complement, little endian
const ELFDATA2LSB: u8 = 1;
/// Encoding is 2's complement, big endian
const ELFDATA2MSB: u8 = 2;

/// Current ELF version.
const EV_CURRENT: u8 = 1;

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
impl Elf64Ehdr {
    /// Parses the provided `bytes` as a [`Elf64Ehdr`] reference.
    ///
    /// # Errors
    ///
    /// This function returns a [`ParseError::InputTooShort`] if `bytes` is too
    /// short to be a valid [`Elf64Ehdr`].
    ///
    /// Apart from that, this function returns other [`ParseError`]s if the
    /// bytes don't form a valid 64-bit ELF header according to the `Elf64_Ehdr`
    /// specifications.
    pub fn parse(bytes: &[u8]) -> Result<&Self, ParseError> {
        // There must be enough bytes to parse a header
        if bytes.len() < size_of::<Elf64Ehdr>() {
            return Err(ParseError::InputTooShort(bytes.len()));
        }

        let ptr = bytes.as_ptr().cast::<Elf64Ehdr>();

        // SAFETY:
        // All the rules of pointer to reference conversion[1] are followed:
        //
        // 1. The pointer must be properly aligned.
        //
        //    Since `Elf64Ehdr` is entirely split into `u8`s, there is no way
        //    for the pointer to be misaligned.
        //
        // 2. The pointer must be non-null.
        //
        //    Every `&[u8]` is already guaranteed to be non-null.
        //
        // 3. The pointer is dereferenceable:
        //
        //    a) Everything in `bytes` must lie within a single allocated
        //       object.
        //
        //       Every valid slice reference is guaranteed to point to a
        //       contiguous range within a single allocated object.
        //
        //    b) At least `size_of::<Elf64Ehdr>()` bytes must be readable from
        //       the pointer.
        //
        //       This has been checked above via
        //       `if bytes.len() < size_of::<Elf64Ehdr>()`.
        //
        // 4. The pointer points to a valid value of type `Elf64Ehdr`.
        //
        //    Any 64 initialized bytes from `&[u8]` form a valid `Elf64Ehdr`—
        //    `#[repr(C)]` ensures that its layout is set. It has alignment 1
        //    (asserted at compile-time), zero padding, and only `u8` or
        //    `[u8; N]` fields.
        //
        // 5. When creating a shared reference, while this reference exists, the
        //    memory it points to must not get mutated.
        //
        //    A `&mut T` can't exist alongside any `&Ts`. A `&'a [u8]` must be
        //    passed into this function, so we know that no `&mut[u8]`s exist
        //    for `'a`. Additionally, the returned reference's lifetime is bound
        //    to `bytes`, so it is not unbounded.
        //
        // [1]: https://doc.rust-lang.org/core/ptr/index.html#pointer-to-reference-conversion
        let header = unsafe { &*ptr };

        header.validate()
    }

    // TODO getters -- could probably be implemented via traits/macros because
    // we're basically just converting [u8; {2,4,8}]s to u{16,32,64}s while
    // taking into account Self::endianness.

    /// Returns the unmodified [`Elf64Ehdr`] reference if and only if the header
    /// is a valid ELF64 header according to the specifications of `Elf64_Ehdr`.
    ///
    /// # Errors
    ///
    /// This function returns a [`ParseError`] if any of the header fields are
    /// invalid.
    fn validate(&self) -> Result<&Self, ParseError> {
        // Header must begin with the ELF magic number.
        if self.e_ident.ei_mag != ELFMAG {
            return Err(ParseError::MissingElfMagicNumber(self.e_ident.ei_mag));
        }

        // `EI_CLASS` must be valid and 64-bit.
        match self.e_ident.ei_class {
            ELFCLASS32 => {
                // `EI_CLASS` is 32-bit.
                return Err(ParseError::HeaderIs32Bit);
            }
            ELFCLASS64 => (),
            ei_class => {
                // `EI_CLASS` is invalid.
                return Err(ParseError::InvalidEiClass(ei_class));
            }
        }

        // `EI_DATA` must be little-endian or big-endian.
        let is_little_endian = match self.e_ident.ei_data {
            ELFDATA2LSB => true,
            ELFDATA2MSB => false,
            ei_data => {
                return Err(ParseError::UnknownEiData(ei_data));
            }
        };

        // `EI_VERSION` must be valid.
        if self.e_ident.ei_version != EV_CURRENT {
            return Err(ParseError::InvalidEiVersion(self.e_ident.ei_version));
        }

        // `e_version` must be valid.
        // TODO probably should be replaced once a getter is implemented for
        // `e_version`
        let e_version = if is_little_endian {
            u32::from_le_bytes(self.e_version)
        } else {
            u32::from_be_bytes(self.e_version)
        };
        if e_version != u32::from(EV_CURRENT) {
            return Err(ParseError::InvalidFileVersion(e_version));
        }

        // `e_ehsize` must declare the correct size.
        // TODO probably should be replaced once a getter is implemented for
        // `e_ehsize`
        let e_ehsize = if is_little_endian {
            u16::from_le_bytes(self.e_ehsize)
        } else {
            u16::from_be_bytes(self.e_ehsize)
        };
        if usize::from(e_ehsize) != ELF64EHDR_SIZE {
            return Err(ParseError::WrongHeaderSize(e_ehsize));
        }

        // All checks passed -- header is 64-bit and valid.
        Ok(self)
    }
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

// TODO header validation (and/or other) unit tests?
