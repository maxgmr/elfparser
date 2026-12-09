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
#[repr(transparent)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf64Ehdr(RawElf64Ehdr);
impl Elf64Ehdr {
    /// Parses the provided `bytes` as a verified [`Elf64Ehdr`] reference.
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
        let raw_header = RawElf64Ehdr::parse(bytes)?;

        // Header must begin with the ELF magic number.
        if raw_header.e_ident.ei_mag != ELFMAG {
            return Err(ParseError::MissingElfMagicNumber(raw_header.e_ident.ei_mag));
        }

        // `EI_CLASS` must be valid and 64-bit.
        match raw_header.e_ident.ei_class {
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
        let is_little_endian = match raw_header.e_ident.ei_data {
            ELFDATA2LSB => true,
            ELFDATA2MSB => false,
            ei_data => {
                return Err(ParseError::UnknownEiData(ei_data));
            }
        };

        // `EI_VERSION` must be valid.
        if raw_header.e_ident.ei_version != EV_CURRENT {
            return Err(ParseError::InvalidEiVersion(raw_header.e_ident.ei_version));
        }

        // `e_version` must be valid.
        // TODO probably should be replaced once a getter is implemented for
        // `e_version`
        let e_version = if is_little_endian {
            u32::from_le_bytes(raw_header.e_version)
        } else {
            u32::from_be_bytes(raw_header.e_version)
        };
        if e_version != u32::from(EV_CURRENT) {
            return Err(ParseError::InvalidFileVersion(e_version));
        }

        // `e_ehsize` must declare the correct size.
        // TODO probably should be replaced once a getter is implemented for
        // `e_ehsize`
        let e_ehsize = if is_little_endian {
            u16::from_le_bytes(raw_header.e_ehsize)
        } else {
            u16::from_be_bytes(raw_header.e_ehsize)
        };
        if usize::from(e_ehsize) != ELF64EHDR_SIZE {
            return Err(ParseError::WrongHeaderSize(e_ehsize));
        }

        // All checks passed -- header is 64-bit and valid.

        let ptr = core::ptr::from_ref(raw_header).cast::<Self>();

        // SAFETY:
        // The five checks referenced in `RawElf64Ehdr::parse` from the rules of
        // pointer to reference conversion[1] can all be proven here as well:
        //
        // 1. The pointer must be properly aligned.
        //
        //    `Elf64Ehdr` is `#[repr(transparent)]` over `RawElf64Ehdr`, so it
        //    has identical alignment, which is already checked at compile time
        //    to be 1.
        //
        // 2. The pointer must be non-null.
        //
        //    `raw_header` is already a valid `&RawElf64Ehdr`, so we know it is
        //    non-null.
        //
        // 3. The pointer is dereferenceable.
        //
        //    `raw_header` is already a valid `&RawElf64Ehdr`, so we know it is
        //    dereferenceable. Additionally, `RawElf64Ehdr` and `Elf64Ehdr` are
        //    compile-time checked to be the same size, so we know that
        //    "dereferenceable for `RawElf64Ehdr`" implies "dereferenceable for
        //    `Elf64Ehdr`".
        //
        // 4. The pointer points to a valid value of type `Elf64Ehdr`.
        //
        //    While `Elf64Ehdr` has additional validity guarantees, any
        //    `RawElf64Ehdr` is a sound `Elf64Ehdr` due to `Elf64Ehdr` being
        //    `#[repr(transparent)]` over `RawElf64Ehdr`. The additional
        //    validity checks only pertain to correct data, not soundness.
        //
        // 5. When creating a shared reference, while this reference exists, the
        //    memory it points to must not get mutated.
        //
        //    A `&mut T` can't exist alongside any `&Ts`. A `&'a RawElf64Ehdr`
        //    must be passed into this function, so we know that no
        //    `&mut RawElf64Ehdr`s exist for `'a`. Additionally, the returned
        //    reference's lifetime is bound to `raw_header`, so it is not
        //    unbounded.
        //
        // [1]: https://doc.rust-lang.org/core/ptr/index.html#pointer-to-reference-conversion
        let header = unsafe { &*ptr };
        Ok(header)
    }

    /// Decodes two bytes as a `u16` based on the encoding of this header.
    #[must_use]
    fn decode_u16(&self, bytes: [u8; 2]) -> u16 {
        match self.endianness() {
            Endianness::Little => u16::from_le_bytes(bytes),
            Endianness::Big => u16::from_be_bytes(bytes),
        }
    }

    /// Decodes four bytes as a `u32` based on the encoding of this header.
    #[must_use]
    fn decode_u32(&self, bytes: [u8; 4]) -> u32 {
        match self.endianness() {
            Endianness::Little => u32::from_le_bytes(bytes),
            Endianness::Big => u32::from_be_bytes(bytes),
        }
    }

    /// Decodes eight bytes as a `u64` based on the encoding of this header.
    #[must_use]
    fn decode_u64(&self, bytes: [u8; 8]) -> u64 {
        match self.endianness() {
            Endianness::Little => u64::from_le_bytes(bytes),
            Endianness::Big => u64::from_be_bytes(bytes),
        }
    }

    /// Returns the [`Endianness`] of this header's data encoding.
    ///
    /// # Correctness
    ///
    /// The [`Elf64Ehdr`] data type guarantees that the data encoding is always
    /// big or little endian, so even though the `else` block is a catch-all, we
    /// have guaranteed that if `EI_DATA` is not [`ELFDATA2LSB`], it is
    /// always [`ELFDATA2MSB`].
    #[must_use]
    fn endianness(&self) -> Endianness {
        if self.0.e_ident.ei_data == ELFDATA2LSB {
            Endianness::Little
        } else {
            Endianness::Big
        }
    }

    // TODO getters -- could probably be implemented via traits/macros because
    // we're basically just converting [u8; {2,4,8}]s to u{16,32,64}s while
    // taking into account Self::endianness.
}

/// Data encoding of the processor-specific data in an [`Elf64Ehdr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfData {
    /// Two's complement, little-endian.
    Data2LSB,
    /// Two's complement, big-endian.
    Data2MSB,
}
impl From<ElfData> for u8 {
    fn from(value: ElfData) -> Self {
        match value {
            ElfData::Data2LSB => 1,
            ElfData::Data2MSB => 2,
        }
    }
}

/// The operating system and ABI to which the object is targeted.
///
/// Variants may be added in future specifications of the ELF64 format.
///
/// Conversion to and from `u8` is lossless except in the case of aliases, in
/// which case they will be converted to their alias target.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq)]
pub enum ElfOsAbi {
    /// UNIX System V ABI.
    None,
    /// Alias for UNIX System V ABI.
    Sysv,
    /// HP-UX.
    HpUx,
    /// NetBSD.
    NetBsd,
    /// Object uses GNU ELF extensions.
    Gnu,
    /// Compatibility alias for GNU.
    Linux,
    /// Sun Solaris.
    Solaris,
    /// IBM AIX.
    Aix,
    /// SGI Irix.
    Irix,
    /// FreeBSD.
    FreeBsd,
    /// Compaq TRU64 UNIX.
    Tru64,
    /// Novell Modesto.
    Modesto,
    /// OpenBSD.
    OpenBsd,
    /// ARM EABI.
    ArmAeabi,
    /// ARM.
    Arm,
    /// Standalone (embedded) application.
    Standalone,
    /// Catch-all for any not-yet-defined OSs/ABIs.
    Other(u8),
}
// Must be implemented manually so aliases and Other match.
impl PartialEq for ElfOsAbi {
    fn eq(&self, other: &Self) -> bool {
        u8::from(*self) == u8::from(*other)
    }
}
impl From<ElfOsAbi> for u8 {
    fn from(value: ElfOsAbi) -> Self {
        match value {
            ElfOsAbi::None | ElfOsAbi::Sysv => 0,
            ElfOsAbi::HpUx => 1,
            ElfOsAbi::NetBsd => 2,
            ElfOsAbi::Gnu | ElfOsAbi::Linux => 3,
            ElfOsAbi::Solaris => 6,
            ElfOsAbi::Aix => 7,
            ElfOsAbi::Irix => 8,
            ElfOsAbi::FreeBsd => 9,
            ElfOsAbi::Tru64 => 10,
            ElfOsAbi::Modesto => 11,
            ElfOsAbi::OpenBsd => 12,
            ElfOsAbi::ArmAeabi => 64,
            ElfOsAbi::Arm => 97,
            ElfOsAbi::Standalone => 255,
            ElfOsAbi::Other(val) => val,
        }
    }
}
impl From<u8> for ElfOsAbi {
    fn from(value: u8) -> Self {
        match value {
            0 => ElfOsAbi::None,
            1 => ElfOsAbi::HpUx,
            2 => ElfOsAbi::NetBsd,
            3 => ElfOsAbi::Gnu,
            6 => ElfOsAbi::Solaris,
            7 => ElfOsAbi::Aix,
            8 => ElfOsAbi::Irix,
            9 => ElfOsAbi::FreeBsd,
            10 => ElfOsAbi::Tru64,
            11 => ElfOsAbi::Modesto,
            12 => ElfOsAbi::OpenBsd,
            64 => ElfOsAbi::ArmAeabi,
            97 => ElfOsAbi::Arm,
            255 => ElfOsAbi::Standalone,
            val => ElfOsAbi::Other(val),
        }
    }
}

/// The object file type.
///
/// Variants may be added in future specifications of the ELF64 format.
///
/// Conversion to and from `u16` is lossless.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq)]
pub enum ElfType {
    /// Unknown file type.
    None,
    /// Relocatable file.
    Rel,
    /// Executable file.
    Exec,
    /// Shared object file.
    Dyn,
    /// Core file.
    Core,
    /// Catch-all for any not-yet-defined file types.
    Other(u16),
}
impl PartialEq for ElfType {
    fn eq(&self, other: &Self) -> bool {
        u16::from(*self) == u16::from(*other)
    }
}
impl From<ElfType> for u16 {
    fn from(value: ElfType) -> Self {
        match value {
            ElfType::None => 0,
            ElfType::Rel => 1,
            ElfType::Exec => 2,
            ElfType::Dyn => 3,
            ElfType::Core => 4,
            ElfType::Other(val) => val,
        }
    }
}
impl From<u16> for ElfType {
    fn from(value: u16) -> Self {
        match value {
            0 => ElfType::None,
            1 => ElfType::Rel,
            2 => ElfType::Exec,
            3 => ElfType::Dyn,
            4 => ElfType::Core,
            val => ElfType::Other(val),
        }
    }
}

/// A zero-copy, unvalidated view of a 64-bit ELF file header (`Elf64_Ehdr`).
///
/// This struct should be private within the crate, so it's not an issue for
/// consumers of this library, but it's technically possible to create an
/// instantiation of this struct with invalid values. Crate maintainers should
/// take care to not create invalid raw headers outside of testing, as they will
/// silently act unexpectedly (but still soundly).
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "Field prefixes match original Elf64_Ehdr type"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawElf64Ehdr {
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
impl RawElf64Ehdr {
    /// Parses the provided `bytes` as a [`RawElf64Ehdr`] reference.
    ///
    /// # Errors
    ///
    /// This function returns a [`ParseError::InputTooShort`] if `bytes` is too
    /// short to be a valid [`RawElf64Ehdr`].
    fn parse(bytes: &[u8]) -> Result<&Self, ParseError> {
        // There must be enough bytes to parse a header
        if bytes.len() < size_of::<RawElf64Ehdr>() {
            return Err(ParseError::InputTooShort(bytes.len()));
        }

        let ptr = bytes.as_ptr().cast::<RawElf64Ehdr>();

        // SAFETY:
        // All the rules of pointer to reference conversion[1] are followed:
        //
        // 1. The pointer must be properly aligned.
        //
        //    Since `RawElf64Ehdr` is entirely split into `u8`s, there is no way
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
        //    b) At least `size_of::<RawElf64Ehdr>()` bytes must be readable
        //       from the pointer.
        //
        //       This has been checked above via
        //       `if bytes.len() < size_of::<RawElf64Ehdr>()`.
        //
        // 4. The pointer points to a valid value of type `RawElf64Ehdr`.
        //
        //    Any 64 initialized bytes from `&[u8]` form a valid `RawElf64Ehdr`—
        //    `#[repr(C)]` ensures that its layout is set. It has alignment 1,
        //    zero padding, and only `u8` or `[u8; N]` fields.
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
        Ok(header)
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

/// Represents either big-endianness or little-endianness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endianness {
    Little,
    Big,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_byte_parse() {
        assert_eq!(
            Elf64Ehdr::parse(&ELF64_BYTES_LSB),
            Ok(&basic_elf64_ehdr_le()),
        );
        assert_eq!(
            Elf64Ehdr::parse(&ELF64_BYTES_MSB),
            Ok(&basic_elf64_ehdr_be()),
        );
    }

    #[test]
    fn basic_le_header_conversion() {
        let header = basic_elf64_ehdr_le();
        assert_eq!(Elf64Ehdr::parse(&ELF64_BYTES_LSB), Ok(&header));
    }

    #[test]
    fn basic_be_header_conversion() {
        let header = basic_elf64_ehdr_be();
        assert_eq!(Elf64Ehdr::parse(&ELF64_BYTES_MSB), Ok(&header));
    }

    #[test]
    fn accept_one_longer() {
        let header = basic_elf64_ehdr_be();

        let mut longer_bytes = [0; ELF64EHDR_SIZE + 1];
        longer_bytes[..ELF64EHDR_SIZE].copy_from_slice(&ELF64_BYTES_MSB);
        longer_bytes[ELF64EHDR_SIZE] = 0xab;

        assert_eq!(Elf64Ehdr::parse(&longer_bytes), Ok(&header));
    }

    #[test]
    fn accept_much_longer() {
        let header = basic_elf64_ehdr_le();

        let mut longer_bytes = [0; ELF64EHDR_SIZE * 2];
        longer_bytes[..ELF64EHDR_SIZE].copy_from_slice(&ELF64_BYTES_LSB);
        longer_bytes[ELF64EHDR_SIZE..].copy_from_slice(&ELF64_BYTES_LSB);

        assert_eq!(Elf64Ehdr::parse(&longer_bytes), Ok(&header));
    }

    #[test]
    fn parse_unaligned() {
        let header = basic_elf64_ehdr_le();

        let mut unaligned_bytes = [0; ELF64EHDR_SIZE + 1];
        unaligned_bytes[1..].copy_from_slice(&ELF64_BYTES_LSB);

        assert_eq!(Elf64Ehdr::parse(&unaligned_bytes[1..]), Ok(&header));
    }

    #[test]
    fn assert_zero_copy() {
        let bytes = &ELF64_BYTES_LSB;
        #[expect(clippy::expect_used, reason = "test should panic on parse failure")]
        let parsed = Elf64Ehdr::parse(bytes).expect("Failed to parse Elf64Hdr");

        assert!(core::ptr::eq(
            core::ptr::from_ref(parsed).cast::<u8>(),
            bytes.as_ptr()
        ));
    }

    #[test]
    fn reject_zero_bytes() {
        assert_eq!(Elf64Ehdr::parse(&[]), Err(ParseError::InputTooShort(0)));
    }

    #[test]
    fn reject_too_short() {
        assert_eq!(
            Elf64Ehdr::parse(&[0x00; ELF64EHDR_SIZE - 1]),
            Err(ParseError::InputTooShort(ELF64EHDR_SIZE - 1))
        );
    }

    #[test]
    fn reject_bad_magic_number() {
        let mut header = basic_elf64_ehdr_be();
        let mut found = ELFMAG;

        header.0.e_ident.ei_mag[0] = 0x7e;
        found[0] = 0x7e;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::MissingElfMagicNumber(found))
        );
        header.0.e_ident.ei_mag[0] = ELFMAG0;
        found[0] = ELFMAG0;

        header.0.e_ident.ei_mag[3] = b'f';
        found[3] = b'f';
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::MissingElfMagicNumber(found))
        );
    }

    #[test]
    fn reject_32bit() {
        let mut header = basic_elf64_ehdr_le();
        header.0.e_ident.ei_class = ELFCLASS32;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::HeaderIs32Bit)
        );
    }

    #[test]
    fn reject_invalid_ei_class() {
        let mut header = basic_elf64_ehdr_be();
        let found = 0xab;
        header.0.e_ident.ei_class = found;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::InvalidEiClass(found))
        );
    }

    #[test]
    fn reject_unknown_ei_data() {
        let mut header = basic_elf64_ehdr_le();
        let found = 0xcd;
        header.0.e_ident.ei_data = found;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::UnknownEiData(found))
        );
    }

    #[test]
    fn reject_invalid_ei_version() {
        let mut header = basic_elf64_ehdr_be();
        let found = 0xde;
        header.0.e_ident.ei_version = found;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::InvalidEiVersion(found))
        );
    }

    #[test]
    fn reject_invalid_file_version() {
        let mut header = basic_elf64_ehdr_le();
        let found: u32 = 0xab_beef;
        header.0.e_version = found.to_le_bytes();
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::InvalidFileVersion(found))
        );
    }

    #[test]
    #[expect(clippy::cast_possible_truncation, reason = "header size = 64")]
    fn reject_wrong_header_size() {
        let mut header = basic_elf64_ehdr_be();

        let mut found: u16 = ELF64EHDR_SIZE as u16 + 1;
        header.0.e_ehsize = found.to_be_bytes();
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::WrongHeaderSize(found))
        );

        found = ELF64EHDR_SIZE as u16 - 1;
        header.0.e_ehsize = found.to_be_bytes();
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header.clone())),
            Err(ParseError::WrongHeaderSize(found))
        );

        found = ELF64EHDR_SIZE as u16;
        header.0.e_ehsize = found.to_be_bytes();
        assert_eq!(Elf64Ehdr::parse(&header_bytes(header.clone())), Ok(&header));
    }

    #[test]
    fn reject_wrong_encoding() {
        let mut header_little_endian = basic_elf64_ehdr_le();
        header_little_endian.0.e_ident.ei_data = ELFDATA2MSB;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header_little_endian)),
            Err(ParseError::InvalidFileVersion(0x0100_0000))
        );

        let mut header_big_endian = basic_elf64_ehdr_be();
        header_big_endian.0.e_ident.ei_data = ELFDATA2LSB;
        assert_eq!(
            Elf64Ehdr::parse(&header_bytes(header_big_endian)),
            Err(ParseError::InvalidFileVersion(0x0100_0000))
        );
    }

    #[test]
    #[expect(clippy::expect_used, reason = "test should panic on parse failure")]
    fn check_endianness() {
        let header_little = Elf64Ehdr::parse(&ELF64_BYTES_LSB).expect("Failed to parse header");
        assert_eq!(header_little.endianness(), Endianness::Little);

        let header_big = Elf64Ehdr::parse(&ELF64_BYTES_MSB).expect("Failed to parse header");
        assert_eq!(header_big.endianness(), Endianness::Big);
    }

    #[test]
    #[expect(clippy::expect_used, reason = "test should panic on parse failure")]
    fn check_u16_decoding() {
        let expected = 0x003e;

        let header_little = Elf64Ehdr::parse(&ELF64_BYTES_LSB).expect("Failed to parse header");
        assert_eq!(
            header_little.decode_u16(header_little.0.e_machine),
            expected
        );

        let header_big = Elf64Ehdr::parse(&ELF64_BYTES_MSB).expect("Failed to parse header");
        assert_eq!(header_big.decode_u16(header_big.0.e_machine), expected);
    }

    #[test]
    fn check_u32_decoding() {
        let expected: u32 = 0xabcd;

        let mut header_little = basic_elf64_ehdr_le();
        header_little.0.e_flags = expected.to_le_bytes();
        assert_eq!(header_little.decode_u32(header_little.0.e_flags), expected);

        let mut header_big = basic_elf64_ehdr_be();
        header_big.0.e_flags = expected.to_be_bytes();
        assert_eq!(header_big.decode_u32(header_big.0.e_flags), expected);
    }

    #[test]
    fn check_u64_decoding() {
        let expected: u64 = 0x00ab_beef;

        let mut header_little = basic_elf64_ehdr_le();
        header_little.0.e_entry = expected.to_le_bytes();
        assert_eq!(header_little.decode_u64(header_little.0.e_entry), expected);

        let mut header_big = basic_elf64_ehdr_be();
        header_big.0.e_entry = expected.to_be_bytes();
        assert_eq!(header_big.decode_u64(header_big.0.e_entry), expected);
    }

    // -------
    // Helpers
    // -------

    // Helper function to create a basic valid little-endian ELF64 header.
    fn basic_elf64_ehdr_le() -> Elf64Ehdr {
        basic_elf64_ehdr(false)
    }

    // Helper function to create a basic valid big-endian ELF64 header.
    fn basic_elf64_ehdr_be() -> Elf64Ehdr {
        basic_elf64_ehdr(true)
    }

    // Helper function to create a basic valid ELF64 header.
    fn basic_elf64_ehdr(big_endian: bool) -> Elf64Ehdr {
        let u16_bytes = if big_endian {
            u16::to_be_bytes
        } else {
            u16::to_le_bytes
        };
        let u32_bytes = if big_endian {
            u32::to_be_bytes
        } else {
            u32::to_le_bytes
        };
        let u64_bytes = if big_endian {
            u64::to_be_bytes
        } else {
            u64::to_le_bytes
        };

        Elf64Ehdr(RawElf64Ehdr {
            e_ident: EIdent {
                ei_mag: ELFMAG,
                ei_class: ELFCLASS64,
                ei_data: if big_endian { ELFDATA2MSB } else { ELFDATA2LSB },
                ei_version: EV_CURRENT,
                ei_osabi: 0x00,      // ELFOSABI_NONE
                ei_abiversion: 0x00, // Adheres to EI_OSABI spec
                ei_pad: [0x00; 7],
            },
            e_type: u16_bytes(0x0002),    // ET_EXEC
            e_machine: u16_bytes(0x003e), // EM_X86_64
            e_version: u32_bytes(u32::from(EV_CURRENT)),
            e_entry: u64_bytes(0x0000_0000_0040_0078),
            e_phoff: u64_bytes(0x40), // 64
            e_shoff: u64_bytes(0),
            e_flags: u32_bytes(0),
            e_ehsize: u16_bytes(0x40),    // 64 bytes
            e_phentsize: u16_bytes(0x38), // 56 bytes
            e_phnum: u16_bytes(1),
            e_shentsize: u16_bytes(0x40), // 64 bytes
            e_shnum: u16_bytes(0),
            e_shstrndx: u16_bytes(0),
        })
    }

    // Helper fn to easily get raw bytes from an ELF header.
    const fn header_bytes(header: Elf64Ehdr) -> [u8; ELF64EHDR_SIZE] {
        // SAFETY: `Elf64Hdr` and `EIdent` are both `#[repr(C)]` and all of
        // their fields are `u8` or `[u8; N]`. Both types have been verified at
        // compile time to be alignment 1. They have no padding bytes and are
        // guaranteed to be 64 bytes.
        unsafe { core::mem::transmute(header) }
    }

    // Basic valid little-endian ELF64 header raw bytes.
    #[rustfmt::skip]
    const ELF64_BYTES_LSB: [u8; ELF64EHDR_SIZE] = [
        0x7f, 0x45, 0x4c, 0x46,                         // e_ident.ei_mag
        ELFCLASS64,                                     // e_ident.ei_class
        ELFDATA2LSB,                                    // e_ident.ei_data
        EV_CURRENT,                                     // e_ident.ei_version
        0x00,                                           // e_ident.ei_osabi
        0x00,                                           // e_ident.ei_abiversion
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,       // e_ident.ei_pad
        0x02, 0x00,                                     // e_type
        0x3e, 0x00,                                     // e_machine
        0x01, 0x00, 0x00, 0x00,                         // e_version
        0x78, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // e_entry
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // e_phoff
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // e_shoff
        0x00, 0x00, 0x00, 0x00,                         // e_flags
        0x40, 0x00,                                     // e_ehsize
        0x38, 0x00,                                     // e_phentsize
        0x01, 0x00,                                     // e_phnum
        0x40, 0x00,                                     // e_shentsize
        0x00, 0x00,                                     // e_shnum
        0x00, 0x00                                      // e_shstrndx
    ];

    // Basic valid big-endian ELF64 header raw bytes.
    #[rustfmt::skip]
    const ELF64_BYTES_MSB: [u8; ELF64EHDR_SIZE] = [
        0x7f, 0x45, 0x4c, 0x46,                         // e_ident.ei_mag
        ELFCLASS64,                                     // e_ident.ei_class
        ELFDATA2MSB,                                    // e_ident.ei_data
        EV_CURRENT,                                     // e_ident.ei_version
        0x00,                                           // e_ident.ei_osabi
        0x00,                                           // e_ident.ei_abiversion
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,       // e_ident.ei_pad
        0x00, 0x02,                                     // e_type
        0x00, 0x3e,                                     // e_machine
        0x00, 0x00, 0x00, 0x01,                         // e_version
        0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x78, // e_entry
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, // e_phoff
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // e_shoff
        0x00, 0x00, 0x00, 0x00,                         // e_flags
        0x00, 0x40,                                     // e_ehsize
        0x00, 0x38,                                     // e_phentsize
        0x00, 0x01,                                     // e_phnum
        0x00, 0x40,                                     // e_shentsize
        0x00, 0x00,                                     // e_shnum
        0x00, 0x00                                      // e_shstrndx
    ];
}
