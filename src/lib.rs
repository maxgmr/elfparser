//! Zero-copy ELF64 file header parser with no other dependencies.
//!
//! Raw byte parsing verified to be sound with
//! [Kani](https://github.com/model-checking/kani).
//!
//! Can be used in `no_std` contexts.
//!
//! [`Elf64Ehdr::parse`] is `const`, so ELF64 headers can be parsed and
//! validated at compile time.
//!
//! # Examples
//!
//! Parse an ELF64 header and read its fields:
//!
//! ```
//! # use heledh::{Elf64Ehdr, ParseError, ElfMachine, ElfType};
//! #
//! # fn main() -> Result<(), ParseError> {
//! # let bytes: [u8; 64] = [
//! #   // ELF header
//! #   0x7f, b'E', b'L', b'F',
//! #   // EI_CLASS: 64-bit
//! #   0x02,
//! #   // EI_DATA: little-endian
//! #   0x01,
//! #   // EI_VERSION: 1
//! #   0x01,
//! #   // EI_OSABI: System V
//! #   0x00,
//! #   // EI_ABIVERSION: 0
//! #   0x00,
//! #   // EI_PAD
//! #   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//! #   
//! #   // e_type: executable file
//! #   0x02, 0x00,
//! #   // e_machine: x86-64
//! #   0x3e, 0x00,
//! #   // e_version: 1
//! #   0x01, 0x00, 0x00, 0x00,
//! #   
//! #   // e_entry: 0x401000
//! #   0x00, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
//! #   // e_phoff: 64 bytes
//! #   0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//! #   // e_shoff: none
//! #   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//! #   
//! #   // e_flags: none
//! #   0x00, 0x00, 0x00, 0x00,
//! #   // e_ehsize: 64 bytes
//! #   0x40, 0x00,
//! #   // e_phentsize: 56 bytes
//! #   0x38, 0x00,
//! #   // e_phnum: 1 entry
//! #   0x01, 0x00,
//! #   // e_shentsize: 64 bytes
//! #   0x40, 0x00,
//! #   // e_shnum: 0 entries
//! #   0x00, 0x00,
//! #   // e_shstrndx: 0
//! #   0x00, 0x00
//! # ];
//! // Parse a header
//! let hdr = Elf64Ehdr::parse(&bytes)?;
//!
//! // Read some fields...
//!
//! // ...is the executable for x86-64?
//! assert_eq!(hdr.e_machine(), ElfMachine::X86_64);
//! // ...is the entry point above a certain offset?
//! assert!(hdr.e_entry() > 0x0040_0000);
//! // ...this executable isn't a shared object, right?
//! assert!(hdr.e_type() != ElfType::Dyn);
//! # Ok(())
//! # }
//! ```
#![no_std]

mod assertions;
mod error;
#[cfg(kani)]
mod proofs;
mod types;

pub use error::{ElfDataConversionError, ParseError};
pub use types::{ElfData, ElfMachine, ElfOsAbi, ElfType};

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
/// - `EI_CLASS` is `ELFCLASS64` (`0x02`).
/// - `EI_DATA` is either `ELFDATA2LSB` (`0x01`) or `ELFDATA2MSB` (`0x02`).
/// - `EI_VERSION` is `EV_CURRENT` (`0x01`).
/// - `e_version` is `EV_CURRENT` (`0x01`).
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
/// [`Elf64Ehdr::parse`], which has been verified with
/// [Kani](https://github.com/model-checking/kani) to be both sound and complete
/// for input lengths 0..=72 and alignments 0..=8.
#[repr(transparent)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    ///
    /// # Proofs
    ///
    /// This function has been verified with
    /// [Kani](https://github.com/model-checking/kani) to be both sound and
    /// complete, and encounter no UB or panics, for input lengths 0..=72 and
    /// alignments 0..=8.
    ///
    /// # Examples
    ///
    /// Parse and validate an ELF64 header at compile time:
    ///
    /// ```
    /// use heledh::Elf64Ehdr;
    ///
    /// const B: [u8; 64] = [
    ///     0x7f, b'E', b'L', b'F',                         // EI_MAG
    ///     0x02,                                           // EI_CLASS: 64-bit
    ///     0x01,                                           // EI_DATA: little-endian
    ///     0x01,                                           // EI_VERSION: 1
    ///     0x00,                                           // EI_OSABI: System V
    ///     0x00,                                           // EI_ABIVERSION: 0
    ///     0, 0, 0, 0, 0, 0, 0,                            // EI_PAD
    ///     0x02, 0x00,                                     // e_type: ET_EXEC
    ///     0x3e, 0x00,                                     // e_machine: EM_X86_64
    ///     0x01, 0x00, 0x00, 0x00,                         // e_version: 1
    ///     0x00, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // e_entry: 0x401000
    ///     0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // e_phoff: 64
    ///     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // e_shoff: 0
    ///     0x00, 0x00, 0x00, 0x00,                         // e_flags: 0
    ///     0x40, 0x00,                                     // e_ehsize: 64
    ///     0x38, 0x00,                                     // e_phentsize: 56
    ///     0x01, 0x00,                                     // e_phnum: 1
    ///     0x40, 0x00,                                     // e_shentsize: 64
    ///     0x00, 0x00,                                     // e_shnum: 0
    ///     0x00, 0x00,                                     // e_shstrndx: 0
    /// ];
    ///
    /// const HDR: &Elf64Ehdr = match Elf64Ehdr::parse(&B) {
    ///     Ok(h) => h,
    ///     Err(_) => panic!(),
    /// };
    ///
    /// const _: () = assert!(HDR.e_entry() == 0x0040_1000);
    /// assert_eq!(u16::from(HDR.e_machine()), 0x003e);
    /// ```
    pub const fn parse(bytes: &[u8]) -> Result<&Self, ParseError> {
        let raw_header = match RawElf64Ehdr::parse(bytes) {
            Ok(rh) => rh,
            Err(e) => {
                return Err(e);
            }
        };

        // Header must begin with the ELF magic number.
        match raw_header.e_ident.ei_mag {
            ELFMAG => (),
            em => {
                return Err(ParseError::MissingElfMagicNumber(em));
            }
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
        let ei_data = match ElfData::try_from_raw(raw_header.e_ident.ei_data) {
            Ok(ed) => ed,
            Err(ElfDataConversionError(n)) => {
                return Err(ParseError::UnknownEiData(n));
            }
        };

        // `EI_VERSION` must be valid.
        if raw_header.e_ident.ei_version != EV_CURRENT {
            return Err(ParseError::InvalidEiVersion(raw_header.e_ident.ei_version));
        }

        // `e_version` must be valid.
        let e_version = ei_data.decode_u32(raw_header.e_version);
        if e_version != EV_CURRENT as u32 {
            return Err(ParseError::InvalidFileVersion(e_version));
        }

        // `e_ehsize` must declare the correct size.
        let e_ehsize = ei_data.decode_u16(raw_header.e_ehsize);
        if e_ehsize as usize != ELF64EHDR_SIZE {
            return Err(ParseError::WrongHeaderSize(e_ehsize));
        }

        // All checks passed -- header is 64-bit and valid.

        let ptr = core::ptr::from_ref(raw_header).cast::<Self>();

        #[expect(
            unsafe_code,
            reason = "Zero-copy cast from validated &RawElf64Ehdr to repr(transparent) &Elf64Ehdr"
        )]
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
        //    unbounded. Finally, neither `[u8]` nor `RawElf64Ehdr` contain any
        //    `UnsafeCell.`
        //
        // [1]: https://doc.rust-lang.org/core/ptr/index.html#pointer-to-reference-conversion
        let header = unsafe { &*ptr };
        Ok(header)
    }

    /// Decodes two bytes as a `u16` based on the encoding of this header.
    #[must_use]
    pub const fn decode_u16(&self, bytes: [u8; 2]) -> u16 {
        self.ei_data().decode_u16(bytes)
    }

    /// Decodes four bytes as a `u32` based on the encoding of this header.
    #[must_use]
    pub const fn decode_u32(&self, bytes: [u8; 4]) -> u32 {
        self.ei_data().decode_u32(bytes)
    }

    /// Decodes eight bytes as a `u64` based on the encoding of this header.
    #[must_use]
    pub const fn decode_u64(&self, bytes: [u8; 8]) -> u64 {
        self.ei_data().decode_u64(bytes)
    }

    // -------
    // Getters
    // -------

    /// Returns the first byte of this header's ELF magic number.
    ///
    /// This value is guaranteed to be `ELFMAG0` (`0x7f`).
    #[must_use]
    pub const fn ei_mag0(&self) -> u8 {
        self.0.e_ident.ei_mag[0]
    }

    /// Returns the second byte of this header's ELF magic number.
    ///
    /// This value is guaranteed to be `ELFMAG1` (`'E'`).
    #[must_use]
    pub const fn ei_mag1(&self) -> u8 {
        self.0.e_ident.ei_mag[1]
    }

    /// Returns the third byte of this header's ELF magic number.
    ///
    /// This value is guaranteed to be `ELFMAG2` (`'L'`).
    #[must_use]
    pub const fn ei_mag2(&self) -> u8 {
        self.0.e_ident.ei_mag[2]
    }

    /// Returns the fourth byte of this header's ELF magic number.
    ///
    /// This value is guaranteed to be `ELFMAG3` (`'F'`).
    #[must_use]
    pub const fn ei_mag3(&self) -> u8 {
        self.0.e_ident.ei_mag[3]
    }

    /// Returns the four bytes of this header's ELF magic number.
    ///
    /// This value is guaranteed to be the full ELF magic number.
    #[must_use]
    pub const fn ei_mag(&self) -> [u8; 4] {
        self.0.e_ident.ei_mag
    }

    /// Returns this header's architecture.
    ///
    /// This value is guaranteed to be `ELFCLASS64` (`0x02`).
    #[must_use]
    pub const fn ei_class(&self) -> u8 {
        self.0.e_ident.ei_class
    }

    /// Returns this header's data encoding.
    ///
    /// The return type, [`ElfData`], can be converted to its raw `u8` value via
    /// [`u8::from`].
    ///
    /// The raw value is guaranteed to be either `ELFDATA2LSB` (`0x01`) or
    /// `ELFDATA2MSB` (`0x02`).
    #[must_use]
    pub const fn ei_data(&self) -> ElfData {
        // CORRECTNESS:
        // The [`Elf64Ehdr`] data type guarantees that the data encoding is always
        // big or little endian, so even though the `else` block is a catch-all, we
        // have guaranteed that if `EI_DATA` is not [`ELFDATA2LSB`], it is
        // always [`ELFDATA2MSB`].
        if self.0.e_ident.ei_data == ELFDATA2LSB {
            ElfData::LittleEndian
        } else {
            ElfData::BigEndian
        }
    }

    /// Returns this header's ELF specification version number as defined by the
    /// `EI_VERSION` field.
    ///
    /// This value is guaranteed to be `EV_CURRENT` (`0x01`).
    #[must_use]
    pub const fn ei_version(&self) -> u8 {
        self.0.e_ident.ei_version
    }

    /// Returns the operating system and ABI to which this header's object is
    /// targeted.
    ///
    /// The return type, [`ElfOsAbi`], can be converted to its raw `u8` value
    /// via [`u8::from`].
    #[must_use]
    pub const fn ei_osabi(&self) -> ElfOsAbi {
        ElfOsAbi::from_raw(self.0.e_ident.ei_osabi)
    }

    /// Returns the version of the ABI to which the object is targeted.
    ///
    /// The interpretation of this version number is dependent on the ABI
    /// identified by [`Self::ei_osabi`]. Applications conforming to the
    /// standard ELF64 specification use the value `0`.
    #[must_use]
    pub const fn ei_abiversion(&self) -> u8 {
        self.0.e_ident.ei_abiversion
    }

    /// Returns the object file type.
    ///
    /// The return type, [`ElfType`], can be converted into its raw `u16` value
    /// via [`u16::from`].
    #[must_use]
    pub const fn e_type(&self) -> ElfType {
        ElfType::from_raw(self.decode_u16(self.0.e_type))
    }

    /// Returns the required architecture for the file of this header.
    ///
    /// The return type, [`ElfMachine`], can be converted into its raw `u16`
    /// value via [`u16::from`].
    #[must_use]
    pub const fn e_machine(&self) -> ElfMachine {
        ElfMachine::from_raw(self.decode_u16(self.0.e_machine))
    }

    /// Returns this header's ELF specification version number as defined by the
    /// `e_version` field.
    ///
    /// This value is guaranteed to be numerically equal to `EV_CURRENT`
    /// (`0x01`) when `EV_CURRENT` is converted to a `u32`.
    #[must_use]
    pub const fn e_version(&self) -> u32 {
        self.decode_u32(self.0.e_version)
    }

    /// Returns the virtual address to which the system first transfers control
    /// to start the process.
    ///
    /// If the file has no associated entry point, this function returns `0`.
    #[must_use]
    pub const fn e_entry(&self) -> u64 {
        self.decode_u64(self.0.e_entry)
    }

    /// Returns the program header table's file offset in bytes.
    ///
    /// If the file has no program header table, this function returns `0`.
    #[must_use]
    pub const fn e_phoff(&self) -> u64 {
        self.decode_u64(self.0.e_phoff)
    }

    /// Returns the section header table's file offset in bytes.
    ///
    /// If the file has no section header table, this function returns `0`.
    #[must_use]
    pub const fn e_shoff(&self) -> u64 {
        self.decode_u64(self.0.e_shoff)
    }

    /// Returns the processor-specific flags associated with the file.
    ///
    /// Flags are architecture-specific (e.g. `EF_RISCV_*` or `EF_ARM_*`);
    /// architectures without defined flags use `0`.
    #[must_use]
    pub const fn e_flags(&self) -> u32 {
        self.decode_u32(self.0.e_flags)
    }

    /// Returns the ELF header's size in bytes.
    ///
    /// Since this header is an ELF64, this value is guaranteed to be 64.
    #[must_use]
    pub const fn e_ehsize(&self) -> u16 {
        self.decode_u16(self.0.e_ehsize)
    }

    /// Returns the size, in bytes, of one entry in the file's program header
    /// table.
    ///
    /// All entries are the same size.
    #[must_use]
    pub const fn e_phentsize(&self) -> u16 {
        self.decode_u16(self.0.e_phentsize)
    }

    /// Returns the number of entries in the program header table.
    ///
    /// If a file has no program header, this function returns `0`.
    #[must_use]
    pub const fn e_phnum(&self) -> u16 {
        self.decode_u16(self.0.e_phnum)
    }

    /// Returns the size, in bytes, of one entry in the file's section header
    /// table.
    ///
    /// All entries are the same size.
    #[must_use]
    pub const fn e_shentsize(&self) -> u16 {
        self.decode_u16(self.0.e_shentsize)
    }

    /// Returns the number of entries in the section header table.
    ///
    /// If a file has no section header, this function returns `0`.
    #[must_use]
    pub const fn e_shnum(&self) -> u16 {
        self.decode_u16(self.0.e_shnum)
    }

    /// Returns the section header table index of the entry associated with the
    /// section name string table.
    ///
    /// If the file has no section name string table, this function returns
    /// `SHN_UNDEF` (`0x0000`).
    #[must_use]
    pub const fn e_shstrndx(&self) -> u16 {
        self.decode_u16(self.0.e_shstrndx)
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    const fn parse(bytes: &[u8]) -> Result<&Self, ParseError> {
        // There must be enough bytes to parse a header
        if bytes.len() < size_of::<RawElf64Ehdr>() {
            return Err(ParseError::InputTooShort(bytes.len()));
        }

        let ptr = bytes.as_ptr().cast::<RawElf64Ehdr>();

        #[expect(
            unsafe_code,
            reason = "Zero-copy cast from length-checked &[u8] to alignment-1 &RawElf64Ehdr"
        )]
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
        //    to `bytes`, so it is not unbounded. Finally, `[u8]` does not
        //    contain any `UnsafeCell`.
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EIdent {
    ei_mag: [u8; 4],
    ei_class: u8,
    ei_data: u8,
    ei_version: u8,
    ei_osabi: u8,
    ei_abiversion: u8,
    ei_pad: [u8; 7],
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

    #[test]
    fn ei_mag_getters() {
        let header = basic_elf64_ehdr_le();
        assert_eq!(header.ei_mag0(), ELFMAG0);
        assert_eq!(header.ei_mag1(), ELFMAG1);
        assert_eq!(header.ei_mag2(), ELFMAG2);
        assert_eq!(header.ei_mag3(), ELFMAG3);
        assert_eq!(header.ei_mag(), ELFMAG);
    }

    #[test]
    fn ei_class_getter() {
        assert_eq!(basic_elf64_ehdr_be().ei_class(), ELFCLASS64);
    }

    #[test]
    fn ei_data_getter() {
        assert_eq!(basic_elf64_ehdr_le().ei_data(), ElfData::LittleEndian);
        assert_eq!(basic_elf64_ehdr_be().ei_data(), ElfData::BigEndian);
    }

    #[test]
    fn ei_version_getter() {
        assert_eq!(basic_elf64_ehdr_le().ei_version(), EV_CURRENT);
    }

    #[test]
    fn ei_osabi_getter() {
        let mut header = basic_elf64_ehdr_be();

        assert_eq!(header.ei_osabi(), ElfOsAbi::None);
        assert_eq!(header.ei_osabi(), ElfOsAbi::SYSV);
        assert_eq!(u8::from(header.ei_osabi()), u8::from(ElfOsAbi::None));

        header.0.e_ident.ei_osabi = ElfOsAbi::Gnu.into();
        assert_eq!(header.ei_osabi(), ElfOsAbi::Gnu);
        assert_eq!(header.ei_osabi(), ElfOsAbi::LINUX);
        assert_eq!(u8::from(header.ei_osabi()), u8::from(ElfOsAbi::LINUX));

        let other_val = 0xab;
        header.0.e_ident.ei_osabi = other_val;
        assert_eq!(header.ei_osabi(), ElfOsAbi::Other(other_val));
        assert_eq!(u8::from(header.ei_osabi()), other_val);
    }

    #[test]
    fn ei_abiversion_getter() {
        assert_eq!(basic_elf64_ehdr_le().ei_abiversion(), 0);
    }

    #[test]
    fn ei_type_getter() {
        let mut header = basic_elf64_ehdr_be();

        assert_eq!(header.e_type(), ElfType::Exec);
        assert_eq!(u16::from(header.e_type()), u16::from(ElfType::Exec));

        header.0.e_type = u16::from(ElfType::Dyn).to_be_bytes();
        assert_eq!(header.e_type(), ElfType::Dyn);
        assert_eq!(u16::from(header.e_type()), u16::from(ElfType::Dyn));

        let other_val: u16 = 0xbeef;
        header.0.e_type = other_val.to_be_bytes();
        assert_eq!(header.e_type(), ElfType::Other(other_val));
        assert_eq!(
            u16::from(header.e_type()),
            u16::from(ElfType::Other(other_val))
        );
    }

    #[test]
    fn e_machine_getter() {
        let mut header = basic_elf64_ehdr_le();

        assert_eq!(header.e_machine(), ElfMachine::X86_64);
        assert_eq!(u16::from(header.e_machine()), u16::from(ElfMachine::X86_64));

        header.0.e_machine = u16::from(ElfMachine::RiscV).to_le_bytes();
        assert_eq!(header.e_machine(), ElfMachine::RiscV);
        assert_eq!(u16::from(header.e_machine()), u16::from(ElfMachine::RiscV));

        let other_val: u16 = 0xbeef;
        header.0.e_machine = other_val.to_le_bytes();
        assert_eq!(header.e_machine(), ElfMachine::Other(other_val));
        assert_eq!(
            u16::from(header.e_machine()),
            u16::from(ElfMachine::Other(other_val))
        );
    }

    #[test]
    fn e_version_getter() {
        assert_eq!(basic_elf64_ehdr_be().e_version(), u32::from(EV_CURRENT));
    }

    #[test]
    fn e_entry_getter() {
        let mut expected = 0x0000_0000_0040_0078;
        let mut header_little = basic_elf64_ehdr_le();
        let mut header_big = basic_elf64_ehdr_be();

        assert_eq!(header_little.e_entry(), expected);
        assert_eq!(header_big.e_entry(), expected);

        expected = 0x1dea_00ab_beef_cafe;
        header_little.0.e_entry = expected.to_le_bytes();
        header_big.0.e_entry = expected.to_be_bytes();

        assert_eq!(header_little.e_entry(), expected);
        assert_eq!(header_big.e_entry(), expected);
    }

    #[test]
    fn e_phoff_getter() {
        let mut header_little = basic_elf64_ehdr_le();
        let mut header_big = basic_elf64_ehdr_be();
        let expected: u64 = 0x1dea_00ab_beef_cafe;
        header_little.0.e_phoff = expected.to_le_bytes();
        header_big.0.e_phoff = expected.to_be_bytes();

        assert_eq!(header_little.e_phoff(), expected);
        assert_eq!(header_big.e_phoff(), expected);
    }

    #[test]
    fn e_shoff_getter() {
        let mut header_little = basic_elf64_ehdr_le();
        let mut header_big = basic_elf64_ehdr_be();
        let expected: u64 = 0x1dea_00ab_beef_cafe;
        header_little.0.e_shoff = expected.to_le_bytes();
        header_big.0.e_shoff = expected.to_be_bytes();

        assert_eq!(header_little.e_shoff(), expected);
        assert_eq!(header_big.e_shoff(), expected);
    }

    #[test]
    fn e_flags_getter() {
        assert_eq!(basic_elf64_ehdr_be().e_flags(), 0);
    }

    #[test]
    fn e_ehsize_getter() {
        assert_eq!(
            usize::from(basic_elf64_ehdr_le().e_ehsize()),
            ELF64EHDR_SIZE
        );
    }

    #[test]
    fn e_phentsize_getter() {
        assert_eq!(basic_elf64_ehdr_be().e_phentsize(), 0x38);
    }

    #[test]
    fn e_phnum_getter() {
        assert_eq!(basic_elf64_ehdr_le().e_phnum(), 1);
    }

    #[test]
    fn e_shentsize_getter() {
        assert_eq!(basic_elf64_ehdr_be().e_shentsize(), 0x40);
    }

    #[test]
    fn e_shnum_getter() {
        assert_eq!(basic_elf64_ehdr_le().e_shnum(), 0);
    }

    #[test]
    fn e_shstrndx_getter() {
        assert_eq!(basic_elf64_ehdr_be().e_shstrndx(), 0);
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
        #[expect(
            unsafe_code,
            reason = "Test helper converting alignment-1 header struct to raw bytes"
        )]
        // SAFETY: `Elf64Hdr` and `EIdent` are both `#[repr(C)]` and all of
        // their fields are `u8` or `[u8; N]`. Both types have been verified at
        // compile time to be alignment 1. They have no padding bytes and are
        // guaranteed to be 64 bytes.
        unsafe {
            core::mem::transmute(header)
        }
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
