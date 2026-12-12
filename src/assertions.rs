//! Contains various compile-time assertions to ensure various types and their
//! fields have proper sizing, alignment, offsets, and traits.

use core::panic::{RefUnwindSafe, UnwindSafe};

use crate::{
    EI_NIDENT, EIdent, ELF64EHDR_SIZE, Elf64Ehdr, ElfData, ElfDataConversionError, ElfMachine,
    ElfOsAbi, ElfType, ParseError, RawElf64Ehdr,
};

// Verify that RawElf64Ehdr and Elf64Ehdr are the same size
const _: () = {
    assert!(
        size_of::<RawElf64Ehdr>() == size_of::<Elf64Ehdr>(),
        "RawElf64Ehdr and Elf64Ehdr must be the same size"
    );
};

// Verify that RawElf64Ehdr and its fields have correct size and alignment
const _: () = {
    assert!(
        size_of::<RawElf64Ehdr>() == ELF64EHDR_SIZE,
        "RawElf64Ehdr must be ELF64EHDR_SIZE bytes"
    );
    assert!(
        align_of::<RawElf64Ehdr>() == 1,
        "RawElf64Ehdr must have alignment 1"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_ident) == 0,
        "RawElf64Ehdr must begin with e_ident"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_type) == EI_NIDENT,
        "RawElf64Ehdr::e_type must be right after e_ident"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_machine) == EI_NIDENT + 2,
        "RawElf64Ehdr::e_machine must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_version) == EI_NIDENT + 4,
        "RawElf64Ehdr::e_version must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_entry) == EI_NIDENT + 8,
        "RawElf64Ehdr::e_entry must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_phoff) == EI_NIDENT + 16,
        "RawElf64Ehdr::e_phoff must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_shoff) == EI_NIDENT + 24,
        "RawElf64Ehdr::e_shoff must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_flags) == EI_NIDENT + 32,
        "RawElf64Ehdr::e_flags must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_ehsize) == EI_NIDENT + 36,
        "RawElf64Ehdr::e_ehsize must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_phentsize) == EI_NIDENT + 38,
        "RawElf64Ehdr::e_phentsize must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_phnum) == EI_NIDENT + 40,
        "RawElf64Ehdr::e_phnum must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_shentsize) == EI_NIDENT + 42,
        "RawElf64Ehdr::e_shentsize must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_shnum) == EI_NIDENT + 44,
        "RawElf64Ehdr::e_shnum must have correct offset"
    );
    assert!(
        core::mem::offset_of!(RawElf64Ehdr, e_shstrndx) == EI_NIDENT + 46,
        "RawElf64Ehdr::e_shstrndx must have correct offset"
    );
};

// Verify that Elf64Ehdr and its fields have correct size and alignment
const _: () = {
    assert!(
        size_of::<Elf64Ehdr>() == ELF64EHDR_SIZE,
        "Elf64Ehdr must be ELF64EHDR_SIZE bytes"
    );
    assert!(
        align_of::<Elf64Ehdr>() == 1,
        "Elf64Ehdr must have alignment 1"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_ident) == 0,
        "Elf64Ehdr must begin with e_ident"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_type) == EI_NIDENT,
        "Elf64Ehdr::e_type must be right after e_ident"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_machine) == EI_NIDENT + 2,
        "Elf64Ehdr::e_machine must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_version) == EI_NIDENT + 4,
        "Elf64Ehdr::e_version must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_entry) == EI_NIDENT + 8,
        "Elf64Ehdr::e_entry must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_phoff) == EI_NIDENT + 16,
        "Elf64Ehdr::e_phoff must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_shoff) == EI_NIDENT + 24,
        "Elf64Ehdr::e_shoff must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_flags) == EI_NIDENT + 32,
        "Elf64Ehdr::e_flags must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_ehsize) == EI_NIDENT + 36,
        "Elf64Ehdr::e_ehsize must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_phentsize) == EI_NIDENT + 38,
        "Elf64Ehdr::e_phentsize must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_phnum) == EI_NIDENT + 40,
        "Elf64Ehdr::e_phnum must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_shentsize) == EI_NIDENT + 42,
        "Elf64Ehdr::e_shentsize must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_shnum) == EI_NIDENT + 44,
        "Elf64Ehdr::e_shnum must have correct offset"
    );
    assert!(
        core::mem::offset_of!(Elf64Ehdr, 0.e_shstrndx) == EI_NIDENT + 46,
        "Elf64Ehdr::e_shstrndx must have correct offset"
    );
};

// Verify that EIdent and its fields have correct size and alignment
const _: () = {
    assert!(
        size_of::<EIdent>() == EI_NIDENT,
        "EIdent must be EI_NIDENT bytes"
    );
    assert!(align_of::<EIdent>() == 1, "EIdent must have alignment 1");
    assert!(
        core::mem::offset_of!(EIdent, ei_mag) == 0,
        "EIdent must begin with ELF magic number"
    );
    assert!(
        core::mem::offset_of!(EIdent, ei_class) == 4,
        "EIdent::ei_class must have offset 4"
    );
    assert!(
        core::mem::offset_of!(EIdent, ei_data) == 5,
        "EIdent::ei_data must have offset 5"
    );
    assert!(
        core::mem::offset_of!(EIdent, ei_version) == 6,
        "EIdent::ei_version must have offset 6"
    );
    assert!(
        core::mem::offset_of!(EIdent, ei_osabi) == 7,
        "EIdent::ei_osabi must have offset 7"
    );
    assert!(
        core::mem::offset_of!(EIdent, ei_abiversion) == 8,
        "EIdent::ei_abiversion must have offset 8"
    );
    assert!(
        core::mem::offset_of!(EIdent, ei_pad) == 9,
        "EIdent::ei_pad must have offset 9"
    );
};

// Verify that types implement expected auto traits
const _: () = {
    const fn assert_auto_traits<T: Send + Sync + Unpin + UnwindSafe + RefUnwindSafe>() {}

    assert_auto_traits::<Elf64Ehdr>();
    assert_auto_traits::<RawElf64Ehdr>();
    assert_auto_traits::<EIdent>();
    assert_auto_traits::<ElfData>();
    assert_auto_traits::<ElfOsAbi>();
    assert_auto_traits::<ElfType>();
    assert_auto_traits::<ElfMachine>();
    assert_auto_traits::<ParseError>();
    assert_auto_traits::<ElfDataConversionError>();
};
