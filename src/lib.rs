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

/// The required architecture for an individual file.
///
/// Variants may be added in future specifications of the ELF64 format.
///
/// Conversion to and from `u16` is lossless except in the case of aliases, in
/// which case they will be converted to their alias target.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq)]
pub enum ElfMachine {
    /// No machine.
    None,
    /// AT&T WE 32100.
    M32,
    /// SUN SPARC.
    Sparc,
    /// Intel 80386.
    I386,
    /// Motorola m68k family.
    M68k,
    /// Motorola m88k family.
    M88k,
    /// Intel MCU.
    IaMcu,
    /// Intel 80860.
    I860,
    /// MIPS R3000 big-endian.
    Mips,
    /// IBM System/370.
    S370,
    /// MIPS R3000 little-endian.
    MipsRs3Le,
    /// HPPA.
    Parisc,
    /// Fujitsu VPP500.
    Vpp500,
    /// Sun's "v8plus".
    Sparc32Plus,
    /// Intel 80960.
    I960,
    /// `PowerPC`.
    Ppc,
    /// `PowerPC` 64-bit.
    Ppc64,
    /// IBM S390.
    S390,
    /// IBM SPU/SPC.
    Spu,
    /// NEC V800 series.
    V800,
    /// Fujitsu FR20.
    Fr20,
    /// TRW RH-32.
    Rh32,
    /// Motorola RCE.
    Rce,
    /// ARM.
    Arm,
    /// Digital Alpha.
    FakeAlpha,
    /// Hitachi SH.
    Sh,
    /// SPARC v9 64-bit.
    SparcV9,
    /// Siemens `TriCore`.
    Tricore,
    /// Argonaut RISC Core.
    Arc,
    /// Hitachi H8/300.
    H8300,
    /// Hitachi H8/300H.
    H8300h,
    /// Hitachi H8S.
    H8s,
    /// Hitachi H8/500.
    H8500,
    /// Intel Merced.
    Ia64,
    /// Stanford MIPS-X.
    MipsX,
    /// Motorola Coldfire.
    Coldfire,
    /// Motorola M68HC12.
    M68hc12,
    /// Fujitsu MMA Multimedia Accelerator.
    Mma,
    /// Siemens PCP.
    Pcp,
    /// Sony `nCPU` embedded RISC.
    Ncpu,
    /// Denso NDR1 microprocessor.
    Ndr1,
    /// Motorola Start*Core processor.
    Starcore,
    /// Toyota ME16 processor.
    Me16,
    /// `STMicroelectronic` ST100 processor.
    St100,
    /// Advanced Logic Corp. Tinyj embedded family.
    Tinyj,
    /// AMD x86-64 architecture.
    X86_64,
    /// Sony DSP Processor.
    Pdsp,
    /// Digital PDP-10.
    Pdp10,
    /// Digital PDP-11.
    Pdp11,
    /// Siemens FX66 microcontroller.
    Fx66,
    /// `STMicroelectronics` ST9+ 8/16 microcontroller.
    St9Plus,
    /// `STMicroelectronics` ST7 8-bit microcontroller.
    St7,
    /// Motorola MC68HC16 microcontroller.
    M68hc16,
    /// Motorola MC68HC11 microcontroller.
    M68hc11,
    /// Motorola MC68HC08 microcontroller.
    M68hc08,
    /// Motorola MC68HC05 microcontroller.
    M68hc05,
    /// Silicon Graphics `SVx`.
    Svx,
    /// `STMicroelectronics` ST19 8-bit microcontroller.
    St19,
    /// Digital VAX.
    Vax,
    /// Axis Communications 32-bit embedded processor.
    Cris,
    /// Infineon Technologies 32-bit embedded processor.
    Javelin,
    /// Element 14 64-bit DSP Processor.
    Firepath,
    /// LSI Logic 16-bit DSP Processor.
    Zsp,
    /// Donald Knuth's educational 64-bit processor.
    Mmix,
    /// Harvard University machine-independent object files.
    Huany,
    /// `SiTera` Prism.
    Prism,
    /// Atmel AVR 8-bit microcontroller.
    Avr,
    /// Fujitsu FR30.
    Fr30,
    /// Mitsubishi D10V.
    D10v,
    /// Mitsubishi D30V.
    D30v,
    /// NEC v850.
    V850,
    /// Mitsubishi M32R.
    M32r,
    /// Matsushita MN10300.
    Mn10300,
    /// Matsushita MN10200.
    Mn10200,
    /// `picoJava`.
    Pj,
    /// `OpenRISC` 32-bit embedded processor.
    OpenRisc,
    /// ARC International `ARCompact`.
    ArcCompact,
    /// Old spelling/synonym alias for [`ElfMachine::ArcCompact`].
    ArcA5,
    /// Tensilica Xtensa Architecture.
    Xtensa,
    /// Alphamosaic `VideoCore`.
    VideoCore,
    /// Thompson Multimedia General Purpose Processor.
    TmmGpp,
    /// National Semi. 32000.
    Ns32k,
    /// Tenor Network TPC.
    Tpc,
    /// Trebia SNP 1000.
    Snp1k,
    /// `STMicroelectronics` ST200.
    St200,
    /// Ubicom `IP2xxx`.
    Ip2k,
    /// MAX processor.
    Max,
    /// National Semi. `CompactRISC`.
    Cr,
    /// Fujitsu F2MC16.
    F2mc16,
    /// Texas Instruments msp430.
    Msp430,
    /// Analog Devices Blackfin DSP.
    Blackfin,
    /// Seiko Epson S1C33 family.
    SeC33,
    /// Sharp embedded microprocessor.
    Sep,
    /// Arca RISC.
    Arca,
    /// PKU-Unity & MPRC Peking Uni. mc series.
    Unicore,
    /// `eXcess` configurable CPU.
    Excess,
    /// Icera Semi. Deep Execution Processor.
    Dxp,
    /// Altera Nios II.
    AlteraNios2,
    /// National Semi. `CompactRISC` CRX.
    Crx,
    /// Motorola XGATE.
    Xgate,
    /// Infineon C16x/XC16x.
    C166,
    /// Renesas M16C.
    M16c,
    /// Microchip Technology `dsPIC30F`.
    Dspic30f,
    /// Freescale Communication Engine RISC.
    Ce,
    /// Renesas M32C.
    M32c,
    /// Altium TSK3000.
    Tsk3000,
    /// Freescale RS08.
    Rs08,
    /// Analog Devices SHARC family.
    Sharc,
    /// Cyan Technology `eCOG2`.
    Ecog2,
    /// Sunplus S+core7 RISC.
    Score7,
    /// New Japan Radio (NJR) 24-bit DSP.
    Dsp24,
    /// Broadcom `VideoCore` III.
    VideoCore3,
    /// RISC for Lattice FPGA.
    LatticeMico32,
    /// Seiko Epson C17.
    SeC17,
    /// Texas Instruments TMS320C6000 DSP.
    TiC6000,
    /// Texas Instruments TMS320C2000 DSP.
    TiC2000,
    /// Texas Instruments `TMS320C55x` DSP.
    TiC5500,
    /// Texas Instruments App. Specific RISC.
    TiArp32,
    /// Texas Instruments Prog. Realtime Unit.
    TiPru,
    /// `STMicroelectronics` 64-bit VLIW DSP.
    MmdspPlus,
    /// Cypress M8C.
    CypressM8c,
    /// Renesas R32C.
    R32c,
    /// NXP Semi. `TriMedia`.
    TriMedia,
    /// QUALCOMM DSP6.
    Qdsp6,
    /// Intel 8051 and variants.
    I8051,
    /// `STMicroelectronics` `STxP7x`.
    Stxp7x,
    /// Andes Tech. compact code embedded RISC.
    Nds32,
    /// Cyan Technology `eCOG1X`.
    Ecog1x,
    /// Dallas Semi. MAXQ30 microcontroller.
    Maxq30,
    /// New Japan Radio (NJR) 16-bit DSP.
    Ximo16,
    /// M2000 Reconfigurable RISC.
    Manik,
    /// Cray NV2 vector architecture.
    CrayNv2,
    /// Renesas RX.
    Rx,
    /// Imagination Tech. META.
    MetaG,
    /// MCST Elbrus.
    McstElbrus,
    /// Cyan Technology `eCOG16`.
    Ecog16,
    /// National Semi. `CompactRISC` CR16.
    Cr16,
    /// Freescale Extended Time Processing Unit.
    Etpu,
    /// Infineon Tech. SLE9X.
    Sle9x,
    /// Intel L10M.
    L10m,
    /// Intel K10M.
    K10m,
    /// ARM AARCH64.
    Aarch64,
    /// Atmel 32-bit microprocessor.
    Avr32,
    /// `STMicroelectronics` STM8.
    Stm8,
    /// Tilera TILE64.
    Tile64,
    /// Tilera `TILEPro`.
    TilePro,
    /// Xilinx `MicroBlaze`.
    MicroBlaze,
    /// NVIDIA CUDA.
    Cuda,
    /// Tilera TILE-Gx.
    TileGx,
    /// `CloudShield`.
    CloudShield,
    /// KIPO-KAIST Core-A 1st gen.
    CoreA1st,
    /// KIPO-KAIST Core-A 2nd gen.
    CoreA2nd,
    /// Synopsys `ARCv2` ISA.
    ArcV2,
    /// Open8 RISC.
    Open8,
    /// Renesas RL78.
    Rl78,
    /// Broadcom `VideoCore` V.
    VideoCore5,
    /// Renesas 78KOR.
    R78kor,
    /// Freescale 56800EX DSC.
    F56800ex,
    /// Beyond BA1.
    Ba1,
    /// Beyond BA2.
    Ba2,
    /// XMOS `xCORE`.
    XCore,
    /// Microchip 8-bit PIC(r).
    MchpPic,
    /// Intel Graphics Technology.
    IntelGt,
    /// KM211 KM32.
    Km32,
    /// KM211 KMX32.
    Kmx32,
    /// KM211 KMX16.
    Emx16,
    /// KM211 KMX8.
    Emx8,
    /// KM211 KVARC.
    Kvarc,
    /// Paneve CDP.
    Cdp,
    /// Cognitive Smart Memory Processor.
    Coge,
    /// Bluechip `CoolEngine`.
    Cool,
    /// Nanoradio Optimized RISC.
    Norc,
    /// CSR Kalimba.
    CsrKalimba,
    /// Zilog Z80.
    Z80,
    /// Controls and Data Services `VISIUMcore`.
    Visium,
    /// FTDI Chip FT32.
    Ft32,
    /// Moxie processor.
    Moxie,
    /// AMD GPU.
    AmdGpu,
    /// RISC-V.
    RiscV,
    /// Linux BPF -- in-kernel virtual machine.
    Bpf,
    /// C-SKY.
    Csky,
    /// `LoongArch`.
    LoongArch,
    /// Digital Alpha (unofficial GNU value `0x9026`).
    Alpha,
    /// Catch-all for any not-yet-defined architectures.
    Other(u16),
}
// Must be implemented manually so aliases and Other match.
impl PartialEq for ElfMachine {
    fn eq(&self, other: &Self) -> bool {
        u16::from(*self) == u16::from(*other)
    }
}
impl From<ElfMachine> for u16 {
    #[expect(clippy::too_many_lines, reason = "Exhaustive ELF e_machine mapping")]
    fn from(value: ElfMachine) -> Self {
        match value {
            ElfMachine::None => 0,
            ElfMachine::M32 => 1,
            ElfMachine::Sparc => 2,
            ElfMachine::I386 => 3,
            ElfMachine::M68k => 4,
            ElfMachine::M88k => 5,
            ElfMachine::IaMcu => 6,
            ElfMachine::I860 => 7,
            ElfMachine::Mips => 8,
            ElfMachine::S370 => 9,
            ElfMachine::MipsRs3Le => 10,
            ElfMachine::Parisc => 15,
            ElfMachine::Vpp500 => 17,
            ElfMachine::Sparc32Plus => 18,
            ElfMachine::I960 => 19,
            ElfMachine::Ppc => 20,
            ElfMachine::Ppc64 => 21,
            ElfMachine::S390 => 22,
            ElfMachine::Spu => 23,
            ElfMachine::V800 => 36,
            ElfMachine::Fr20 => 37,
            ElfMachine::Rh32 => 38,
            ElfMachine::Rce => 39,
            ElfMachine::Arm => 40,
            ElfMachine::FakeAlpha => 41,
            ElfMachine::Sh => 42,
            ElfMachine::SparcV9 => 43,
            ElfMachine::Tricore => 44,
            ElfMachine::Arc => 45,
            ElfMachine::H8300 => 46,
            ElfMachine::H8300h => 47,
            ElfMachine::H8s => 48,
            ElfMachine::H8500 => 49,
            ElfMachine::Ia64 => 50,
            ElfMachine::MipsX => 51,
            ElfMachine::Coldfire => 52,
            ElfMachine::M68hc12 => 53,
            ElfMachine::Mma => 54,
            ElfMachine::Pcp => 55,
            ElfMachine::Ncpu => 56,
            ElfMachine::Ndr1 => 57,
            ElfMachine::Starcore => 58,
            ElfMachine::Me16 => 59,
            ElfMachine::St100 => 60,
            ElfMachine::Tinyj => 61,
            ElfMachine::X86_64 => 62,
            ElfMachine::Pdsp => 63,
            ElfMachine::Pdp10 => 64,
            ElfMachine::Pdp11 => 65,
            ElfMachine::Fx66 => 66,
            ElfMachine::St9Plus => 67,
            ElfMachine::St7 => 68,
            ElfMachine::M68hc16 => 69,
            ElfMachine::M68hc11 => 70,
            ElfMachine::M68hc08 => 71,
            ElfMachine::M68hc05 => 72,
            ElfMachine::Svx => 73,
            ElfMachine::St19 => 74,
            ElfMachine::Vax => 75,
            ElfMachine::Cris => 76,
            ElfMachine::Javelin => 77,
            ElfMachine::Firepath => 78,
            ElfMachine::Zsp => 79,
            ElfMachine::Mmix => 80,
            ElfMachine::Huany => 81,
            ElfMachine::Prism => 82,
            ElfMachine::Avr => 83,
            ElfMachine::Fr30 => 84,
            ElfMachine::D10v => 85,
            ElfMachine::D30v => 86,
            ElfMachine::V850 => 87,
            ElfMachine::M32r => 88,
            ElfMachine::Mn10300 => 89,
            ElfMachine::Mn10200 => 90,
            ElfMachine::Pj => 91,
            ElfMachine::OpenRisc => 92,
            ElfMachine::ArcCompact | ElfMachine::ArcA5 => 93,
            ElfMachine::Xtensa => 94,
            ElfMachine::VideoCore => 95,
            ElfMachine::TmmGpp => 96,
            ElfMachine::Ns32k => 97,
            ElfMachine::Tpc => 98,
            ElfMachine::Snp1k => 99,
            ElfMachine::St200 => 100,
            ElfMachine::Ip2k => 101,
            ElfMachine::Max => 102,
            ElfMachine::Cr => 103,
            ElfMachine::F2mc16 => 104,
            ElfMachine::Msp430 => 105,
            ElfMachine::Blackfin => 106,
            ElfMachine::SeC33 => 107,
            ElfMachine::Sep => 108,
            ElfMachine::Arca => 109,
            ElfMachine::Unicore => 110,
            ElfMachine::Excess => 111,
            ElfMachine::Dxp => 112,
            ElfMachine::AlteraNios2 => 113,
            ElfMachine::Crx => 114,
            ElfMachine::Xgate => 115,
            ElfMachine::C166 => 116,
            ElfMachine::M16c => 117,
            ElfMachine::Dspic30f => 118,
            ElfMachine::Ce => 119,
            ElfMachine::M32c => 120,
            ElfMachine::Tsk3000 => 131,
            ElfMachine::Rs08 => 132,
            ElfMachine::Sharc => 133,
            ElfMachine::Ecog2 => 134,
            ElfMachine::Score7 => 135,
            ElfMachine::Dsp24 => 136,
            ElfMachine::VideoCore3 => 137,
            ElfMachine::LatticeMico32 => 138,
            ElfMachine::SeC17 => 139,
            ElfMachine::TiC6000 => 140,
            ElfMachine::TiC2000 => 141,
            ElfMachine::TiC5500 => 142,
            ElfMachine::TiArp32 => 143,
            ElfMachine::TiPru => 144,
            ElfMachine::MmdspPlus => 160,
            ElfMachine::CypressM8c => 161,
            ElfMachine::R32c => 162,
            ElfMachine::TriMedia => 163,
            ElfMachine::Qdsp6 => 164,
            ElfMachine::I8051 => 165,
            ElfMachine::Stxp7x => 166,
            ElfMachine::Nds32 => 167,
            ElfMachine::Ecog1x => 168,
            ElfMachine::Maxq30 => 169,
            ElfMachine::Ximo16 => 170,
            ElfMachine::Manik => 171,
            ElfMachine::CrayNv2 => 172,
            ElfMachine::Rx => 173,
            ElfMachine::MetaG => 174,
            ElfMachine::McstElbrus => 175,
            ElfMachine::Ecog16 => 176,
            ElfMachine::Cr16 => 177,
            ElfMachine::Etpu => 178,
            ElfMachine::Sle9x => 179,
            ElfMachine::L10m => 180,
            ElfMachine::K10m => 181,
            ElfMachine::Aarch64 => 183,
            ElfMachine::Avr32 => 185,
            ElfMachine::Stm8 => 186,
            ElfMachine::Tile64 => 187,
            ElfMachine::TilePro => 188,
            ElfMachine::MicroBlaze => 189,
            ElfMachine::Cuda => 190,
            ElfMachine::TileGx => 191,
            ElfMachine::CloudShield => 192,
            ElfMachine::CoreA1st => 193,
            ElfMachine::CoreA2nd => 194,
            ElfMachine::ArcV2 => 195,
            ElfMachine::Open8 => 196,
            ElfMachine::Rl78 => 197,
            ElfMachine::VideoCore5 => 198,
            ElfMachine::R78kor => 199,
            ElfMachine::F56800ex => 200,
            ElfMachine::Ba1 => 201,
            ElfMachine::Ba2 => 202,
            ElfMachine::XCore => 203,
            ElfMachine::MchpPic => 204,
            ElfMachine::IntelGt => 205,
            ElfMachine::Km32 => 210,
            ElfMachine::Kmx32 => 211,
            ElfMachine::Emx16 => 212,
            ElfMachine::Emx8 => 213,
            ElfMachine::Kvarc => 214,
            ElfMachine::Cdp => 215,
            ElfMachine::Coge => 216,
            ElfMachine::Cool => 217,
            ElfMachine::Norc => 218,
            ElfMachine::CsrKalimba => 219,
            ElfMachine::Z80 => 220,
            ElfMachine::Visium => 221,
            ElfMachine::Ft32 => 222,
            ElfMachine::Moxie => 223,
            ElfMachine::AmdGpu => 224,
            ElfMachine::RiscV => 243,
            ElfMachine::Bpf => 247,
            ElfMachine::Csky => 252,
            ElfMachine::LoongArch => 258,
            ElfMachine::Alpha => 0x9026,
            ElfMachine::Other(val) => val,
        }
    }
}
impl From<u16> for ElfMachine {
    #[expect(clippy::too_many_lines, reason = "Exhaustive ELF e_machine mapping")]
    fn from(value: u16) -> Self {
        match value {
            0 => ElfMachine::None,
            1 => ElfMachine::M32,
            2 => ElfMachine::Sparc,
            3 => ElfMachine::I386,
            4 => ElfMachine::M68k,
            5 => ElfMachine::M88k,
            6 => ElfMachine::IaMcu,
            7 => ElfMachine::I860,
            8 => ElfMachine::Mips,
            9 => ElfMachine::S370,
            10 => ElfMachine::MipsRs3Le,
            15 => ElfMachine::Parisc,
            17 => ElfMachine::Vpp500,
            18 => ElfMachine::Sparc32Plus,
            19 => ElfMachine::I960,
            20 => ElfMachine::Ppc,
            21 => ElfMachine::Ppc64,
            22 => ElfMachine::S390,
            23 => ElfMachine::Spu,
            36 => ElfMachine::V800,
            37 => ElfMachine::Fr20,
            38 => ElfMachine::Rh32,
            39 => ElfMachine::Rce,
            40 => ElfMachine::Arm,
            41 => ElfMachine::FakeAlpha,
            42 => ElfMachine::Sh,
            43 => ElfMachine::SparcV9,
            44 => ElfMachine::Tricore,
            45 => ElfMachine::Arc,
            46 => ElfMachine::H8300,
            47 => ElfMachine::H8300h,
            48 => ElfMachine::H8s,
            49 => ElfMachine::H8500,
            50 => ElfMachine::Ia64,
            51 => ElfMachine::MipsX,
            52 => ElfMachine::Coldfire,
            53 => ElfMachine::M68hc12,
            54 => ElfMachine::Mma,
            55 => ElfMachine::Pcp,
            56 => ElfMachine::Ncpu,
            57 => ElfMachine::Ndr1,
            58 => ElfMachine::Starcore,
            59 => ElfMachine::Me16,
            60 => ElfMachine::St100,
            61 => ElfMachine::Tinyj,
            62 => ElfMachine::X86_64,
            63 => ElfMachine::Pdsp,
            64 => ElfMachine::Pdp10,
            65 => ElfMachine::Pdp11,
            66 => ElfMachine::Fx66,
            67 => ElfMachine::St9Plus,
            68 => ElfMachine::St7,
            69 => ElfMachine::M68hc16,
            70 => ElfMachine::M68hc11,
            71 => ElfMachine::M68hc08,
            72 => ElfMachine::M68hc05,
            73 => ElfMachine::Svx,
            74 => ElfMachine::St19,
            75 => ElfMachine::Vax,
            76 => ElfMachine::Cris,
            77 => ElfMachine::Javelin,
            78 => ElfMachine::Firepath,
            79 => ElfMachine::Zsp,
            80 => ElfMachine::Mmix,
            81 => ElfMachine::Huany,
            82 => ElfMachine::Prism,
            83 => ElfMachine::Avr,
            84 => ElfMachine::Fr30,
            85 => ElfMachine::D10v,
            86 => ElfMachine::D30v,
            87 => ElfMachine::V850,
            88 => ElfMachine::M32r,
            89 => ElfMachine::Mn10300,
            90 => ElfMachine::Mn10200,
            91 => ElfMachine::Pj,
            92 => ElfMachine::OpenRisc,
            93 => ElfMachine::ArcCompact,
            94 => ElfMachine::Xtensa,
            95 => ElfMachine::VideoCore,
            96 => ElfMachine::TmmGpp,
            97 => ElfMachine::Ns32k,
            98 => ElfMachine::Tpc,
            99 => ElfMachine::Snp1k,
            100 => ElfMachine::St200,
            101 => ElfMachine::Ip2k,
            102 => ElfMachine::Max,
            103 => ElfMachine::Cr,
            104 => ElfMachine::F2mc16,
            105 => ElfMachine::Msp430,
            106 => ElfMachine::Blackfin,
            107 => ElfMachine::SeC33,
            108 => ElfMachine::Sep,
            109 => ElfMachine::Arca,
            110 => ElfMachine::Unicore,
            111 => ElfMachine::Excess,
            112 => ElfMachine::Dxp,
            113 => ElfMachine::AlteraNios2,
            114 => ElfMachine::Crx,
            115 => ElfMachine::Xgate,
            116 => ElfMachine::C166,
            117 => ElfMachine::M16c,
            118 => ElfMachine::Dspic30f,
            119 => ElfMachine::Ce,
            120 => ElfMachine::M32c,
            131 => ElfMachine::Tsk3000,
            132 => ElfMachine::Rs08,
            133 => ElfMachine::Sharc,
            134 => ElfMachine::Ecog2,
            135 => ElfMachine::Score7,
            136 => ElfMachine::Dsp24,
            137 => ElfMachine::VideoCore3,
            138 => ElfMachine::LatticeMico32,
            139 => ElfMachine::SeC17,
            140 => ElfMachine::TiC6000,
            141 => ElfMachine::TiC2000,
            142 => ElfMachine::TiC5500,
            143 => ElfMachine::TiArp32,
            144 => ElfMachine::TiPru,
            160 => ElfMachine::MmdspPlus,
            161 => ElfMachine::CypressM8c,
            162 => ElfMachine::R32c,
            163 => ElfMachine::TriMedia,
            164 => ElfMachine::Qdsp6,
            165 => ElfMachine::I8051,
            166 => ElfMachine::Stxp7x,
            167 => ElfMachine::Nds32,
            168 => ElfMachine::Ecog1x,
            169 => ElfMachine::Maxq30,
            170 => ElfMachine::Ximo16,
            171 => ElfMachine::Manik,
            172 => ElfMachine::CrayNv2,
            173 => ElfMachine::Rx,
            174 => ElfMachine::MetaG,
            175 => ElfMachine::McstElbrus,
            176 => ElfMachine::Ecog16,
            177 => ElfMachine::Cr16,
            178 => ElfMachine::Etpu,
            179 => ElfMachine::Sle9x,
            180 => ElfMachine::L10m,
            181 => ElfMachine::K10m,
            183 => ElfMachine::Aarch64,
            185 => ElfMachine::Avr32,
            186 => ElfMachine::Stm8,
            187 => ElfMachine::Tile64,
            188 => ElfMachine::TilePro,
            189 => ElfMachine::MicroBlaze,
            190 => ElfMachine::Cuda,
            191 => ElfMachine::TileGx,
            192 => ElfMachine::CloudShield,
            193 => ElfMachine::CoreA1st,
            194 => ElfMachine::CoreA2nd,
            195 => ElfMachine::ArcV2,
            196 => ElfMachine::Open8,
            197 => ElfMachine::Rl78,
            198 => ElfMachine::VideoCore5,
            199 => ElfMachine::R78kor,
            200 => ElfMachine::F56800ex,
            201 => ElfMachine::Ba1,
            202 => ElfMachine::Ba2,
            203 => ElfMachine::XCore,
            204 => ElfMachine::MchpPic,
            205 => ElfMachine::IntelGt,
            210 => ElfMachine::Km32,
            211 => ElfMachine::Kmx32,
            212 => ElfMachine::Emx16,
            213 => ElfMachine::Emx8,
            214 => ElfMachine::Kvarc,
            215 => ElfMachine::Cdp,
            216 => ElfMachine::Coge,
            217 => ElfMachine::Cool,
            218 => ElfMachine::Norc,
            219 => ElfMachine::CsrKalimba,
            220 => ElfMachine::Z80,
            221 => ElfMachine::Visium,
            222 => ElfMachine::Ft32,
            223 => ElfMachine::Moxie,
            224 => ElfMachine::AmdGpu,
            243 => ElfMachine::RiscV,
            247 => ElfMachine::Bpf,
            252 => ElfMachine::Csky,
            258 => ElfMachine::LoongArch,
            0x9026 => ElfMachine::Alpha,
            val => ElfMachine::Other(val),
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
