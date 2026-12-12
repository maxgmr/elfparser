//! Contains the various data types which represent possible field values within
//! ELF64 headers.

use crate::{ELFDATA2LSB, ELFDATA2MSB, ElfDataConversionError};

/// Data encoding of the processor-specific data in a [`crate::Elf64Ehdr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ElfData {
    /// Two's complement, little-endian.
    LittleEndian,
    /// Two's complement, big-endian.
    BigEndian,
}
impl ElfData {
    /// Alias for [`Self::LittleEndian`].
    pub const ELFDATA2LSB: Self = Self::LittleEndian;
    /// Alias for [`Self::BigEndian`].
    pub const ELFDATA2MSB: Self = Self::BigEndian;

    /// Decodes two bytes as a `u16` based on this encoding.
    #[must_use]
    pub const fn decode_u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            ElfData::LittleEndian => u16::from_le_bytes(bytes),
            ElfData::BigEndian => u16::from_be_bytes(bytes),
        }
    }

    /// Decodes four bytes as a `u32` based on this encoding.
    #[must_use]
    pub const fn decode_u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            ElfData::LittleEndian => u32::from_le_bytes(bytes),
            ElfData::BigEndian => u32::from_be_bytes(bytes),
        }
    }

    /// Decodes eight bytes as a `u64` based on this encoding.
    #[must_use]
    pub const fn decode_u64(self, bytes: [u8; 8]) -> u64 {
        match self {
            ElfData::LittleEndian => u64::from_le_bytes(bytes),
            ElfData::BigEndian => u64::from_be_bytes(bytes),
        }
    }

    /// Converts this value into its raw `u8` value.
    #[must_use]
    pub const fn into_raw(self) -> u8 {
        match self {
            ElfData::LittleEndian => ELFDATA2LSB,
            ElfData::BigEndian => ELFDATA2MSB,
        }
    }

    /// Attempts to convert a raw `u8` into an [`ElfData`].
    ///
    /// # Errors
    ///
    /// This function returns an [`ElfDataConversionError`] if the `u8` is not a
    /// valid [`ElfData`] value (`ELFDATA2LSB` or `ELFDATA2MSB`).
    pub const fn try_from_raw(value: u8) -> Result<Self, ElfDataConversionError> {
        match value {
            ELFDATA2LSB => Ok(ElfData::LittleEndian),
            ELFDATA2MSB => Ok(ElfData::BigEndian),
            val => Err(ElfDataConversionError(val)),
        }
    }
}
impl From<ElfData> for u8 {
    fn from(value: ElfData) -> Self {
        value.into_raw()
    }
}
impl TryFrom<u8> for ElfData {
    type Error = ElfDataConversionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_raw(value)
    }
}

/// The operating system and ABI to which the object is targeted.
///
/// Variants may be added in future specifications of the ELF64 format.
///
/// Conversion to and from `u8` is lossless, unless `Other(n)`, where `n`
/// corresponds to a valid variant, is converted to `u8` and back again.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ElfOsAbi {
    /// UNIX System V ABI.
    None,
    /// HP-UX.
    HpUx,
    /// NetBSD.
    NetBsd,
    /// Object uses GNU ELF extensions.
    Gnu,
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
impl ElfOsAbi {
    /// Alias for UNIX System V ABI ([`Self::None`]).
    pub const SYSV: Self = Self::None;
    /// Compatibility alias for GNU ([`Self::Gnu`]).
    pub const LINUX: Self = Self::Gnu;

    /// Converts this value into its raw `u8` value.
    ///
    /// Conversion is lossless for all values, but if an [`ElfOsAbi::Other`]'s
    /// numeric value corresponds to a named variant, it will be converted to
    /// that named variant when calling [`ElfOsAbi::from_raw`].
    #[must_use]
    pub const fn into_raw(self) -> u8 {
        match self {
            ElfOsAbi::None => 0,
            ElfOsAbi::HpUx => 1,
            ElfOsAbi::NetBsd => 2,
            ElfOsAbi::Gnu => 3,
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

    /// Converts a raw `u8` into an [`ElfOsAbi`].
    #[must_use]
    pub const fn from_raw(value: u8) -> Self {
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
impl From<ElfOsAbi> for u8 {
    fn from(value: ElfOsAbi) -> Self {
        value.into_raw()
    }
}
impl From<u8> for ElfOsAbi {
    fn from(value: u8) -> Self {
        Self::from_raw(value)
    }
}

/// The object file type.
///
/// Variants may be added in future specifications of the ELF64 format.
///
/// Conversion to and from `u16` is lossless, unless `Other(n)`, where `n`
/// corresponds to a valid variant, is converted to `u16` and back again.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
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
impl ElfType {
    /// Converts this value into its raw `u16` value.
    ///
    /// Conversion is lossless for all values, but if an [`ElfType::Other`]'s
    /// numeric value corresponds to a named variant, it will be converted to
    /// that named variant when calling [`ElfType::from_raw`].
    #[must_use]
    pub const fn into_raw(self) -> u16 {
        match self {
            ElfType::None => 0,
            ElfType::Rel => 1,
            ElfType::Exec => 2,
            ElfType::Dyn => 3,
            ElfType::Core => 4,
            ElfType::Other(val) => val,
        }
    }

    /// Converts a raw `u16` into an [`ElfType`].
    #[must_use]
    pub const fn from_raw(value: u16) -> Self {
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
impl From<ElfType> for u16 {
    fn from(value: ElfType) -> Self {
        value.into_raw()
    }
}
impl From<u16> for ElfType {
    fn from(value: u16) -> Self {
        Self::from_raw(value)
    }
}

/// The required architecture for an individual file.
///
/// Variants may be added in future specifications of the ELF64 format.
///
/// Conversion to and from `u16` is lossless, unless `Other(n)`, where `n`
/// corresponds to a valid variant, is converted to `u16` and back again.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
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
impl ElfMachine {
    /// Old spelling/synonym alias for [`Self::ArcCompact`].
    pub const ARC_A5: Self = Self::ArcCompact;

    /// Converts this value into its raw `u16` value.
    ///
    /// Conversion is lossless for all values, but if an [`ElfMachine::Other`]'s
    /// numeric value corresponds to a named variant, it will be converted to
    /// that named variant when calling [`ElfMachine::from_raw`].
    #[must_use]
    #[expect(clippy::too_many_lines, reason = "Exhaustive ELF e_machine mapping")]
    pub const fn into_raw(self) -> u16 {
        match self {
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
            ElfMachine::ArcCompact => 93,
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

    /// Converts a raw `u16` into an [`ElfMachine`].
    #[must_use]
    #[expect(clippy::too_many_lines, reason = "Exhaustive ELF e_machine mapping")]
    pub const fn from_raw(value: u16) -> Self {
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
impl From<ElfMachine> for u16 {
    fn from(value: ElfMachine) -> Self {
        value.into_raw()
    }
}
impl From<u16> for ElfMachine {
    fn from(value: u16) -> Self {
        Self::from_raw(value)
    }
}
