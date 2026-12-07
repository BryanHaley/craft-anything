//! An executable image: the parsed container plus its bytes, with address-level reads and
//! instruction decoding.

use crate::DisasmError;
use crate::decode::{Insn, Mode, decode};
use craft_anything_formats::{Arch, Binary, Format, SymbolKind};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct Image {
    pub bin: Binary,
    pub data: Arc<[u8]>,
    /// Decoding mode; `None` when the architecture isn't supported by the built-in decoder.
    pub mode: Option<Mode>,
    /// A classic Mac application's jump table: a `jsr d16(a5)` displacement and the routine it
    /// reaches (from the loader's `a5_jump_table`).
    pub a5_calls: Arc<std::collections::BTreeMap<i64, u64>>,
}

/// Whether most of `bin`'s defined function symbols in code are Thumb (`addr & 1 == 1`); `None`
/// when it has none.
fn majority_thumb(bin: &Binary) -> Option<bool> {
    let (mut thumb, mut arm) = (0usize, 0usize);
    for s in bin.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Function && s.addr != 0 && bin.is_exec(s.addr & !1)) {
        if s.addr & 1 == 1 {
            thumb += 1;
        } else {
            arm += 1;
        }
    }
    (thumb + arm > 0).then_some(thumb > arm)
}

/// Select the built-in decoding mode for `bin`. Entryless ARM images (such as `.so` shared
/// libraries) inspect distinct executable function symbols, exports, and function starts so Thumb
/// libraries (`addr & 1 == 1`) are not decoded as 32-bit A32 code.
pub fn mode_for(bin: &Binary) -> Option<Mode> {
    match bin.arch {
        Arch::X86_16 => Some(Mode::X16),
        Arch::X86 => Some(Mode::X32),
        Arch::X86_64 => Some(Mode::X64),
        Arch::Aarch64 => Some(Mode::A64),
        Arch::Arm => match bin.entry {
            Some(e) if e & 1 == 1 => Some(Mode::T32),
            // An ARM entry (a Game Boy Advance cartridge's start-up code) in a program whose named
            // functions are mostly Thumb: the program is Thumb.
            Some(_) if majority_thumb(bin) != Some(true) => Some(Mode::A32),
            _ => {
                let mut seen = BTreeMap::new();
                let mut count = |addr: u64| {
                    let clean = addr & !1;
                    if addr != 0 && bin.is_exec(clean) {
                        if addr & 1 == 1 {
                            seen.insert(clean, true);
                        } else if addr & 3 == 0 {
                            seen.entry(clean).or_insert(false);
                        }
                    }
                };
                for s in &bin.symbols {
                    if s.defined && s.kind == SymbolKind::Function {
                        count(s.addr);
                    }
                }
                for e in &bin.exports {
                    count(e.addr);
                }
                for &f in &bin.function_starts {
                    count(f);
                }
                let thumb = seen.values().filter(|&&is_thumb| is_thumb).count();
                let arm = seen.len().saturating_sub(thumb);
                Some(if thumb > arm { Mode::T32 } else { Mode::A32 })
            }
        },
        Arch::RiscV32 => Some(Mode::Rv32),
        Arch::RiscV64 => Some(Mode::Rv64),
        Arch::M68k => Some(Mode::M68k),
        Arch::Mips => Some(Mode::Mips32),
        Arch::MipsEl => Some(Mode::Mips32El),
        Arch::Mips64 => Some(Mode::Mips64),
        Arch::Mips64El => Some(Mode::Mips64El),
        Arch::PowerPc => Some(Mode::Ppc32),
        Arch::PowerPc64 => Some(Mode::Ppc64),
        Arch::PowerPc64El => Some(Mode::Ppc64El),
        Arch::Other => None,
    }
}

impl Image {
    /// Parse any supported container.
    /// A classic Mac application's compressed resources are expanded first, so its code reads
    /// as code; the image then holds the expanded fork, and its file offsets are into that.
    pub fn parse(data: Arc<[u8]>) -> Result<Image, DisasmError> {
        let (data, expanded) = match craft_anything_formats::m68k_load::expanded_fork(&data) {
            Some(x) => (Arc::from(x.fork), Some(x.expanded)),
            None => (data, None),
        };
        let mut bin = craft_anything_formats::parse_binary(&data).map_err(DisasmError::Format)?;
        if let Some(n) = expanded {
            bin.info.insert(
                "expanded".into(),
                format!("{n} compressed resource(s) were expanded before reading; file offsets are in the expanded fork, not the original file"),
            );
        }
        Ok(Image::from_binary(data, bin))
    }

    pub fn from_binary(data: Arc<[u8]>, bin: Binary) -> Image {
        let mode = mode_for(&bin);
        let a5_calls = bin
            .details
            .get("a5_jump_table")
            .and_then(serde_json::Value::as_array)
            .map_or_else(Default::default, |entries| entries.iter().filter_map(|e| Some((e.get(0)?.as_i64()?, e.get(1)?.as_u64()?))).collect());
        Image { bin, data, mode, a5_calls: Arc::new(a5_calls) }
    }

    /// A DOS .COM program (16-bit, loaded at 0x100).
    pub fn dos_com(data: Arc<[u8]>) -> Result<Image, DisasmError> {
        let bin = craft_anything_formats::dos::com_binary(&data).map_err(DisasmError::Format)?;
        Ok(Image::from_binary(data, bin))
    }

    /// Raw machine code for `arch`, loaded at `base`.
    pub fn raw(data: Arc<[u8]>, arch: Arch, base: u64) -> Image {
        let bin = Binary::raw(arch, base, data.len() as u64, 0);
        Image::from_binary(data, bin)
    }

    /// Raw machine code decoded as `mode` (Thumb, say, where the processor alone would pick ARM),
    /// loaded at `base`.
    pub fn raw_as(data: Arc<[u8]>, mode: Mode, base: u64) -> Image {
        let arch = match mode {
            Mode::X16 => Arch::X86_16,
            Mode::X32 => Arch::X86,
            Mode::X64 => Arch::X86_64,
            Mode::A32 | Mode::T32 => Arch::Arm,
            Mode::A64 => Arch::Aarch64,
            Mode::Rv32 => Arch::RiscV32,
            Mode::Rv64 => Arch::RiscV64,
            Mode::M68k => Arch::M68k,
            Mode::Mips32 => Arch::Mips,
            Mode::Mips32El => Arch::MipsEl,
            Mode::Mips64 => Arch::Mips64,
            Mode::Mips64El => Arch::Mips64El,
            Mode::Ppc32 => Arch::PowerPc,
            Mode::Ppc64 => Arch::PowerPc64,
            Mode::Ppc64El => Arch::PowerPc64El,
        };
        let mut img = Image::raw(data, arch, base);
        img.mode = Some(mode);
        img
    }

    pub fn format(&self) -> Format {
        self.bin.format
    }

    /// File-backed bytes at `va` (never crossing the end of the section).
    pub fn read(&self, va: u64, len: usize) -> Option<&[u8]> {
        self.bin.read(&self.data, va, len)
    }

    pub fn is_exec(&self, va: u64) -> bool {
        self.bin.is_exec(va)
    }

    pub fn is_mapped(&self, va: u64) -> bool {
        self.bin.is_mapped(va)
    }

    /// Decode the instruction at `va`.
    pub fn decode(&self, va: u64, fmt: bool) -> Option<Insn> {
        let mode = self.mode?;
        let bytes = self.read(va, mode.max_insn_len())?;
        let mut i = decode(mode, bytes, va, fmt)?;
        // A Mac application calls between segments through its jump table, `jsr d16(a5)`.
        if !self.a5_calls.is_empty()
            && matches!(i.flow, crate::decode::Flow::IndirectCall { .. } | crate::decode::Flow::IndirectJump { .. })
            && let Some(crate::decode::Op::Mem(m)) = i.ops.iter().find(|o| matches!(o, crate::decode::Op::Mem(_)))
            && m.base.as_deref() == Some("a5")
            && m.index.is_none()
            && let Some(&target) = self.a5_calls.get(&m.disp)
        {
            i.flow = if matches!(i.flow, crate::decode::Flow::IndirectCall { .. }) {
                crate::decode::Flow::Call { target }
            } else {
                crate::decode::Flow::Jump { target }
            };
        }
        Some(i)
    }

    pub fn pointer_size(&self) -> u64 {
        if self.bin.bits == 64 {
            8
        } else if self.bin.bits == 16 {
            2
        } else {
            4
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_formats::Symbol;

    fn arm(entry: u64, symbols: &[u64]) -> Binary {
        let mut b = Binary::raw(Arch::Arm, 0x1000, 0x100, 0);
        b.entry = Some(entry);
        b.symbols = symbols
            .iter()
            .map(|&addr| Symbol {
                name: format!("f{addr:x}"),
                demangled: None,
                addr,
                size: 4,
                kind: SymbolKind::Function,
                global: true,
                weak: false,
                defined: true,
                dynamic: false,
            })
            .collect();
        b
    }

    #[test]
    fn an_arm_entry_in_a_mostly_thumb_program_decodes_as_thumb() {
        // A Game Boy Advance cartridge starts in ARM, but nearly all its functions are Thumb.
        assert_eq!(mode_for(&arm(0x1000, &[0x1011, 0x1021, 0x1031, 0x1040])), Some(Mode::T32));
        assert_eq!(mode_for(&arm(0x1000, &[0x1011, 0x1020, 0x1030])), Some(Mode::A32));
        assert_eq!(mode_for(&arm(0x1000, &[])), Some(Mode::A32));
    }
}
