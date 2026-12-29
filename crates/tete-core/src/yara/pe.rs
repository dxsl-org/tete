//! Minimal PE parser backing the YARA-lite `pe` module subset.
//!
//! Reads only what the rules ask for (headers, sections, import / export directories) through
//! positioned reads, with hard caps on every table so a hostile file cannot make it slow.

use std::collections::HashSet;

use super::ordinals;
use super::Source;

const MAX_SECTIONS: usize = 96;
const MAX_DLLS: usize = 512;
const MAX_FUNCTIONS: usize = 16_384;
const MAX_EXPORT_NAMES: usize = 16_384;
const MAX_NAME: usize = 512;

#[derive(Debug, Clone)]
pub(super) struct Section {
    pub name: Vec<u8>,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone)]
pub(super) struct ImportFn {
    pub name: Option<Vec<u8>>,
    pub ordinal: Option<u16>,
}

#[derive(Debug, Clone)]
pub(super) struct ImportDll {
    pub name: Vec<u8>,
    pub functions: Vec<ImportFn>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct PeInfo {
    pub is_64: bool,
    pub machine: u16,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub timestamp: u32,
    pub subsystem: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub sections: Vec<Section>,
    pub number_of_exports: u32,
    pub export_names: Vec<Vec<u8>>,
    pub exported_ordinals: HashSet<u32>,
    pub imports: Vec<ImportDll>,
    /// Size of the security (Authenticode) data directory; 0 means no signature at all.
    pub security_size: u32,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn read(src: &dyn Source, off: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = src.read_at(off, &mut buf);
    buf.truncate(n);
    Some(buf)
}

fn read_exact(src: &dyn Source, off: u64, len: usize) -> Option<Vec<u8>> {
    read(src, off, len).filter(|b| b.len() == len)
}

fn read_cstr(src: &dyn Source, off: u64) -> Option<Vec<u8>> {
    let mut buf = read(src, off, MAX_NAME)?;
    let end = buf.iter().position(|&b| b == 0)?;
    buf.truncate(end);
    Some(buf)
}

impl PeInfo {
    /// Parse the PE headers of `src`; `None` when it is not a PE file.
    pub fn parse(src: &dyn Source) -> Option<Self> {
        let dos = read_exact(src, 0, 0x40)?;
        if &dos[..2] != b"MZ" {
            return None;
        }
        let nt = u64::from(u32_at(&dos, 0x3C)?);
        let hdr = read(src, nt, 24 + 240)?;
        if hdr.get(..4)? != b"PE\0\0" {
            return None;
        }
        let machine = u16_at(&hdr, 4)?;
        let nsec = usize::from(u16_at(&hdr, 6)?).min(MAX_SECTIONS);
        let timestamp = u32_at(&hdr, 8)?;
        let opt_size = usize::from(u16_at(&hdr, 20)?);
        let characteristics = u16_at(&hdr, 22)?;
        let opt_end = (24 + opt_size).min(hdr.len());
        let opt = &hdr[24..opt_end];
        let magic = u16_at(opt, 0)?;
        let is_64 = match magic {
            0x10B => false,
            0x20B => true,
            _ => return None,
        };
        let entry_point_rva = u32_at(opt, 16)?;
        let image_base = if is_64 {
            u64_at(opt, 24)?
        } else {
            u64::from(u32_at(opt, 28)?)
        };
        let size_of_image = u32_at(opt, 56)?;
        let subsystem = u16_at(opt, 68)?;
        let dll_characteristics = u16_at(opt, 70)?;
        let (ndir_off, dirs_off) = if is_64 { (108, 112) } else { (92, 96) };
        let ndirs = u32_at(opt, ndir_off).unwrap_or(0).min(16) as usize;
        let dir = |i: usize| -> (u32, u32) {
            if i >= ndirs {
                return (0, 0);
            }
            (
                u32_at(opt, dirs_off + i * 8).unwrap_or(0),
                u32_at(opt, dirs_off + i * 8 + 4).unwrap_or(0),
            )
        };

        let sec_off = nt + 24 + opt_size as u64;
        let raw = read(src, sec_off, nsec * 40)?;
        let sections = raw
            .as_chunks::<40>()
            .0
            .iter()
            .map(|s| {
                let name_end = s[..8].iter().position(|&b| b == 0).unwrap_or(8);
                Section {
                    name: s[..name_end].to_vec(),
                    virtual_size: u32_at(s, 8).unwrap_or(0),
                    virtual_address: u32_at(s, 12).unwrap_or(0),
                    raw_size: u32_at(s, 16).unwrap_or(0),
                    raw_offset: u32_at(s, 20).unwrap_or(0),
                    characteristics: u32_at(s, 36).unwrap_or(0),
                }
            })
            .collect();

        let mut pe = PeInfo {
            is_64,
            machine,
            characteristics,
            dll_characteristics,
            timestamp,
            subsystem,
            entry_point_rva,
            image_base,
            size_of_image,
            sections,
            security_size: dir(4).1,
            ..Default::default()
        };
        pe.parse_exports(src, dir(0));
        pe.parse_imports(src, dir(1));
        Some(pe)
    }

    /// File offset of an RVA, if it falls inside a section (or the headers).
    pub fn rva_to_offset(&self, rva: u32) -> Option<u64> {
        for s in &self.sections {
            let size = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva - s.virtual_address < size {
                let delta = rva - s.virtual_address;
                if delta >= s.raw_size {
                    return None;
                }
                return Some(u64::from(s.raw_offset) + u64::from(delta));
            }
        }
        let first = self
            .sections
            .iter()
            .map(|s| s.raw_offset)
            .filter(|&o| o > 0)
            .min();
        match first {
            Some(f) if rva < f => Some(u64::from(rva)),
            None => Some(u64::from(rva)),
            _ => None,
        }
    }

    pub fn entry_point_offset(&self) -> Option<u64> {
        self.rva_to_offset(self.entry_point_rva)
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & 0x2000 != 0
    }

    fn parse_exports(&mut self, src: &dyn Source, (rva, size): (u32, u32)) {
        if rva == 0 || size == 0 {
            return;
        }
        let Some(off) = self.rva_to_offset(rva) else {
            return;
        };
        let Some(d) = read_exact(src, off, 40) else {
            return;
        };
        let export_base = u32_at(&d, 16).unwrap_or(1);
        let num_funcs = u32_at(&d, 20).unwrap_or(0);
        self.number_of_exports = num_funcs;
        let funcs_rva = u32_at(&d, 28).unwrap_or(0);
        if let Some(funcs_off) = self.rva_to_offset(funcs_rva) {
            let fn_count = (num_funcs as usize).min(MAX_FUNCTIONS);
            if let Some(ftable) = read(src, funcs_off, fn_count * 4) {
                for (idx, c) in ftable.as_chunks::<4>().0.iter().enumerate() {
                    if u32::from_le_bytes(*c) != 0 {
                        self.exported_ordinals
                            .insert(export_base.wrapping_add(idx as u32));
                    }
                }
            }
        }
        let count = u32_at(&d, 24).unwrap_or(0) as usize;
        let names_rva = u32_at(&d, 32).unwrap_or(0);
        let Some(names_off) = self.rva_to_offset(names_rva) else {
            return;
        };
        let count = count.min(MAX_EXPORT_NAMES);
        let Some(table) = read(src, names_off, count * 4) else {
            return;
        };
        for c in table.as_chunks::<4>().0 {
            let name_rva = u32::from_le_bytes(*c);
            if let Some(name) = self.rva_to_offset(name_rva).and_then(|o| read_cstr(src, o)) {
                self.export_names.push(name);
            }
        }
    }

    fn parse_imports(&mut self, src: &dyn Source, (rva, _size): (u32, u32)) {
        if rva == 0 {
            return;
        }
        let Some(mut off) = self.rva_to_offset(rva) else {
            return;
        };
        let mut total_fns = 0usize;
        for _ in 0..MAX_DLLS {
            let Some(d) = read_exact(src, off, 20) else {
                return;
            };
            off += 20;
            if d.iter().all(|&b| b == 0) {
                return;
            }
            let oft = u32_at(&d, 0).unwrap_or(0);
            let name_rva = u32_at(&d, 12).unwrap_or(0);
            let ft = u32_at(&d, 16).unwrap_or(0);
            let Some(name) = self.rva_to_offset(name_rva).and_then(|o| read_cstr(src, o)) else {
                continue;
            };
            let thunk_rva = if oft != 0 { oft } else { ft };
            let mut functions = Vec::new();
            if let Some(mut toff) = self.rva_to_offset(thunk_rva) {
                let width = if self.is_64 { 8 } else { 4 };
                while total_fns < MAX_FUNCTIONS {
                    let Some(t) = read_exact(src, toff, width) else {
                        break;
                    };
                    toff += width as u64;
                    let v = if self.is_64 {
                        u64_at(&t, 0).unwrap_or(0)
                    } else {
                        u64::from(u32_at(&t, 0).unwrap_or(0))
                    };
                    if v == 0 {
                        break;
                    }
                    total_fns += 1;
                    let ordinal_flag = if self.is_64 { 1u64 << 63 } else { 1u64 << 31 };
                    if v & ordinal_flag != 0 {
                        functions.push(ImportFn {
                            name: None,
                            ordinal: Some((v & 0xFFFF) as u16),
                        });
                    } else {
                        let name = self
                            .rva_to_offset((v & 0x7FFF_FFFF) as u32)
                            .and_then(|o| read_cstr(src, o + 2));
                        functions.push(ImportFn {
                            name,
                            ordinal: None,
                        });
                    }
                }
            }
            self.imports.push(ImportDll { name, functions });
        }
    }

    pub fn number_of_imported_functions(&self) -> usize {
        self.imports.iter().map(|d| d.functions.len()).sum()
    }

    pub fn imports_dll(&self, dll: &[u8]) -> bool {
        self.imports
            .iter()
            .any(|d| d.name.eq_ignore_ascii_case(dll))
    }

    pub fn imports_fn(&self, dll: &[u8], func: &[u8]) -> bool {
        self.imports.iter().any(|d| {
            d.name.eq_ignore_ascii_case(dll)
                && d.functions.iter().any(|f| {
                    f.name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(func))
                })
        })
    }

    pub fn imports_ordinal(&self, dll: &[u8], ordinal: i64) -> bool {
        self.imports.iter().any(|d| {
            d.name.eq_ignore_ascii_case(dll)
                && d.functions
                    .iter()
                    .any(|f| f.ordinal.map(i64::from) == Some(ordinal))
        })
    }

    pub fn exports(&self, name: &[u8]) -> bool {
        self.export_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
    }

    pub fn exports_ordinal(&self, ordinal: i64) -> bool {
        u32::try_from(ordinal).is_ok_and(|o| self.exported_ordinals.contains(&o))
    }

    pub fn section_index(&self, name: &[u8]) -> Option<usize> {
        self.sections.iter().position(|s| s.name == name)
    }

    /// Import hash compatible with YARA / pefile: md5 of `dll.func` pairs, lower-cased, with
    /// `.dll` / `.ocx` / `.sys` stripped and well-known ordinals resolved to names.
    pub fn imphash(&self) -> Option<String> {
        use md5::{Digest, Md5};
        if self.imports.is_empty() {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        for d in &self.imports {
            let lib = String::from_utf8_lossy(&d.name).to_ascii_lowercase();
            let lib = match lib.rsplit_once('.') {
                Some((stem, "dll" | "ocx" | "sys")) => stem.to_string(),
                _ => lib,
            };
            for f in &d.functions {
                let func = match (&f.name, f.ordinal) {
                    (Some(n), _) => String::from_utf8_lossy(n).to_ascii_lowercase(),
                    (None, Some(o)) => ordinals::lookup(&lib, o)
                        .map(str::to_ascii_lowercase)
                        .unwrap_or_else(|| format!("ord{o}")),
                    (None, None) => continue,
                };
                parts.push(format!("{lib}.{func}"));
            }
        }
        let digest = Md5::digest(parts.join(",").as_bytes());
        Some(digest.iter().map(|b| format!("{b:02x}")).collect())
    }
}
