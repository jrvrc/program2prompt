use anyhow::{bail, Context, Result};

/// Hard upper bound on the size of an ELF file we will parse in memory.
pub const MAX_ELF_BYTES: usize = 256 * 1024 * 1024;
/// Hard cap for a single recovered NUL-terminated string.
pub const MAX_RECOVERED_STRING_BYTES: usize = 8 * 1024;
/// Hard caps for bounded `struct option[]` table parsing.
pub const MAX_OPTION_TABLE_ENTRIES: usize = 64;
pub const MAX_OPTION_TABLES: usize = 32;
pub const MAX_OPTION_NAME_BYTES: usize = 64;
pub const MAX_OPTION_SECTION_BYTES: usize = 8 * 1024 * 1024;

const ELF_HEADER_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_SHDR_SIZE: usize = 64;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;
const SHT_NOBITS: u32 = 8;
const SHF_ALLOC: u64 = 0x2;
const SHF_WRITE: u64 = 0x1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfSegment {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl ElfSegment {
    pub fn read_only(&self) -> bool {
        self.readable && !self.writable
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfSection {
    pub name: String,
    pub section_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
}

impl ElfSection {
    pub fn alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }

    pub fn writable(&self) -> bool {
        self.flags & SHF_WRITE != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfOptionEntry {
    pub name: String,
    pub name_ptr: u64,
    pub has_arg: u32,
    pub flag_ptr: Option<u64>,
    pub val: u32,
    pub entry_addr: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfOptionTable {
    pub section: String,
    pub vaddr: u64,
    pub entries: Vec<ElfOptionEntry>,
    pub end_vaddr: u64,
}

#[derive(Clone, Debug)]
pub struct ElfImage {
    bytes: Vec<u8>,
    segments: Vec<ElfSegment>,
    sections: Vec<ElfSection>,
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = checked_slice(bytes, offset, 2)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = checked_slice(bytes, offset, 4)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let slice = checked_slice(bytes, offset, 8)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Ok(u64::from_le_bytes(raw))
}

fn checked_slice(bytes: &[u8], offset: usize, size: usize) -> Result<&[u8]> {
    let end = offset.checked_add(size).context("ELF offset overflow")?;
    if end > bytes.len() {
        bail!(
            "ELF range [0x{offset:x}, 0x{end:x}) exceeds file size 0x{:x}",
            bytes.len()
        );
    }
    Ok(&bytes[offset..end])
}

fn to_usize(value: u64, label: &str) -> Result<usize> {
    usize::try_from(value).with_context(|| format!("ELF {label} does not fit in usize"))
}

fn table_range(
    file_len: usize,
    table_offset: u64,
    entry_size: u64,
    entry_count: u64,
    minimum_entry_size: usize,
    label: &str,
) -> Result<(usize, usize)> {
    if entry_count == 0 {
        return Ok((0, 0));
    }
    if entry_size < minimum_entry_size as u64 {
        bail!("ELF {label} entry size {entry_size} is smaller than {minimum_entry_size}");
    }
    let offset = to_usize(table_offset, label)?;
    let total = entry_size
        .checked_mul(entry_count)
        .context("ELF table size overflow")?;
    let total = to_usize(total, label)?;
    let end = offset
        .checked_add(total)
        .context("ELF table range overflow")?;
    if end > file_len {
        bail!("ELF {label} table [0x{offset:x}, 0x{end:x}) exceeds file size 0x{file_len:x}");
    }
    Ok((offset, to_usize(entry_size, label)?))
}

impl ElfImage {
    pub fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() > MAX_ELF_BYTES {
            bail!(
                "ELF file is too large ({} bytes; maximum is {} bytes)",
                bytes.len(),
                MAX_ELF_BYTES
            );
        }
        if bytes.len() < ELF_HEADER_SIZE {
            bail!("ELF file is shorter than the 64-byte ELF64 header");
        }
        if &bytes[0..4] != b"\x7fELF" {
            bail!("missing ELF magic");
        }
        if bytes[4] != 2 {
            bail!(
                "unsupported ELF class {} (only ELF64 is supported)",
                bytes[4]
            );
        }
        if bytes[5] != 1 {
            bail!(
                "unsupported ELF data encoding {} (only little-endian is supported)",
                bytes[5]
            );
        }
        let phoff = read_u64(&bytes, 32)?;
        let shoff = read_u64(&bytes, 40)?;
        let phentsize = u64::from(read_u16(&bytes, 54)?);
        let phnum = u64::from(read_u16(&bytes, 56)?);
        let shentsize = u64::from(read_u16(&bytes, 58)?);
        let shnum = u64::from(read_u16(&bytes, 60)?);
        let shstrndx = u64::from(read_u16(&bytes, 62)?);

        let mut segments = Vec::new();
        let (ph_start, ph_stride) = table_range(
            bytes.len(),
            phoff,
            phentsize,
            phnum,
            ELF64_PHDR_SIZE,
            "program header",
        )?;
        for index in 0..phnum as usize {
            let base = ph_start + index * ph_stride;
            let p_type = read_u32(&bytes, base)?;
            let p_flags = read_u32(&bytes, base + 4)?;
            let p_offset = read_u64(&bytes, base + 8)?;
            let p_vaddr = read_u64(&bytes, base + 16)?;
            let p_filesz = read_u64(&bytes, base + 32)?;
            let p_memsz = read_u64(&bytes, base + 40)?;
            if p_type != PT_LOAD {
                continue;
            }
            let file_end = p_offset
                .checked_add(p_filesz)
                .context("ELF LOAD segment file range overflow")?;
            if file_end > bytes.len() as u64 {
                bail!(
                    "ELF LOAD segment [{:#x}, {:#x}) exceeds file size {:#x}",
                    p_offset,
                    file_end,
                    bytes.len()
                );
            }
            p_vaddr
                .checked_add(p_memsz)
                .context("ELF LOAD segment virtual range overflow")?;
            segments.push(ElfSegment {
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
                memsz: p_memsz,
                readable: p_flags & PF_R != 0,
                writable: p_flags & PF_W != 0,
                executable: p_flags & PF_X != 0,
            });
        }
        segments.sort_by_key(|segment| (segment.vaddr, segment.offset, segment.filesz));

        let mut sections = Vec::new();
        let (sh_start, sh_stride) = table_range(
            bytes.len(),
            shoff,
            shentsize,
            shnum,
            ELF64_SHDR_SIZE,
            "section header",
        )?;
        let mut raw_sections = Vec::new();
        for index in 0..shnum as usize {
            let base = sh_start + index * sh_stride;
            let sh_name = read_u32(&bytes, base)?;
            let sh_type = read_u32(&bytes, base + 4)?;
            let sh_flags = read_u64(&bytes, base + 8)?;
            let sh_addr = read_u64(&bytes, base + 16)?;
            let sh_offset = read_u64(&bytes, base + 24)?;
            let sh_size = read_u64(&bytes, base + 32)?;
            if sh_type != SHT_NOBITS {
                let end = sh_offset
                    .checked_add(sh_size)
                    .context("ELF section range overflow")?;
                if end > bytes.len() as u64 {
                    bail!(
                        "ELF section [{:#x}, {:#x}) exceeds file size {:#x}",
                        sh_offset,
                        end,
                        bytes.len()
                    );
                }
            }
            raw_sections.push((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size));
        }
        if !raw_sections.is_empty() {
            let strtab = if shstrndx < raw_sections.len() as u64 {
                Some(raw_sections[shstrndx as usize])
            } else {
                None
            };
            for (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size) in raw_sections {
                let name = match strtab {
                    Some((_, str_type, _, _, str_offset, str_size)) if str_type != SHT_NOBITS => {
                        read_section_name(&bytes, str_offset, str_size, sh_name)?
                    }
                    _ => String::new(),
                };
                sections.push(ElfSection {
                    name,
                    section_type: sh_type,
                    flags: sh_flags,
                    addr: sh_addr,
                    offset: sh_offset,
                    size: sh_size,
                });
            }
        }
        sections.sort_by_key(|section| {
            (
                section.offset,
                section.size,
                section.name.clone(),
                section.section_type,
            )
        });

        Ok(Self {
            bytes,
            segments,
            sections,
        })
    }

    pub fn read_c_string(&self, vaddr: u64, max_len: usize) -> Option<(String, bool)> {
        if max_len == 0 {
            return None;
        }
        let segment = self
            .segments
            .iter()
            .filter(|segment| segment.read_only() && segment.filesz > 0)
            .find(|segment| {
                vaddr >= segment.vaddr && vaddr < segment.vaddr.saturating_add(segment.filesz)
            })?;
        let delta = vaddr - segment.vaddr;
        let remaining = segment.filesz - delta;
        let start = segment.offset.checked_add(delta)?;
        let start = usize::try_from(start).ok()?;
        let available = usize::try_from(remaining.min(max_len as u64)).ok()?;
        let bytes = self.bytes.get(start..start.checked_add(available)?)?;
        let mut collected = Vec::with_capacity(bytes.len().min(256));
        for &byte in bytes {
            if byte == 0 {
                return Some((String::from_utf8_lossy(&collected).into_owned(), false));
            }
            collected.push(byte);
        }
        let truncated = bytes.len() == max_len || (remaining as usize) > bytes.len();
        Some((String::from_utf8_lossy(&collected).into_owned(), truncated))
    }

    /// Read-only file-backed ranges in deterministic address order.
    fn vaddr_to_offset(&self, vaddr: u64) -> Option<u64> {
        let segment = self.segments.iter().find(|segment| {
            vaddr >= segment.vaddr && vaddr < segment.vaddr.saturating_add(segment.filesz)
        })?;
        let delta = vaddr - segment.vaddr;
        segment.offset.checked_add(delta)
    }

    fn addr_is_mapped(&self, vaddr: u64) -> bool {
        self.vaddr_to_offset(vaddr)
            .is_some_and(|offset| offset < self.bytes.len() as u64)
    }

    fn read_option_name(&self, vaddr: u64) -> Option<String> {
        let offset = self.vaddr_to_offset(vaddr)?;
        let offset = usize::try_from(offset).ok()?;
        let limit = offset.checked_add(MAX_OPTION_NAME_BYTES)?;
        let limit = limit.min(self.bytes.len());
        let slice = self.bytes.get(offset..limit)?;
        let mut collected = Vec::new();
        for &byte in slice {
            if byte == 0 {
                if collected.is_empty() {
                    return None;
                }
                if collected.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
                    return None;
                }
                return String::from_utf8(collected).ok();
            }
            collected.push(byte);
        }
        // Require a NUL terminator within MAX_OPTION_NAME_BYTES.
        None
    }

    /// Bounded, read-only parsing of ELF64 `struct option[]` tables from
    /// mapped `.rodata` / `.data.rel.ro` / `.data` sections. Returns tables in
    /// canonical `(vaddr, section)` order; malformed or unterminated tables are
    /// skipped without panicking.
    pub fn parse_option_tables(&self) -> Vec<ElfOptionTable> {
        let mut candidates: Vec<&ElfSection> = self
            .sections
            .iter()
            .filter(|section| {
                matches!(section.name.as_str(), ".rodata" | ".data.rel.ro" | ".data")
                    && section.section_type == 1
                    && section.alloc()
                    && section.size >= 32
                    && section.size <= MAX_OPTION_SECTION_BYTES as u64
            })
            .collect();
        candidates.sort_by(|a, b| (a.addr, a.name.as_str()).cmp(&(b.addr, b.name.as_str())));
        let mut results: Vec<ElfOptionTable> = Vec::new();
        for section in candidates {
            if results.len() >= MAX_OPTION_TABLES {
                break;
            }
            let Ok(offset) = usize::try_from(section.offset) else {
                continue;
            };
            let Ok(size) = usize::try_from(section.size) else {
                continue;
            };
            let Some(end) = offset.checked_add(size) else {
                continue;
            };
            let Some(blob) = self.bytes.get(offset..end) else {
                continue;
            };
            let mut off = 0usize;
            while off + 32 <= blob.len() && results.len() < MAX_OPTION_TABLES {
                let vaddr = match section.addr.checked_add(off as u64) {
                    Some(value) => value,
                    None => break,
                };
                if vaddr % 8 != 0 {
                    off += 1;
                    continue;
                }
                let mut entries: Vec<ElfOptionEntry> = Vec::new();
                let mut pos = off;
                let mut terminated = false;
                while pos + 32 <= blob.len() && entries.len() < MAX_OPTION_TABLE_ENTRIES {
                    let chunk = &blob[pos..pos + 32];
                    let name_ptr = read_u64(chunk, 0).ok().unwrap_or(0);
                    let has_arg = read_u32(chunk, 8).ok().unwrap_or(u32::MAX);
                    let flag_ptr = read_u64(chunk, 16).ok().unwrap_or(1);
                    let val = read_u32(chunk, 24).ok().unwrap_or(0);
                    if name_ptr == 0 {
                        if chunk.iter().all(|&byte| byte == 0) {
                            terminated = true;
                        }
                        break;
                    }
                    if has_arg > 2 {
                        break;
                    }
                    let Some(name) = self.read_option_name(name_ptr) else {
                        break;
                    };
                    if flag_ptr != 0 && !self.addr_is_mapped(flag_ptr) {
                        break;
                    }
                    let Some(entry_addr) = section.addr.checked_add(pos as u64) else {
                        break;
                    };
                    entries.push(ElfOptionEntry {
                        name,
                        name_ptr,
                        has_arg,
                        flag_ptr: (flag_ptr != 0).then_some(flag_ptr),
                        val,
                        entry_addr,
                    });
                    pos += 32;
                    if pos + 32 <= blob.len() && blob[pos..pos + 32].iter().all(|&byte| byte == 0) {
                        terminated = true;
                        break;
                    }
                }
                if !entries.is_empty() && terminated {
                    let table = ElfOptionTable {
                        section: section.name.clone(),
                        vaddr,
                        entries,
                        end_vaddr: section.addr.saturating_add(pos as u64),
                    };
                    if !results.iter().any(|existing| {
                        existing.section == table.section
                            && existing.vaddr == table.vaddr
                            && existing.entries.len() == table.entries.len()
                            && existing
                                .entries
                                .iter()
                                .zip(table.entries.iter())
                                .all(|(a, b)| {
                                    a.name == b.name && a.has_arg == b.has_arg && a.val == b.val
                                })
                    }) {
                        results.push(table);
                    }
                    off = pos + 32;
                } else {
                    off += 8;
                }
            }
        }
        results.sort_by(|a, b| (a.vaddr, a.section.as_str()).cmp(&(b.vaddr, b.section.as_str())));
        results
    }

    pub fn read_only_ranges(&self) -> Vec<&ElfSegment> {
        self.segments
            .iter()
            .filter(|segment| segment.read_only() && segment.filesz > 0)
            .collect()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn section_for_offset(&self, file_offset: u64) -> Option<&str> {
        self.sections
            .iter()
            .find(|section| {
                !section.name.is_empty()
                    && file_offset >= section.offset
                    && file_offset < section.offset.saturating_add(section.size)
            })
            .map(|section| section.name.as_str())
    }

    pub fn section_for_vaddr(&self, vaddr: u64) -> Option<&ElfSection> {
        self.sections.iter().find(|section| {
            section.alloc()
                && vaddr >= section.addr
                && vaddr < section.addr.saturating_add(section.size)
        })
    }
}

fn read_section_name(
    bytes: &[u8],
    strtab_offset: u64,
    strtab_size: u64,
    name_offset: u32,
) -> Result<String> {
    let start = to_usize(strtab_offset, "section string table")?;
    let size = to_usize(strtab_size, "section string table")?;
    let table = checked_slice(bytes, start, size)?;
    let name_offset = name_offset as usize;
    if name_offset >= table.len() {
        return Ok(String::new());
    }
    let rest = &table[name_offset..];
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(rest.len());
    Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Build a minimal little-endian ELF64 image with PT_LOAD segments. Each
    /// segment is `(virtual_address, flags, bytes)` and is placed sequentially
    /// at file offset 0x400.
    pub(crate) fn minimal_elf64(segments: &[(u64, u32, &[u8])]) -> Vec<u8> {
        const HEADER: usize = 64;
        const PHDR: usize = 56;
        const DATA_START: usize = 0x400;
        let mut image = vec![0u8; DATA_START];
        image[0..4].copy_from_slice(b"\x7fELF");
        image[4] = 2;
        image[5] = 1;
        image[6] = 1;
        image[16] = 2; // ET_EXEC
        image[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        image[32..40].copy_from_slice(&(HEADER as u64).to_le_bytes());
        image[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes());
        image[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        let mut data = Vec::new();
        for (index, (vaddr, flags, bytes)) in segments.iter().enumerate() {
            let offset = DATA_START + data.len();
            let base = HEADER + index * PHDR;
            image[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
            image[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
            image[base + 8..base + 16].copy_from_slice(&(offset as u64).to_le_bytes());
            image[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
            image[base + 24..base + 32].copy_from_slice(&vaddr.to_le_bytes());
            image[base + 32..base + 40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            image[base + 40..base + 48].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            data.extend_from_slice(bytes);
        }
        image.extend_from_slice(&data);
        image
    }

    /// Build a minimal ELF64 image with named sections placed in one PT_LOAD
    /// segment anchored at virtual address `0x400000`. Each section is
    /// `(name, flags, vaddr, bytes)`.
    pub(crate) fn elf64_with_sections(sections: &[(&str, u32, u64, Vec<u8>)]) -> Vec<u8> {
        const VADDR_BASE: u64 = 0x400000;
        const DATA_OFFSET: usize = 0x400;
        let max_end = sections
            .iter()
            .map(|(_, _, vaddr, bytes)| (*vaddr - VADDR_BASE) as usize + bytes.len())
            .max()
            .unwrap_or(0);
        let mut blob = vec![0u8; max_end];
        for (_, _, vaddr, bytes) in sections {
            let start = (*vaddr - VADDR_BASE) as usize;
            blob[start..start + bytes.len()].copy_from_slice(bytes);
        }
        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::new();
        for (name, _, _, _) in sections {
            name_offsets.push(shstrtab.len());
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
        let shstr_name_offset = shstrtab.len();
        shstrtab.extend_from_slice(b".shstrtab\0");
        let data_len = blob.len();
        let shstrtab_offset = DATA_OFFSET + data_len;
        let mut image = vec![0u8; shstrtab_offset + shstrtab.len()];
        image[DATA_OFFSET..DATA_OFFSET + data_len].copy_from_slice(&blob);
        image[shstrtab_offset..].copy_from_slice(&shstrtab);
        while image.len() % 8 != 0 {
            image.push(0);
        }
        let shoff = image.len();
        let section_count = sections.len() + 2;
        image.resize(shoff + 64 * section_count, 0);
        image[0..4].copy_from_slice(b"\x7fELF");
        image[4] = 2;
        image[5] = 1;
        image[6] = 1;
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        image[52..54].copy_from_slice(&64u16.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());
        image[58..60].copy_from_slice(&64u16.to_le_bytes());
        image[60..62].copy_from_slice(&(section_count as u16).to_le_bytes());
        image[62..64].copy_from_slice(&((sections.len() + 1) as u16).to_le_bytes());
        let ph = 64;
        image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        image[ph + 4..ph + 8].copy_from_slice(&4u32.to_le_bytes());
        image[ph + 8..ph + 16].copy_from_slice(&(DATA_OFFSET as u64).to_le_bytes());
        image[ph + 16..ph + 24].copy_from_slice(&VADDR_BASE.to_le_bytes());
        image[ph + 24..ph + 32].copy_from_slice(&VADDR_BASE.to_le_bytes());
        image[ph + 32..ph + 40].copy_from_slice(&(data_len as u64).to_le_bytes());
        image[ph + 40..ph + 48].copy_from_slice(&(data_len as u64).to_le_bytes());
        image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        let write_section = |image: &mut [u8],
                             index: usize,
                             name_offset: u32,
                             section_type: u32,
                             flags: u64,
                             addr: u64,
                             offset: u64,
                             size: u64| {
            let base = shoff + index * 64;
            image[base..base + 4].copy_from_slice(&name_offset.to_le_bytes());
            image[base + 4..base + 8].copy_from_slice(&section_type.to_le_bytes());
            image[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
            image[base + 16..base + 24].copy_from_slice(&addr.to_le_bytes());
            image[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
            image[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
            image[base + 48..base + 56].copy_from_slice(&1u64.to_le_bytes());
        };
        for (index, (_, flags, vaddr, bytes)) in sections.iter().enumerate() {
            let offset = DATA_OFFSET + (*vaddr - VADDR_BASE) as usize;
            write_section(
                &mut image,
                index + 1,
                name_offsets[index] as u32,
                1,
                u64::from(*flags),
                *vaddr,
                offset as u64,
                bytes.len() as u64,
            );
        }
        write_section(
            &mut image,
            sections.len() + 1,
            shstr_name_offset as u32,
            3,
            0,
            0,
            shstrtab_offset as u64,
            shstrtab.len() as u64,
        );
        image
    }

    /// Build a minimal ELF64 with a `.rodata` name table and a `.data.rel.ro`
    /// `struct option[]` chain from `(name, has_arg, val)` entries.
    pub(crate) fn option_table_elf(entries: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut rodata = vec![0u8; 1];
        let mut pointers = Vec::new();
        for (name, _, _) in entries {
            let offset = rodata.len();
            rodata.extend_from_slice(name.as_bytes());
            rodata.push(0);
            pointers.push(0x400100u64 + offset as u64);
        }
        let mut table = Vec::new();
        for ((_, has_arg, val), pointer) in entries.iter().zip(pointers.iter()) {
            table.extend_from_slice(&pointer.to_le_bytes());
            table.extend_from_slice(&has_arg.to_le_bytes());
            table.extend_from_slice(&0u32.to_le_bytes());
            table.extend_from_slice(&0u64.to_le_bytes());
            table.extend_from_slice(&val.to_le_bytes());
            table.extend_from_slice(&0u32.to_le_bytes());
        }
        table.extend_from_slice(&[0u8; 32]);
        elf64_with_sections(&[
            (".rodata", 2, 0x400100, rodata),
            (".data.rel.ro", 3, 0x401000, table),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{minimal_elf64, option_table_elf};
    use super::*;

    #[test]
    fn recovers_long_string_and_marks_hard_cap() {
        let long = format!("{}TAIL", "A".repeat(300));
        let mut ro = long.clone().into_bytes();
        ro.push(0);
        let mut capped = b"B".repeat(MAX_RECOVERED_STRING_BYTES + 32);
        capped.push(0);
        let elf = minimal_elf64(&[(0x400000, PF_R, &ro), (0x500000, PF_R, &capped)]);
        let image = ElfImage::parse(elf).unwrap();
        let (value, truncated) = image
            .read_c_string(0x400000, MAX_RECOVERED_STRING_BYTES)
            .unwrap();
        assert_eq!(value, long);
        assert!(!truncated);
        let (value, truncated) = image
            .read_c_string(0x500000, MAX_RECOVERED_STRING_BYTES)
            .unwrap();
        assert_eq!(value.len(), MAX_RECOVERED_STRING_BYTES);
        assert!(truncated);
    }

    #[test]
    fn rejects_writable_and_unmapped_addresses() {
        let ro = b"read-only\0";
        let rw = b"writable\0";
        let elf = minimal_elf64(&[(0x400000, PF_R, ro), (0x500000, PF_R | PF_W, rw)]);
        let image = ElfImage::parse(elf).unwrap();
        assert_eq!(
            image.read_c_string(0x400000, 64).unwrap(),
            ("read-only".to_string(), false)
        );
        assert!(image.read_c_string(0x500000, 64).is_none());
        assert!(image.read_c_string(0x900000, 64).is_none());
        assert!(image.read_c_string(0x400000, 0).is_none());
    }

    #[test]
    fn parses_valid_struct_option_table_with_bounds() {
        let elf = option_table_elf(&[
            ("input", 1, b'i' as u32),
            ("output", 1, b'o' as u32),
            ("recursive", 0, b'r' as u32),
        ]);
        let image = ElfImage::parse(elf).unwrap();
        let tables = image.parse_option_tables();
        assert_eq!(tables.len(), 1);
        let table = &tables[0];
        assert_eq!(table.section, ".data.rel.ro");
        assert_eq!(table.vaddr, 0x401000);
        assert_eq!(table.entries.len(), 3);
        assert_eq!(table.entries[0].name, "input");
        assert_eq!(table.entries[0].has_arg, 1);
        assert_eq!(table.entries[0].val, b'i' as u32);
        assert_eq!(table.entries[1].name, "output");
        assert_eq!(table.entries[2].name, "recursive");
        assert_eq!(table.entries[2].has_arg, 0);
    }

    #[test]
    fn malformed_and_truncated_option_tables_are_skipped() {
        use super::test_support::elf64_with_sections;

        let parse_table = |table: Vec<u8>, rodata: Vec<u8>| {
            let elf = elf64_with_sections(&[
                (".rodata", 2, 0x400100, rodata),
                (".data.rel.ro", 3, 0x401000, table),
            ]);
            ElfImage::parse(elf).unwrap().parse_option_tables()
        };
        let mut rodata = vec![0u8];
        let name_offset = rodata.len();
        rodata.extend_from_slice(b"bad\0");
        let name_ptr = 0x400100u64 + name_offset as u64;
        // Unterminated chain.
        let mut table = Vec::new();
        table.extend_from_slice(&name_ptr.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes());
        table.extend_from_slice(&b'x'.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        assert!(parse_table(table.clone(), rodata.clone()).is_empty());
        // Invalid has_arg.
        table.extend_from_slice(&[0u8; 32]);
        table[8..12].copy_from_slice(&9u32.to_le_bytes());
        assert!(parse_table(table, rodata.clone()).is_empty());
        // Unmapped name pointer.
        let mut unmapped = vec![0u8; 64];
        unmapped[0..8].copy_from_slice(&0xdead_beefu64.to_le_bytes());
        assert!(parse_table(unmapped, rodata.clone()).is_empty());
        // Non-printable name bytes.
        let bad_rodata = vec![0u8, b'a', 0x01, 0];
        let mut non_printable = vec![0u8; 64];
        non_printable[0..8].copy_from_slice(&0x400100u64.to_le_bytes());
        assert!(parse_table(non_printable, bad_rodata).is_empty());
        // Truncated ELF itself still rejects cleanly.
        let mut truncated = option_table_elf(&[("input", 1, b'i' as u32)]);
        truncated.truncate(80);
        assert!(ElfImage::parse(truncated).is_err());
    }

    #[test]
    fn rejects_malformed_elf_inputs_without_panicking() {
        assert!(ElfImage::parse(Vec::new()).is_err());
        assert!(ElfImage::parse(b"not an elf".to_vec()).is_err());
        let mut bad_magic = minimal_elf64(&[(0x400000, PF_R, b"x\0")]);
        bad_magic[0] = b'X';
        assert!(ElfImage::parse(bad_magic).is_err());
        let mut bad_class = minimal_elf64(&[(0x400000, PF_R, b"x\0")]);
        bad_class[4] = 1;
        assert!(ElfImage::parse(bad_class).is_err());
        let mut truncated = minimal_elf64(&[(0x400000, PF_R, b"x\0")]);
        truncated.truncate(40);
        assert!(ElfImage::parse(truncated).is_err());
        let mut huge_table = minimal_elf64(&[(0x400000, PF_R, b"x\0")]);
        huge_table[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(ElfImage::parse(huge_table).is_err());
        let mut bad_segment = minimal_elf64(&[(0x400000, PF_R, b"x\0")]);
        let ph = ELF_HEADER_SIZE;
        bad_segment[ph + 32..ph + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(ElfImage::parse(bad_segment).is_err());
    }
}
