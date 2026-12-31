// SPDX-License-Identifier: GPL-3.0-or-later
//! ARMv7-A hard-float ELF ABI verification using `goblin`.

use anyhow::{Context, Result, bail};
use goblin::elf::{Elf, header::EM_ARM, section_header::SHN_UNDEF};
use std::fs;
use std::path::Path;

const MAX_BYTES: usize = 3_145_728;
const MAX_GLIBC: (u32, u32, u32) = (2, 34, 0);
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x0000_0400;
const REQUIRED_LIB: &str = "libdbus-1.so.3";
const DISALLOWED_LIBS: &[&str] = &[
    "libatomic",
    "libssl",
    "libcrypto",
    "libfdk-aac",
    "libX11",
    "libxcb",
];
const REQUIRED_MARKERS: &[&[u8]] = &[
    b"ec884348-cd41-40a2-9727-575d50bf1fd3",
    b"bluez_profiles_ready",
];

pub fn verify_armhf_abi(bin: &Path) -> Result<()> {
    if !fs::symlink_metadata(bin)?.file_type().is_file() {
        bail!("binary must be a regular file: {}", bin.display());
    }
    let bytes = fs::read(bin)?;
    if bytes.is_empty() || bytes.len() >= MAX_BYTES {
        bail!(
            "binary size ({} bytes) is empty or exceeds {MAX_BYTES} byte soft guardrail",
            bytes.len()
        );
    }

    let elf = Elf::parse(&bytes).with_context(|| format!("parse ELF {}", bin.display()))?;
    if elf.is_64 || !elf.little_endian || elf.header.e_machine != EM_ARM {
        bail!("expected ELF32 little-endian ARM binary");
    }
    if (elf.header.e_flags & EF_ARM_ABI_FLOAT_HARD) == 0 {
        bail!(
            "missing ARM hard-float ABI flag (e_flags=0x{:08x})",
            elf.header.e_flags
        );
    }
    if elf.libraries.is_empty() {
        bail!("no DT_NEEDED entries found");
    }
    if let Some(bad) = elf
        .libraries
        .iter()
        .find(|lib| DISALLOWED_LIBS.iter().any(|d| lib.contains(d)))
    {
        bail!("disallowed shared library dependency: {bad}");
    }
    if !elf.libraries.contains(&REQUIRED_LIB) {
        bail!("missing required {REQUIRED_LIB} in DT_NEEDED");
    }

    let verneed = elf.verneed.as_ref().context("ELF missing .gnu.version_r")?;
    let mut max_glibc: Option<(u32, u32, u32)> = None;
    for file in verneed.iter() {
        for aux in file.iter() {
            if let Some(v) = elf
                .dynstrtab
                .get_at(aux.vna_name)
                .and_then(|n| n.strip_prefix("GLIBC_"))
            {
                let ver = parse_version(v)?;
                if ver > MAX_GLIBC {
                    bail!("GLIBC symbol version GLIBC_{v} exceeds 2.34");
                }
                max_glibc = Some(max_glibc.map_or(ver, |cur| cur.max(ver)));
            }
        }
    }
    let max_glibc = max_glibc.context("no GLIBC_* versions found in .gnu.version_r")?;

    for sym in elf
        .dynsyms
        .iter()
        .filter(|s| s.st_shndx == SHN_UNDEF as usize)
    {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name)
            && name.starts_with("__atomic_")
            && name.ends_with("_8")
        {
            bail!("64-bit libatomic symbol imported: {name}");
        }
    }
    for marker in REQUIRED_MARKERS {
        if !bytes.windows(marker.len()).any(|w| w == *marker) {
            bail!("missing BlueZ marker '{}'", String::from_utf8_lossy(marker));
        }
    }

    println!(
        "ABI GATE: PASS (bytes={}, needed={}, max_glibc={}.{}.{})",
        bytes.len(),
        elf.libraries.len(),
        max_glibc.0,
        max_glibc.1,
        max_glibc.2
    );
    Ok(())
}

fn parse_version(raw: &str) -> Result<(u32, u32, u32)> {
    let mut parts = raw.split('.');
    let maj = parts.next().context("missing major")?.parse()?;
    let min = parts.next().context("missing minor")?.parse()?;
    let pat = parts.next().map(str::parse).transpose()?.unwrap_or(0);
    if parts.next().is_some() {
        bail!("invalid version '{raw}'");
    }
    Ok((maj, min, pat))
}
