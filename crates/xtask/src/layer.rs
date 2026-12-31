// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic USTAR + single-threaded zstd (.tar.zst) layer packager.

use crate::{abi, sha256_file};
use anyhow::{Context, Result, bail};
use clap::Args;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tar::{Builder, EntryType, Header};
use zstd::stream::Encoder;

const PRIMARY: &str = "usr/bin/cprxd";

#[derive(Args)]
pub struct PackageLayerArgs {
    /// Verified stripped ARMv7 cprxd binary (staged at usr/bin/cprxd mode 0755).
    #[arg(long)]
    pub bin: PathBuf,
    /// Output deterministic .tar.zst archive path.
    #[arg(long)]
    pub out: PathBuf,
    /// Optional extra regular file (<dest-rel-path>:<octal-mode>=<src-path>).
    #[arg(long = "extra")]
    pub extras: Vec<String>,
    /// Skip ARMv7 ELF ABI verification (smoke tests only).
    #[arg(long)]
    pub skip_abi_check: bool,
}

pub type ExtraSpec = (String, u32, PathBuf);

pub fn run(args: &PackageLayerArgs) -> Result<()> {
    let extras = parse_extras(&args.extras)?;
    package(&args.bin, &args.out, &extras, args.skip_abi_check)?;
    Ok(())
}

pub fn parse_extras(raw_specs: &[String]) -> Result<Vec<ExtraSpec>> {
    let mut seen = BTreeSet::new();
    raw_specs
        .iter()
        .map(|raw| {
            let (lhs, src) = raw
                .split_once('=')
                .context("expected <dest>:<mode>=<src>")?;
            let (dest, mode_s) = lhs
                .split_once(':')
                .context("expected <dest>:<mode>=<src>")?;
            let bad_dest = dest.is_empty()
                || dest.starts_with('/')
                || dest.ends_with('/')
                || dest.contains(['\\', '\n', '\r'])
                || matches!(dest, PRIMARY | "init")
                || dest
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == "..");
            if bad_dest || !seen.insert(dest.to_string()) {
                bail!("invalid or duplicate --extra destination '{dest}'");
            }
            if !(3..=4).contains(&mode_s.len())
                || (mode_s.len() == 4 && !mode_s.starts_with('0'))
                || !mode_s.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                bail!("invalid octal mode '{mode_s}'");
            }
            let path = PathBuf::from(src);
            if !fs::symlink_metadata(&path)?.file_type().is_file() {
                bail!("--extra source must be a regular file: {}", path.display());
            }
            Ok((dest.to_string(), u32::from_str_radix(mode_s, 8)?, path))
        })
        .collect()
}

pub fn package(bin: &Path, out: &Path, extras: &[ExtraSpec], skip_abi: bool) -> Result<String> {
    if !fs::symlink_metadata(bin)?.file_type().is_file() {
        bail!("--bin must be a regular file: {}", bin.display());
    }
    if !skip_abi {
        abi::verify_armhf_abi(bin)?;
    }

    let mut entries: BTreeMap<String, (u32, Option<Vec<u8>>)> = BTreeMap::new();
    let files = std::iter::once((PRIMARY, 0o755u32, bin))
        .chain(extras.iter().map(|(d, m, p)| (d.as_str(), *m, p.as_path())));
    for (dest, mode, src) in files {
        for anc in Path::new(dest).ancestors().skip(1) {
            if let Some(dir) = anc.to_str().filter(|s| !s.is_empty()) {
                if entries.get(dir).is_some_and(|(_, data)| data.is_some()) {
                    bail!("path collision: '{dir}' is both a file and a parent directory");
                }
                entries.entry(dir.to_string()).or_insert((0o755, None));
            }
        }
        if entries.contains_key(dest) {
            bail!("path collision: '{dest}' collides with an existing file or directory");
        }
        entries.insert(dest.to_string(), (mode, Some(fs::read(src)?)));
    }

    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_os = out.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let write_res = (|| -> Result<()> {
        let mut tar = Builder::new(Encoder::new(File::create(&tmp)?, 19)?);
        for (rel, (mode, data)) in &entries {
            let mut hdr = Header::new_ustar();
            hdr.set_mode(*mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_username("")?;
            hdr.set_groupname("")?;
            hdr.set_mtime(0);
            hdr.set_device_major(0)?;
            hdr.set_device_minor(0)?;
            let (etype, path, bytes) = match data {
                None => (EntryType::Directory, format!("{rel}/"), &[][..]),
                Some(b) => (EntryType::Regular, rel.clone(), b.as_slice()),
            };
            hdr.set_entry_type(etype);
            hdr.set_size(bytes.len() as u64);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, bytes)?;
        }
        tar.into_inner()?.finish()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        write_res?;
    }
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, out)?;

    let digest = sha256_file(out)?;
    println!("{digest}  {}", out.display());
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_layer_and_guards() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("cprxd-xtask-layer-{}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let (bin, extra) = (dir.join("cprxd"), dir.join("cfg"));
        fs::write(&bin, b"payload")?;
        fs::write(&extra, b"k=v\n")?;

        assert!(parse_extras(&[format!("../bad:0644={}", extra.display())]).is_err());
        let specs = parse_extras(&[format!("etc/cprxd/app.conf:0644={}", extra.display())])?;
        let (a, b) = (dir.join("a.tar.zst"), dir.join("b.tar.zst"));
        assert_eq!(
            package(&bin, &a, &specs, true)?,
            package(&bin, &b, &specs, true)?
        );
        assert_eq!(fs::read(&a)?, fs::read(&b)?);

        // File/directory collisions must fail closed in every insertion order.
        let s = extra.display();
        for colliding in [
            vec![format!("usr/bin:0644={s}")],
            vec![format!("usr/bin/cprxd/sub:0644={s}")],
            vec![format!("etc/foo:0644={s}"), format!("etc/foo/bar:0644={s}")],
            vec![format!("etc/foo/bar:0644={s}"), format!("etc/foo:0644={s}")],
        ] {
            let ex = parse_extras(&colliding)?;
            assert!(
                package(&bin, &dir.join("bad.tar.zst"), &ex, true).is_err(),
                "expected collision failure for {colliding:?}"
            );
        }

        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
