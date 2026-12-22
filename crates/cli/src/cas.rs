//! Descriptor-relative CAS and sandbox output ingestion.
use calcum_core::jcs::sha256_prefixed;
use calcum_core::types::{
    EVIDENCE_FILE, MAX_AGGREGATE_OUT_BYTES, MAX_SINGLE_ARTIFACT_BYTES, artifact_spec, valid_sha256,
};
use calcum_entry::{MAX_JSON, bounded, directory, regular_at};
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, fchmod, mkdirat, openat, renameat_with, unlinkat,
};
use rustix::io::Errno;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};

fn bucket(root: &Path, digest: &str, create: bool) -> io::Result<File> {
    if !valid_sha256(digest) {
        return Err(io::Error::other("bad SHA-256"));
    }
    let h = &digest[7..];
    pinned_dir(
        &root.join("sha256").join(&h[..2]).join(&h[2..4]),
        create.then_some(0o700),
    )
}

/// Walk even caller-supplied parents without following links. Never reopen
/// a directory by pathname after checking or creating it.
pub fn pinned_dir(path: &Path, create_mode: Option<u32>) -> io::Result<File> {
    let mut dir = directory(if path.is_absolute() {
        Path::new("/")
    } else {
        Path::new(".")
    })?;
    for component in path.components() {
        let (part, mode) = match component {
            Component::Normal(s) => (s, create_mode),
            Component::ParentDir => (component.as_os_str(), None),
            _ => continue,
        };
        let mut created = None;
        if let Some(mode) = mode.map(Mode::from_raw_mode) {
            match mkdirat(&dir, part, mode) {
                Ok(()) => {
                    created = Some(mode);
                    dir.sync_all()?;
                }
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        dir = openat(
            &dir,
            part,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        // A restrictive install umask must not hide a new shared receipt
        // directory from the worker. Never chmod existing parents.
        if let Some(mode) = created.filter(|&m| m != Mode::RWXU) {
            fchmod(&dir, mode)?;
        }
    }
    Ok(dir)
}

/// Publish a synced private file. The losing writer must read the winner.
pub fn publish(dir: &File, name: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = format!(".tmp-{:032x}", rand::random::<u128>());
    let mut f: File = openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?
    .into();
    let result = (|| -> io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        renameat_with(dir, tmp.as_str(), dir, name, RenameFlags::NOREPLACE)?;
        dir.sync_all()
    })();
    if result.is_err() {
        let _ = unlinkat(dir, tmp.as_str(), AtFlags::empty());
    }
    match result {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

fn verified(dir: &File, sha: &str, size: u64) -> Result<Vec<u8>, String> {
    let f = regular_at(dir, Path::new(&sha[7..])).map_err(|e| format!("CAS {sha}: {e}"))?;
    let bytes = bounded(f, size.min(MAX_SINGLE_ARTIFACT_BYTES))?;
    if bytes.len() as u64 != size || sha256_prefixed(&bytes) != sha {
        return Err(format!("CAS length/digest mismatch: {sha}"));
    }
    Ok(bytes)
}

pub fn get(root: &Path, sha: &str, size: u64) -> Result<Vec<u8>, String> {
    let dir = bucket(root, sha, false).map_err(|e| e.to_string())?;
    verified(&dir, sha, size)
}

pub fn put_cas_bytes(root: &Path, bytes: &[u8]) -> Result<String, String> {
    if bytes.len() as u64 > MAX_SINGLE_ARTIFACT_BYTES {
        return Err("oversized CAS object".into());
    }
    let sha = sha256_prefixed(bytes);
    let dir = bucket(root, &sha, true).map_err(|e| e.to_string())?;
    publish(&dir, Path::new(&sha[7..]), bytes).map_err(|e| e.to_string())?;
    verified(&dir, &sha, bytes.len() as u64)?;
    Ok(sha)
}

pub fn cas_path_for(root: &Path, sha: &str) -> Result<PathBuf, String> {
    if !valid_sha256(sha) {
        return Err("bad SHA-256".into());
    }
    let h = &sha[7..];
    Ok(root.join("sha256").join(&h[..2]).join(&h[2..4]).join(h))
}

pub type Outputs = BTreeMap<String, Vec<u8>>;
pub fn ingest_out_dir_safe(path: &Path) -> Result<Outputs, String> {
    let dir = directory(path).map_err(|e| e.to_string())?;
    let mut files = Outputs::new();
    let mut remaining = MAX_AGGREGATE_OUT_BYTES;
    for ent in
        fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(|e| e.to_string())?
    {
        let name = ent
            .map_err(|e| e.to_string())?
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 output")?;
        let limit = if name == EVIDENCE_FILE {
            MAX_JSON
        } else {
            artifact_spec(&name).ok_or_else(|| format!("unexpected output: {name}"))?;
            MAX_SINGLE_ARTIFACT_BYTES
        };
        let file =
            regular_at(&dir, Path::new(&name)).map_err(|e| format!("unsafe output {name}: {e}"))?;
        let bytes = bounded(file, limit.min(remaining))?;
        remaining -= bytes.len() as u64;
        files.insert(name, bytes);
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn rejects_unknown_links_and_oversize() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path().join("out");
        fs::create_dir(&d).unwrap();
        let outside = root.path().join("test");
        fs::write(&outside, b"ok").unwrap();
        let path = d.join("pw.in");
        symlink(&outside, &path).unwrap();
        assert!(ingest_out_dir_safe(&d).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&outside, &path).unwrap();
        assert!(ingest_out_dir_safe(&d).is_err());
        fs::remove_file(&path).unwrap();
        File::create_new(&path)
            .unwrap()
            .set_len(MAX_SINGLE_ARTIFACT_BYTES + 1)
            .unwrap();
        assert!(ingest_out_dir_safe(&d).is_err());
        fs::write(&path, b"ok").unwrap();
        assert_eq!(ingest_out_dir_safe(&d).unwrap()["pw.in"], b"ok");
        fs::write(d.join("unexpected"), b"").unwrap();
        assert!(ingest_out_dir_safe(&d).is_err());
    }
    #[test]
    fn verifies_cas_winner_instead_of_overwriting() {
        let d = tempfile::tempdir().unwrap();
        let put = || put_cas_bytes(d.path(), b"ok");
        let sha = put().unwrap();
        assert_eq!(put().unwrap(), sha);
        let path = cas_path_for(d.path(), &sha).unwrap();
        fs::write(&path, b"no").unwrap();
        assert!(put().is_err());
        fs::remove_file(&path).unwrap();
        symlink("nowhere", &path).unwrap();
        assert!(put().is_err());
    }
}
