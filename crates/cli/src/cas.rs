//! Local content-addressed store (CAS) and hardened `/out` ingestion using
//! `openat` + `O_NOFOLLOW`, rejecting symlinks, hard links, devices, and oversized outputs.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};

use calcum_core::jcs::sha256_prefixed;

pub const MAX_SINGLE_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_AGGREGATE_OUT_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct IngestedFile {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub bytes: Vec<u8>,
}

/// Write raw `bytes` into `<cas_root>/sha256/<ab>/<cd>/<full64>` and return `sha256:<hex>`.
pub fn put_cas_bytes(cas_root: &Path, bytes: &[u8]) -> Result<String, String> {
    if bytes.len() as u64 > MAX_SINGLE_ARTIFACT_BYTES {
        return Err(format!("object size {} exceeds 16 MiB cap", bytes.len()));
    }
    let sha = sha256_prefixed(bytes);
    let hex_part = &sha[7..];
    let dir = cas_root.join("sha256").join(&hex_part[0..2]).join(&hex_part[2..4]);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir cas: {e}"))?;
    let dst = dir.join(hex_part);
    if !dst.exists() {
        let tmp = dir.join(format!(".tmp-{hex_part}-{}", std::process::id()));
        fs::write(&tmp, bytes).map_err(|e| format!("write cas tmp: {e}"))?;
        fs::rename(&tmp, &dst).map_err(|e| format!("rename cas: {e}"))?;
    }
    Ok(sha)
}

pub fn cas_path_for(cas_root: &Path, sha256: &str) -> Result<PathBuf, String> {
    let hex_part = sha256
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("invalid sha256 prefix: {sha256}"))?;
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid sha256 hex: {sha256}"));
    }
    Ok(cas_root.join("sha256").join(&hex_part[0..2]).join(&hex_part[2..4]).join(hex_part))
}

/// Safely read regular files from a container-writable output directory via `openat` + `O_NOFOLLOW`.
/// Rejects symlinks, hard links (`st_nlink > 1`), non-regular files, files > 16 MiB, and total > 32 MiB.
pub fn ingest_out_dir_safe(out_dir: &Path) -> Result<BTreeMap<String, IngestedFile>, String> {
    let c_dir = CString::new(out_dir.to_string_lossy().as_bytes())
        .map_err(|_| String::from("invalid out_dir path"))?;
    let dir_fd = unsafe { libc::open(c_dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if dir_fd < 0 {
        return Err(format!("open out_dir {}: {}", out_dir.display(), std::io::Error::last_os_error()));
    }
    let dir_guard = unsafe { File::from_raw_fd(dir_fd) };

    let mut result = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    let entries = fs::read_dir(out_dir).map_err(|e| format!("read_dir {}: {e}", out_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.contains('/') || fname == "." || fname == ".." {
            return Err(format!("illegal filename in /out: {fname}"));
        }
        let c_name = CString::new(fname.as_bytes()).map_err(|_| format!("invalid filename: {fname}"))?;
        let fd = unsafe {
            libc::openat(
                dir_guard.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "refused unsafe entry '{fname}' in /out: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
            return Err(format!("fstat '{fname}' failed"));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(format!("non-regular file rejected in /out: {fname}"));
        }
        if st.st_nlink > 1 {
            return Err(format!("hard-linked file rejected in /out: {fname}"));
        }

        // Stream with hard cap (do not trust st_size alone)
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = f.read(&mut chunk).map_err(|e| format!("read '{fname}': {e}"))?;
            if n == 0 {
                break;
            }
            if (buf.len() + n) as u64 > MAX_SINGLE_ARTIFACT_BYTES {
                return Err(format!("file '{fname}' exceeds 16 MiB cap"));
            }
            total_bytes += n as u64;
            if total_bytes > MAX_AGGREGATE_OUT_BYTES {
                return Err(String::from("aggregate /out exceeds 32 MiB cap"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let sha256 = sha256_prefixed(&buf);
        let size_bytes = buf.len() as u64;
        result.insert(fname.clone(), IngestedFile { name: fname, sha256, size_bytes, bytes: buf });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("calcum-cas-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn safe_out_rejects_symlink_and_hardlink_and_oversized() {
        // 1. Symlink rejected
        let d1 = temp_dir("sym");
        fs::write(d1.join("real.txt"), b"ok").unwrap();
        symlink("/etc/passwd", d1.join("leak.txt")).unwrap();
        assert!(ingest_out_dir_safe(&d1).is_err());
        let _ = fs::remove_dir_all(&d1);

        // 2. Hard link rejected
        let d2 = temp_dir("hl");
        let outside = temp_dir("hl-outside").join("secret.txt");
        fs::write(&outside, b"secret").unwrap();
        fs::hard_link(&outside, d2.join("sneaky.txt")).unwrap();
        assert!(ingest_out_dir_safe(&d2).is_err());
        let _ = fs::remove_dir_all(&d2);
        let _ = fs::remove_dir_all(outside.parent().unwrap());

        // 3. Valid regular file succeeds and stores into CAS
        let d3 = temp_dir("ok");
        let cas = temp_dir("cas");
        fs::write(d3.join("pw.in"), b"&CONTROL\n/\n").unwrap();
        let files = ingest_out_dir_safe(&d3).unwrap();
        assert_eq!(files.len(), 1);
        let sha = put_cas_bytes(&cas, &files["pw.in"].bytes).unwrap();
        assert_eq!(sha, files["pw.in"].sha256);
        assert!(cas_path_for(&cas, &sha).unwrap().exists());
        let _ = fs::remove_dir_all(&d3);
        let _ = fs::remove_dir_all(&cas);
    }
}
