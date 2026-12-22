//! Install only explicitly trusted locks. A private or service-wide receipt
//! binds the lock and installed tree (including MPI, libraries and symlinks).
use calcum_core::jcs::sha256_prefixed;
use calcum_core::types::valid_sha256;
use calcum_entry::{MAX_JSON, bounded, parse_json, read_bounded, regular_at, write_new};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Package {
    name: String,
    version: String,
    url: String,
    sha256: String,
    md5: String,
    #[serde(default)]
    build: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    subdir: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    schema_version: String,
    runtime_id: String,
    pub runtime_class: String,
    engine: String,
    engine_version: String,
    pwx_sha256: String,
    micromamba_version: String,
    micromamba_linux_64_sha256: String,
    packages: Vec<Package>,
}

fn version_ok(v: &str) -> bool {
    let (release, build) = v.split_once('-').map_or((v, None), |(a, b)| (a, Some(b)));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    v.len() <= 40
        && release.split('.').count() == 3
        && release.split('.').all(digits)
        && build.is_none_or(digits)
}
fn pin(s: &str) -> String {
    if s.starts_with("sha256:") {
        s.into()
    } else {
        format!("sha256:{s}")
    }
}
fn filename(p: &Package) -> Result<&str, String> {
    let path = p
        .url
        .strip_prefix("https://conda.anaconda.org/conda-forge/")
        .ok_or("not a conda-forge URL")?;
    let (arch, name) = path.split_once('/').ok_or("bad conda package URL")?;
    if !matches!(arch, "linux-64" | "noarch")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        || !(name.ends_with(".conda") || name.ends_with(".tar.bz2"))
        || !name.starts_with(&format!("{}-{}-", p.name, p.version))
        || !valid_sha256(&pin(&p.sha256))
        || p.md5.len() != 32
        || !p.md5.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid conda package pin".into());
    }
    Ok(name)
}
fn read_lock(path: &Path) -> Result<(Lock, String), String> {
    let bytes = read_bounded(path, MAX_JSON)?;
    let lock: Lock = parse_json(&bytes)?;
    if lock.engine != "qe-pw"
        || lock.engine_version != "7.2"
        || lock.schema_version.is_empty()
        || lock.runtime_id.is_empty()
        || lock.runtime_class.is_empty()
        || lock.packages.is_empty()
        || !version_ok(&lock.micromamba_version)
        || !valid_sha256(&lock.pwx_sha256)
        || !valid_sha256(&lock.micromamba_linux_64_sha256)
    {
        return Err("invalid runtime lock or micromamba version".into());
    }
    let mut names = BTreeSet::new();
    for p in &lock.packages {
        if !names.insert(filename(p)?) {
            return Err("duplicate conda archive".into());
        }
    }
    Ok((lock, sha256_prefixed(&bytes)))
}
fn io_err(e: io::Error) -> String {
    e.to_string()
}
pub fn private_dir(parent: &Path) -> Result<TempDir, String> {
    tempfile::Builder::new()
        .prefix("calcum-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(io_err)
}
fn checked(cmd: &mut Command) -> Result<(), String> {
    let status = cmd.status().map_err(io_err)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{:?} failed: {status}", cmd.get_program()))
    }
}
fn download(url: &str, dst: &Path) -> Result<(), String> {
    checked(
        Command::new("curl")
            .args([
                "-q",
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-filesize",
                "2147483648",
                "--",
                url,
            ])
            .stdout(File::create_new(dst).map_err(io_err)?),
    )
}
fn digest(file: File) -> Result<String, String> {
    const LIMIT: u64 = 2 * 1024 * 1024 * 1024;
    let mut hash = Sha256::new();
    let mut reader = file.take(LIMIT + 1);
    let mut buffer = [0; 65536];
    loop {
        let n = reader.read(&mut buffer).map_err(io_err)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    if reader.limit() == 0 {
        return Err("oversized runtime file".into());
    }
    Ok(format!("sha256:{}", hex::encode(hash.finalize())))
}
fn verify_file(path: &Path, expected: &str) -> Result<(), String> {
    if digest(regular_at(CWD, path).map_err(io_err)?)? != pin(expected) {
        return Err(format!("SHA-256 mismatch: {}", path.display()));
    }
    Ok(())
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn micromamba(lock: &Lock, bin: &Path) -> Result<(), String> {
    if !bin.try_exists().map_err(io_err)? {
        fs::create_dir_all(parent(bin)).map_err(io_err)?;
        let stage = private_dir(parent(bin))?;
        let archive = stage.path().join("mm.tar.bz2");
        download(
            &format!(
                "https://micro.mamba.pm/api/micromamba/linux-64/{}",
                lock.micromamba_version
            ),
            &archive,
        )?;
        // Extract to a pre-opened file: no archive path, links or modes are applied.
        let candidate = stage.path().join("micromamba");
        checked(
            Command::new("tar")
                .env_remove("TAR_OPTIONS")
                .arg("-xOjf")
                .arg(&archive)
                .arg("bin/micromamba")
                .stdout(File::create_new(&candidate).map_err(io_err)?),
        )?;
        verify_file(&candidate, &lock.micromamba_linux_64_sha256)?;
        fs::set_permissions(&candidate, Permissions::from_mode(0o500)).map_err(io_err)?;
        renameat_with(CWD, &candidate, CWD, bin, RenameFlags::NOREPLACE)
            .map_err(|e| e.to_string())?;
    }
    verify_file(bin, &lock.micromamba_linux_64_sha256)
}

fn tree_hash(root: &Path, seal: bool) -> Result<String, String> {
    fn walk(root: &Path, path: &Path, hash: &mut Sha256, seal: bool) -> Result<(), String> {
        let meta = fs::symlink_metadata(path).map_err(io_err)?;
        let name = path
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .as_os_str()
            .as_encoded_bytes();
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name);
        if meta.is_symlink() {
            let target = fs::canonicalize(path).map_err(io_err)?;
            if !target.starts_with(root) {
                return Err("runtime symlink escapes prefix".into());
            }
            hash.update(b"link");
            hash.update(sha256_prefixed(
                fs::read_link(path)
                    .map_err(io_err)?
                    .as_os_str()
                    .as_encoded_bytes(),
            ));
            return Ok(());
        }
        let mut mode = meta.permissions().mode() & 0o7777;
        if seal {
            mode &= 0o555;
            fs::set_permissions(path, Permissions::from_mode(mode)).map_err(io_err)?;
        } else if mode & !0o555 != 0 {
            return Err("runtime is not read-only".into());
        }
        hash.update(mode.to_be_bytes());
        if meta.is_dir() {
            hash.update(b"dir");
            let mut paths = fs::read_dir(path)
                .map_err(io_err)?
                .map(|e| e.map(|e| e.path()))
                .collect::<io::Result<Vec<_>>>()
                .map_err(io_err)?;
            paths.sort();
            for p in paths {
                walk(root, &p, hash, seal)?;
            }
        } else if meta.is_file() {
            hash.update(b"file");
            hash.update(digest(File::open(path).map_err(io_err)?)?);
        } else {
            return Err("unexpected runtime file type".into());
        }
        Ok(())
    }
    let mut hash = Sha256::new();
    walk(root, root, &mut hash, seal)?;
    Ok(hex::encode(hash.finalize()))
}

fn cached_receipt(root: &Path, create: bool) -> Result<(File, PathBuf), String> {
    let dir = crate::cas::pinned_dir(
        &crate::cache_root().join("receipts"),
        create.then_some(0o700),
    )
    .map_err(io_err)?;
    crate::key::private(&dir, 0o700)?;
    let name = sha256_prefixed(root.as_os_str().as_encoded_bytes());
    Ok((dir, PathBuf::from(name)))
}
fn binding(root: &Path, lock_sha: &str, seal: bool) -> Result<String, String> {
    Ok(format!("{lock_sha}\n{}", tree_hash(root, seal)?))
}

fn read_receipt(root: &Path, explicit: Option<&Path>) -> Result<Vec<u8>, String> {
    if let Some(path) = explicit {
        let file = regular_at(CWD, path).map_err(|e| format!("{}: {e}", path.display()))?;
        crate::key::trusted_file(&file, 0o022)?;
        // Compare the exact canonical path bytes, not a lossy display string.
        let prefix = root.as_os_str().as_encoded_bytes();
        let receipt = bounded(file, prefix.len() as u64 + 1 + 256)?;
        return receipt
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix(b"\n"))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "runtime receipt prefix mismatch".into());
    }
    let (dir, name) = cached_receipt(root, false)?;
    let file = regular_at(&dir, &name).map_err(io_err)?;
    crate::key::private(&file, 0o600)?;
    bounded(file, 256)
}

fn write_receipt(root: &Path, explicit: Option<&Path>, stamp: &str) -> Result<(), String> {
    let (receipts, name) = if let Some(path) = explicit {
        let name = path.file_name().ok_or("invalid receipt filename")?;
        let dir = crate::cas::pinned_dir(parent(path), Some(0o755)).map_err(io_err)?;
        (dir, PathBuf::from(name))
    } else {
        cached_receipt(root, true)?
    };
    // Sync and rename within the pinned directory, even for an absolute override.
    let dir = PathBuf::from(format!("/proc/self/fd/{}", receipts.as_raw_fd()));
    let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(io_err)?;
    if explicit.is_some() {
        tmp.write_all(root.as_os_str().as_encoded_bytes())
            .map_err(io_err)?;
        tmp.write_all(b"\n").map_err(io_err)?;
    }
    tmp.write_all(stamp.as_bytes()).map_err(io_err)?;
    if explicit.is_some() {
        tmp.as_file()
            .set_permissions(Permissions::from_mode(0o644))
            .map_err(io_err)?;
    }
    tmp.as_file().sync_all().map_err(io_err)?;
    tmp.persist(dir.join(name)).map_err(|e| e.to_string())?;
    receipts.sync_all().map_err(io_err)
}

pub fn verify_runtime(
    root: &Path,
    lock_path: &Path,
    runtime_receipt: Option<&Path>,
) -> Result<(Lock, String), String> {
    let (lock, sha) = read_lock(lock_path)?;
    let root = &root.canonicalize().map_err(io_err)?;
    let expected = read_receipt(root, runtime_receipt).map_err(|e| {
        format!("missing or unsafe trusted install receipt; run install-runtime: {e}")
    })?;
    if expected != binding(root, &sha, false)?.as_bytes() {
        return Err("runtime tree or lock changed since installation".into());
    }
    verify_file(&root.join("bin/pw.x"), &lock.pwx_sha256)?;
    Ok((lock, sha))
}

fn file_url(path: &Path) -> String {
    let mut url = String::from("file://");
    for &b in path.as_os_str().as_encoded_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            url.push(b as char);
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url
}

pub fn install_runtime(
    lock_path: &Path,
    trusted: &str,
    env: &Path,
    bin: &Path,
    runtime_receipt: Option<&Path>,
) -> Result<String, String> {
    let (lock, sha) = read_lock(lock_path)?;
    if trusted != sha {
        return Err("untrusted runtime lock digest".into());
    }
    if env.try_exists().map_err(io_err)? {
        return Err("install into a new environment prefix".into());
    }
    let bin = std::path::absolute(bin).map_err(io_err)?;
    micromamba(&lock, &bin)?;
    let stage = private_dir(&std::env::temp_dir())?;
    let dir = stage.path().canonicalize().map_err(io_err)?;
    let mut explicit = String::from("@EXPLICIT\n");
    for p in &lock.packages {
        let path = dir.join(filename(p)?);
        download(&p.url, &path)?;
        verify_file(&path, &p.sha256)?;
        explicit.push_str(&format!("{}#{}\n", file_url(&path), p.md5));
    }
    let spec = dir.join("explicit.txt");
    write_new(&spec, explicit.as_bytes())?;
    fs::create_dir_all(parent(env)).map_err(io_err)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(env)
        .map_err(io_err)?;
    // Conda embeds the final prefix: install in place, never reuse a cache,
    // and publish the trusted receipt only once the entire tree is sealed.
    let root = env.canonicalize().map_err(io_err)?;
    verify_file(&bin, &lock.micromamba_linux_64_sha256)?;
    checked(
        Command::new(bin)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &dir)
            .env("MAMBA_ROOT_PREFIX", dir.join("root"))
            .args([
                "create",
                "--no-rc",
                "--offline",
                "--always-copy",
                "-y",
                "-p",
            ])
            .arg(&root)
            .arg("--file")
            .arg(&spec),
    )?;
    verify_file(&root.join("bin/pw.x"), &lock.pwx_sha256)?;
    if runtime_receipt.is_some() {
        // A service user must be able to traverse and hash a root-installed prefix.
        fs::set_permissions(&root, Permissions::from_mode(0o555)).map_err(io_err)?;
    }
    let stamp = binding(&root, &sha, true)?;
    write_receipt(&root, runtime_receipt, &stamp)?;
    Ok(sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_qe_lock_package_metadata() {
        // Exact qe record from calcum-runtimes/envs/qe-7.2/lock.json.
        let package: Package = parse_json(
            br#"{
            "build": "hac89879_4",
            "license": "GPL-2.0-only",
            "md5": "10784071c2a64836351e15eb911f98ff",
            "name": "qe",
            "sha256": "b67da476a743112351a88e12f804a97fbac6fa9895e683f8482ef8bc0b93b7e6",
            "size": 73162999,
            "subdir": "linux-64",
            "url": "https://conda.anaconda.org/conda-forge/linux-64/qe-7.2-hac89879_4.conda",
            "version": "7.2"
        }"#,
        )
        .unwrap();
        assert_eq!(filename(&package).unwrap(), "qe-7.2-hac89879_4.conda");
        assert_eq!(package.build.as_deref(), Some("hac89879_4"));
        assert_eq!(package.license.as_deref(), Some("GPL-2.0-only"));
        assert_eq!(package.size, Some(73162999));
        assert_eq!(package.subdir.as_deref(), Some("linux-64"));
    }

    #[test]
    fn shared_receipt_replaces_atomically_and_checks_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let path = root.join("qe.receipt");
        let read = || read_receipt(root, Some(&path));
        assert!(read().is_err());
        write_new(&path, b"old").unwrap();
        let old = File::open(&path).unwrap();
        write_receipt(root, Some(&path), "sealed").unwrap();
        assert_eq!(bounded(old, 256).unwrap(), b"old");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        for mode in [0o644, 0o600, 0o444, 0o400] {
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            assert_eq!(read().unwrap(), b"sealed");
        }
        let link = root.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_receipt(root, Some(&link)).is_err());
        assert!(read_receipt(root, Some(root)).is_err());
        for mode in [0o664, 0o646] {
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            assert!(read().is_err());
        }
    }

    #[test]
    fn shared_receipt_binds_the_canonical_prefix_even_for_an_identical_tree() {
        let guard = private_dir(&std::env::temp_dir()).unwrap();
        let dir = guard.path().canonicalize().unwrap();
        let lock = dir.join("lock.json");
        let digest = sha256_prefixed(b"pw.x");
        let manifest = serde_json::json!({
            "schema_version": "1", "runtime_id": "qe", "runtime_class": "test",
            "engine": "qe-pw", "engine_version": "7.2", "pwx_sha256": digest,
            "micromamba_version": "2.3.2", "micromamba_linux_64_sha256": digest,
            "packages": [{
                "name": "qe", "version": "7.2", "sha256": digest, "md5": "0".repeat(32),
                "url": "https://conda.anaconda.org/conda-forge/linux-64/qe-7.2-test.conda"
            }]
        });
        write_new(&lock, manifest.to_string().as_bytes()).unwrap();
        let (_, sha) = read_lock(&lock).unwrap();
        // The prefix plus the two hashes can exceed the old 256-byte limit.
        let root = dir.join("a".repeat(160));
        let other = dir.join("b".repeat(160));
        for prefix in [&root, &other] {
            fs::create_dir_all(prefix.join("bin")).unwrap();
            write_new(&prefix.join("bin/pw.x"), b"pw.x").unwrap();
        }
        let stamp = binding(&root, &sha, true).unwrap();
        assert_eq!(binding(&other, &sha, true).unwrap(), stamp);
        let receipt = dir.join("etc/calcum-worker/qe-7.2.receipt");
        write_receipt(&root, Some(&receipt), &stamp).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join("etc")), 0o755);
        assert_eq!(mode(&dir.join("etc/calcum-worker")), 0o755);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(
            fs::read(&receipt).unwrap(),
            [root.as_os_str().as_encoded_bytes(), b"\n", stamp.as_bytes()].concat()
        );
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        verify_runtime(&alias, &lock, Some(&receipt)).unwrap();
        let copied = dir.join("copied.receipt");
        fs::copy(&receipt, &copied).unwrap();
        assert!(matches!(
            verify_runtime(&other, &lock, Some(&copied)),
            Err(e) if e.contains("prefix mismatch")
        ));
        for prefix in [&root, &other] {
            fs::set_permissions(prefix, Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(prefix.join("bin"), Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn receipt_binds_libraries_symlinks_and_lock() {
        let guard = private_dir(&std::env::temp_dir()).unwrap();
        let root = guard.path();
        let library = root.join("libmpi.so.1");
        write_new(&library, b"original").unwrap();
        std::os::unix::fs::symlink("libmpi.so.1", root.join("libmpi.so")).unwrap();
        let stamp = binding(root, "lock1", true).unwrap();
        assert_eq!(binding(root, "lock1", false).unwrap(), stamp);
        assert_ne!(binding(root, "lock2", false).unwrap(), stamp);
        fs::set_permissions(&library, Permissions::from_mode(0o600)).unwrap();
        assert!(binding(root, "lock1", false).is_err());
        fs::write(&library, b"modified").unwrap();
        assert_ne!(binding(root, "lock1", true).unwrap(), stamp);
        fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("..", root.join("outside")).unwrap();
        assert!(binding(root, "lock1", true).is_err());
        fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn reject_shell_versions_and_corrupt_packages() {
        assert!(version_ok("2.3.2-0"));
        for v in ["1.2.3;exit", "1.2.3\n", "$(id)", "../2.3.4"] {
            assert!(!version_ok(v));
        }
        let d = private_dir(&std::env::temp_dir()).unwrap();
        let p = d.path().join("test.conda");
        write_new(&p, b"corrupt").unwrap();
        assert!(verify_file(&p, &sha256_prefixed(b"expected")).is_err());
    }
}
