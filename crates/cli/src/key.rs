use calcum_core::crypto::{ALG_HYBRID_ED25519_MLDSA65, HybridKeypair};
use calcum_entry::{bounded, parse_json, regular_at};
use rustix::fs::CWD;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalKeyFile {
    key_alg: String,
    ed25519_seed_hex: String,
    mldsa65_seed_hex: String,
}

pub(crate) fn private(f: &File, mode: u32) -> Result<(), String> {
    let meta = f.metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid has no preconditions or failure return.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != mode {
        return Err(format!(
            "expected user-owned private path with mode {mode:o}"
        ));
    }
    Ok(())
}

/// Check the descriptor returned by regular_at, not metadata from a second lookup.
pub(crate) fn trusted_file(file: &File, forbidden: u32) -> Result<(), String> {
    let meta = file.metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid has no preconditions or failure return.
    let euid = unsafe { libc::geteuid() };
    if (meta.uid() != 0 && meta.uid() != euid) || meta.mode() & forbidden != 0 {
        return Err(format!(
            "expected root or user ownership and no {forbidden:04o} permission bits"
        ));
    }
    Ok(())
}

// Linux POSIX ACL v2: little-endian version followed by (tag, perms, id)
// entries in canonical order. Only one named user is permitted, and no groups.
const CREDENTIAL_ACL_SIZE: usize = 4 + 5 * 8;

fn parse_credential_acl(bytes: &[u8], euid: u32) -> Result<u16, &'static str> {
    const NO_ID: u32 = u32::MAX;
    const INVALID: &str = "invalid or unsafe credential ACL";
    if bytes.len() != CREDENTIAL_ACL_SIZE || bytes[..4] != 2u32.to_le_bytes() {
        return Err(INVALID);
    }
    let entries: [_; 5] = std::array::from_fn(|i| {
        let e = &bytes[4 + i * 8..];
        (
            u16::from_le_bytes([e[0], e[1]]),
            u16::from_le_bytes([e[2], e[3]]),
            u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
        )
    });
    match entries {
        [
            (0x01, owner @ (0o4 | 0o6), NO_ID), // USER_OBJ
            (0x02, 0o4, uid),                   // USER
            (0x04, 0, NO_ID),                   // GROUP_OBJ
            (0x10, 0o4, NO_ID),                 // MASK
            (0x20, 0, NO_ID),                   // OTHER
        ] if uid == euid => Ok(owner),
        _ => Err(INVALID),
    }
}

fn check_credential_acl(file: &File) -> Result<(), String> {
    // A longer ACL fails with ERANGE rather than returning a valid-looking prefix.
    let mut bytes = [0u8; CREDENTIAL_ACL_SIZE];
    // SAFETY: the file and NUL-terminated name are live, and the buffer is
    // writable for the supplied length.
    let n = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(format!("credential ACL: {}", io::Error::last_os_error()));
    }
    // SAFETY: geteuid has no preconditions or failure return.
    let euid = unsafe { libc::geteuid() };
    // USER_OBJ must still agree with the read-only owner bits from fstat.
    if parse_credential_acl(&bytes[..n as usize], euid)? != 0o4 {
        return Err("writable credential owner ACL".into());
    }
    Ok(())
}

/// Never create or modify a provisioned identity (e.g. systemd LoadCredential).
pub fn load_existing_key(path: &Path) -> Result<HybridKeypair, String> {
    let file = regular_at(CWD, path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o777 == 0o440 {
        // systemd v257: the apparent group read bit can be the ACL mask.
        check_credential_acl(&file)?;
    } else {
        trusted_file(&file, 0o077)?;
    }
    decode_key(file)
}

pub fn load_or_create_local_key(path: &Path) -> Result<HybridKeypair, String> {
    match regular_at(CWD, path) {
        Ok(file) => {
            trusted_file(&file, 0o077)?;
            return decode_key(file);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = Path::new(path.file_name().ok_or("invalid key filename")?);
    let dir = crate::cas::pinned_dir(parent, Some(0o700)).map_err(|e| e.to_string())?;
    private(&dir, 0o700)?;
    let key = LocalKeyFile {
        key_alg: ALG_HYBRID_ED25519_MLDSA65.into(),
        ed25519_seed_hex: hex::encode(rand::random::<[u8; 32]>()),
        mldsa65_seed_hex: hex::encode(rand::random::<[u8; 32]>()),
    };
    let data = serde_json::to_vec(&key).map_err(|e| e.to_string())?;
    crate::cas::publish(&dir, name, &data).map_err(|e| e.to_string())?;
    let file = regular_at(&dir, name).map_err(|e| e.to_string())?;
    private(&file, 0o600)?;
    decode_key(file)
}

fn decode_key(file: File) -> Result<HybridKeypair, String> {
    let k: LocalKeyFile = parse_json(&bounded(file, 4096)?).map_err(|_| "invalid key file")?;
    if k.key_alg != ALG_HYBRID_ED25519_MLDSA65 {
        return Err("unsupported key algorithm".into());
    }
    let decode = |s: String| {
        hex::decode(s)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("invalid key seed")
    };
    Ok(HybridKeypair::from_seeds(
        decode(k.ed25519_seed_hex)?,
        decode(k.mldsa65_seed_hex)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const SERVICE_UID: u32 = 1234;
    const SYSTEMD_ACL: [(u16, u16, u32); 5] = [
        (0x01, 4, u32::MAX),
        (0x02, 4, SERVICE_UID),
        (0x04, 0, u32::MAX),
        (0x10, 4, u32::MAX),
        (0x20, 0, u32::MAX),
    ];

    fn acl_bytes(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut bytes = 2u32.to_le_bytes().to_vec();
        for (tag, perms, id) in entries {
            bytes.extend(tag.to_le_bytes());
            bytes.extend(perms.to_le_bytes());
            bytes.extend(id.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn systemd_v257_acl_allows_only_the_service_uid() {
        let bytes = acl_bytes(&SYSTEMD_ACL);
        assert_eq!(parse_credential_acl(&bytes, SERVICE_UID), Ok(4));
        assert!(parse_credential_acl(&bytes, SERVICE_UID + 1).is_err());
        for (index, tag) in [(2, 0x02), (3, 0x08)] {
            let mut acl = SYSTEMD_ACL.to_vec();
            acl.insert(index, (tag, 4, SERVICE_UID + 1));
            assert!(parse_credential_acl(&acl_bytes(&acl), SERVICE_UID).is_err());
        }
        let mut acl = SYSTEMD_ACL;
        acl[1].0 = 0x08; // Named group instead of the service user.
        assert!(parse_credential_acl(&acl_bytes(&acl), SERVICE_UID).is_err());
    }

    #[test]
    fn credential_acl_rejects_group_other_and_writable_grants() {
        for (index, perms) in [(0, 5), (1, 6), (2, 4), (3, 6), (4, 4)] {
            let mut acl = SYSTEMD_ACL;
            acl[index].1 = perms;
            assert!(parse_credential_acl(&acl_bytes(&acl), SERVICE_UID).is_err());
        }
    }

    #[test]
    fn credential_acl_rejects_malformed_xattrs() {
        let mut bytes = acl_bytes(&SYSTEMD_ACL);
        for len in 0..bytes.len() {
            assert!(parse_credential_acl(&bytes[..len], SERVICE_UID).is_err());
        }
        bytes[0] = 1;
        assert!(parse_credential_acl(&bytes, SERVICE_UID).is_err());
        let mut acl = SYSTEMD_ACL;
        acl[2] = acl[1]; // Duplicate USER, missing GROUP_OBJ.
        assert!(parse_credential_acl(&acl_bytes(&acl), SERVICE_UID).is_err());
    }

    #[test]
    fn credential_reads_do_not_create_or_require_private_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("credentials");
        let path = dir.join("local.key");
        assert!(load_existing_key(&path).is_err());
        assert!(!dir.exists());
        let original = load_or_create_local_key(&path).unwrap().public_key();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let loaded = load_existing_key(&path).unwrap().public_key();
        assert_eq!(loaded.worker_id().unwrap(), original.worker_id().unwrap());
        assert!(load_or_create_local_key(&path).is_ok());
        assert!(load_or_create_local_key(&dir.join("new")).is_err());
        assert!(!dir.join("new").exists());
        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        assert!(load_existing_key(&link).is_err());
        assert!(load_existing_key(&dir).is_err());
        for mode in [0o440, 0o640, 0o604, 0o620, 0o601] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(load_existing_key(&path).is_err());
            assert!(load_or_create_local_key(&path).is_err());
        }
    }

    #[test]
    fn first_use_race_has_one_private_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("private/key");
        let identity = || {
            load_or_create_local_key(&file)
                .unwrap()
                .public_key()
                .worker_id()
                .unwrap()
        };
        std::thread::scope(|s| {
            let a = s.spawn(identity);
            let b = s.spawn(identity);
            assert_eq!(a.join().unwrap(), b.join().unwrap());
        });
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        fs::write(
            &file,
            br#"{"key_alg":"wrong","ed25519_seed_hex":"","mldsa65_seed_hex":""}"#,
        )
        .unwrap();
        assert!(load_or_create_local_key(&file).is_err());
    }
}
