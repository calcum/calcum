//! Linux I/O and job validation shared by the entrypoint and signing host.
mod json;
pub mod result;
use calcum_core::jcs::{sha256_prefixed, to_jcs_bytes};
use calcum_core::qe_pw::validate_qe_scf;
use calcum_core::types::{ProtocolSpec, UpfHeaderMeta, WorkUnitSpec};
pub use json::{MAX_JSON, parse_json};
use rustix::fs::{CWD, Mode, OFlags, openat};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn directory(path: &Path) -> io::Result<File> {
    Ok(openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

pub fn regular_at(dir: impl AsFd, path: &Path) -> io::Result<File> {
    let file: File = openat(
        dir,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into();
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::other("not a single-link regular file"));
    }
    Ok(file)
}

pub fn bounded(file: File, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!("file exceeds {limit} bytes"));
    }
    Ok(bytes)
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    bounded(
        regular_at(CWD, path).map_err(|e| format!("{}: {e}", path.display()))?,
        limit,
    )
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    parse_json(&read_bounded(path, MAX_JSON)?).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    File::create_new(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub struct Job {
    pub protocol: ProtocolSpec,
    pub wu: WorkUnitSpec,
    pub protocol_bytes: Vec<u8>,
    pub manifest: Vec<u8>,
    pub wid: String,
}

impl Job {
    pub fn load(protocol_path: &Path, workunit_path: &Path) -> Result<Self, String> {
        let p: Value = read_json(protocol_path)?;
        let w: Value = read_json(workunit_path)?;
        let protocol = serde_json::from_value(p.clone()).map_err(|e| e.to_string())?;
        let wu: WorkUnitSpec = serde_json::from_value(w.clone()).map_err(|e| e.to_string())?;
        validate_qe_scf(&protocol, &wu).map_err(|e| format!("{e:?}"))?;
        // Hash the original map: missing optional fields must not turn into nulls.
        let protocol_bytes = to_jcs_bytes(&p).map_err(|e| e.to_string())?;
        let manifest = to_jcs_bytes(&w).map_err(|e| e.to_string())?;
        if wu.protocol_id != sha256_prefixed(&protocol_bytes) {
            return Err("workunit.protocol_id mismatch".into());
        }
        if manifest.len().max(protocol_bytes.len()) as u64 > MAX_JSON {
            return Err("oversized canonical manifest".into());
        }
        // Generate the host input from exactly the staged numbers. In particular,
        // JCS maps -0.0 to 0; otherwise the entrypoint renders different bytes.
        Ok(Self {
            protocol: parse_json(&protocol_bytes)?,
            wu: parse_json(&manifest)?,
            protocol_bytes,
            wid: sha256_prefixed(&manifest),
            manifest,
        })
    }

    pub fn upfs(&self, source: &Path, stage: Option<&Path>) -> Result<Vec<UpfHeaderMeta>, String> {
        use std::os::unix::fs::PermissionsExt;
        let dir = directory(source).map_err(|e| e.to_string())?;
        let mut headers = Vec::new();
        for (el, pin) in &self.protocol.upf_by_element {
            if !calcum_core::qe_pw::valid_upf_filename(&pin.filename) {
                return Err("invalid UPF basename".into());
            }
            let file = regular_at(&dir, Path::new(&pin.filename))
                .map_err(|e| format!("{}: {e}", pin.filename))?;
            let bytes = bounded(file, 64 * 1024 * 1024)?;
            if sha256_prefixed(&bytes) != pin.sha256 {
                return Err(format!("UPF hash mismatch: {el}"));
            }
            headers.push(upf_header(
                &bytes,
                el,
                &self.protocol.functional,
                &pin.sha256,
            )?);
            if let Some(stage) = stage {
                let path = stage.join(&pin.filename);
                write_new(&path, &bytes)?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(headers)
    }
}

fn upf_header(
    bytes: &[u8],
    expected_el: &str,
    expected_xc: &str,
    digest: &str,
) -> Result<UpfHeaderMeta, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let doc = roxmltree::Document::parse(text).map_err(|e| format!("UPF XML: {e}"))?;
    if !doc.root_element().has_tag_name("UPF") {
        return Err("expected UPF document".into());
    }
    let mut headers = doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name("PP_HEADER"));
    let node = headers.next().ok_or("missing PP_HEADER")?;
    if headers.next().is_some() {
        return Err("duplicate PP_HEADER".into());
    }
    let attr = |name| {
        node.attribute(name)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("missing UPF {name}"))
    };
    let element = attr("element")?;
    let raw = attr("functional")?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    let functional = match raw.as_str() {
        "SLA PW PBX PBC" | "SLA-PW-PBX-PBC" => "PBE",
        other => other,
    };
    let z_valence = attr("z_valence")?
        .replace(['D', 'd'], "E")
        .parse::<f64>()
        .map_err(|_| "invalid valence")?;
    if !z_valence.is_finite()
        || z_valence <= 0.0
        || element != expected_el
        || !functional.eq_ignore_ascii_case(expected_xc)
    {
        return Err("invalid UPF valence, element or functional".into());
    }
    Ok(UpfHeaderMeta {
        element: element.into(),
        functional: functional.into(),
        pseudo_type: attr("pseudo_type")?.into(),
        z_valence,
        sha256: digest.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upf_requires_real_matching_attributes() {
        let xml = "<UPF><!-- element='X' --><PP_HEADER element = 'Ni' functional=' SLA  PW PBX PBC ' z_valence='10' pseudo_type='PAW'/></UPF>";
        let check = |s: &str| upf_header(s.as_bytes(), "Ni", "PBE", "hash");
        assert_eq!(check(xml).unwrap().z_valence, 10.0);
        for (a, b) in [
            ("Ni", "O"),
            ("10", "NaN"),
            ("10", "0"),
            ("PBX", "XXX"),
            ("pseudo_type", "other"),
        ] {
            assert!(check(&xml.replace(a, b)).is_err());
        }
    }
}
