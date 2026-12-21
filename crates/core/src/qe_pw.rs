//! Quantum ESPRESSO 7.2 (`qe-pw` `scf`) validator, deterministic `pw.in` generator,
//! and strict XML (Hartree) + `pw.out` (Rydberg) parser (`no_std + alloc`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use libm::fabs;

use crate::types::{ProtocolSpec, QeObservables, WorkUnitSpec};

// Exact QE 7.2 / CODATA unit conversions (SPEC.md Section 5)
pub const HA_TO_EV: f64 = 27.211_386_245_988;
pub const HA_PER_BOHR_TO_EV_PER_A: f64 = 51.422_086_190_832_32;
pub const HA_PER_BOHR3_TO_KBAR: f64 = 294_210.156_97;
pub const RY_TO_EV: f64 = 13.605_693_122_994;
pub const RY_PER_BOHR_TO_EV_PER_A: f64 = 25.711_043_095_416_16;
pub const BOHR_TO_ANG: f64 = 0.529_177_210_903;

// XML vs pw.out cross-file tolerances (SPEC.md Section 5)
pub const XML_STDOUT_ENERGY_TOL_EV: f64 = 1.0e-5;
pub const XML_STDOUT_FORCE_TOL_EV_A: f64 = 1.0e-4;
pub const XML_STDOUT_STRESS_TOL_KBAR: f64 = 0.01;
pub const CELL_MATCH_TOL_ANG: f64 = 1.0e-6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QeError {
    Validation(String),
    XmlParse(String),
    StdoutParse(String),
    ConsistencyMismatch(String),
    NotConverged,
}

fn atomic_mass(element: &str) -> Result<f64, QeError> {
    match element {
        "H" => Ok(1.008),
        "Li" => Ok(6.94),
        "Be" => Ok(9.0122),
        "B" => Ok(10.81),
        "C" => Ok(12.011),
        "N" => Ok(14.007),
        "O" => Ok(15.999),
        "F" => Ok(18.998),
        "Na" => Ok(22.990),
        "Mg" => Ok(24.305),
        "Al" => Ok(26.982),
        "Si" => Ok(28.085),
        "Cl" => Ok(35.45),
        "K" => Ok(39.098),
        "Ca" => Ok(40.078),
        "Ti" => Ok(47.867),
        "V" => Ok(50.942),
        "Cr" => Ok(51.996),
        "Mn" => Ok(54.938),
        "Fe" => Ok(55.845),
        "Co" => Ok(58.933),
        "Ni" => Ok(58.693),
        "Cu" => Ok(63.546),
        "Sr" => Ok(87.62),
        "Y" => Ok(88.906),
        "Nb" => Ok(92.906),
        "Mo" => Ok(95.95),
        "Pd" => Ok(106.42),
        "Ba" => Ok(137.327),
        "La" => Ok(138.905),
        "Nd" => Ok(144.242),
        "Pt" => Ok(195.084),
        "Pb" => Ok(207.2),
        other => Err(QeError::Validation(format!("unsupported element mass: {other}"))),
    }
}

/// Compute 3x3 determinant of row-vector cell matrix.
pub fn cell_volume_signed(c: &[[f64; 3]; 3]) -> f64 {
    c[0][0] * (c[1][1] * c[2][2] - c[1][2] * c[2][1])
        - c[0][1] * (c[1][0] * c[2][2] - c[1][2] * c[2][0])
        + c[0][2] * (c[1][0] * c[2][1] - c[1][1] * c[2][0])
}

/// Parse a simple canonical chemical formula such as `LaBa2Ni2O5F2` or `NiO` into element counts.
pub fn parse_formula(formula: &str) -> Result<BTreeMap<String, u32>, QeError> {
    let bytes = formula.as_bytes();
    let mut i = 0;
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    while i < bytes.len() {
        if !bytes[i].is_ascii_uppercase() {
            return Err(QeError::Validation(format!("invalid formula syntax: {formula}")));
        }
        let start = i;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_lowercase() {
            i += 1;
        }
        let el = &formula[start..i];
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let count: u32 = if num_start == i {
            1
        } else {
            formula[num_start..i]
                .parse()
                .map_err(|_| QeError::Validation(format!("invalid count in formula: {formula}")))?
        };
        if count == 0 {
            return Err(QeError::Validation(format!("zero stoichiometry in formula: {formula}")));
        }
        *counts.entry(el.to_string()).or_insert(0) += count;
    }
    if counts.is_empty() {
        return Err(QeError::Validation(String::from("empty formula_canonical")));
    }
    Ok(counts)
}

/// Validate all cross-field invariants between `protocol` and `wu` (SPEC.md Section 4).
pub fn validate_qe_scf(protocol: &ProtocolSpec, wu: &WorkUnitSpec) -> Result<(), QeError> {
    if protocol.engine != "qe-pw" || wu.engine != "qe-pw" {
        return Err(QeError::Validation(String::from("engine must be qe-pw")));
    }
    if wu.task != "scf" {
        return Err(QeError::Validation(String::from("Milestone 1 supports task=scf only")));
    }
    if protocol.nspin != 1 && protocol.nspin != 2 {
        return Err(QeError::Validation(String::from("nspin must be 1 or 2")));
    }
    if !protocol.ecutwfc_ry.is_finite() || protocol.ecutwfc_ry <= 0.0
        || !protocol.ecutrho_ry.is_finite() || protocol.ecutrho_ry < 4.0 * protocol.ecutwfc_ry
        || !protocol.conv_thr_ry.is_finite() || protocol.conv_thr_ry <= 0.0
        || !protocol.mixing_beta.is_finite() || protocol.mixing_beta <= 0.0 || protocol.mixing_beta > 1.0
    {
        return Err(QeError::Validation(String::from("invalid protocol numerical parameters")));
    }
    if !wu.parameters.tprnfor || !wu.parameters.tstress {
        return Err(QeError::Validation(String::from("tprnfor and tstress must be true for Milestone 1 scf")));
    }
    if wu.parameters.kgrid.iter().any(|&k| k == 0) || wu.parameters.kshift.iter().any(|&s| s > 1) {
        return Err(QeError::Validation(String::from("invalid kgrid or kshift")));
    }

    let st = &wu.structure;
    if st.formula_units_per_cell == 0 {
        return Err(QeError::Validation(String::from("formula_units_per_cell must be >= 1")));
    }
    if st.cell_convention != "row_vectors_angstrom" || st.coord_convention != "fractional_wrapped_0_1" {
        return Err(QeError::Validation(String::from("unsupported cell or coordinate convention")));
    }
    for row in &st.cell_ang {
        if row.iter().any(|x| !x.is_finite()) {
            return Err(QeError::Validation(String::from("non-finite cell_ang value")));
        }
    }
    let vol = cell_volume_signed(&st.cell_ang);
    if !vol.is_finite() || vol <= 1.0e-6 {
        return Err(QeError::Validation(String::from("cell_ang must be right-handed with positive volume")));
    }

    let mut sp_map: BTreeMap<&str, &crate::types::SpeciesSpec> = BTreeMap::new();
    for sp in &st.species {
        if sp.species.is_empty() || sp.species.len() > 6 || !sp.species.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(QeError::Validation(format!("invalid species label: {}", sp.species)));
        }
        if sp_map.insert(sp.species.as_str(), sp).is_some() {
            return Err(QeError::Validation(format!("duplicate species label: {}", sp.species)));
        }
        atomic_mass(&sp.element)?;
        let pin = protocol
            .upf_by_element
            .get(&sp.element)
            .ok_or_else(|| QeError::Validation(format!("missing protocol UPF for element {}", sp.element)))?;
        if pin.upf_id != sp.upf_id {
            return Err(QeError::Validation(format!(
                "species {} upf_id {} does not match protocol {}",
                sp.species, sp.upf_id, pin.upf_id
            )));
        }
        if !sp.starting_magnetization.is_finite() || fabs(sp.starting_magnetization) > 1.0 {
            return Err(QeError::Validation(format!("invalid starting_magnetization on {}", sp.species)));
        }
        if protocol.nspin == 1 && sp.starting_magnetization != 0.0 {
            return Err(QeError::Validation(format!(
                "nspin=1 forbids nonzero starting_magnetization on {}",
                sp.species
            )));
        }
    }

    if st.sites.is_empty() {
        return Err(QeError::Validation(String::from("structure has zero sites")));
    }
    let mut site_ids: BTreeSet<&str> = BTreeSet::new();
    let mut actual_counts: BTreeMap<String, u32> = BTreeMap::new();
    for site in &st.sites {
        if !site_ids.insert(site.site_id.as_str()) {
            return Err(QeError::Validation(format!("duplicate site_id: {}", site.site_id)));
        }
        let sp = sp_map
            .get(site.species.as_str())
            .ok_or_else(|| QeError::Validation(format!("undeclared species {} on {}", site.species, site.site_id)))?;
        for &x in &site.frac {
            if !x.is_finite() || x < 0.0 || x >= 1.0 {
                return Err(QeError::Validation(format!(
                    "fractional coord out of [0, 1) on {}",
                    site.site_id
                )));
            }
        }
        *actual_counts.entry(sp.element.clone()).or_insert(0) += 1;
    }

    let expected_fu = parse_formula(&st.formula_canonical)?;
    let mut expected_cell: BTreeMap<String, u32> = BTreeMap::new();
    for (el, cnt) in expected_fu {
        let total = cnt
            .checked_mul(st.formula_units_per_cell)
            .ok_or_else(|| QeError::Validation(String::from("stoichiometry overflow")))?;
        expected_cell.insert(el, total);
    }
    if actual_counts != expected_cell {
        return Err(QeError::Validation(String::from(
            "site stoichiometry does not match formula_canonical * formula_units_per_cell",
        )));
    }
    Ok(())
}

/// Deterministically generate Quantum ESPRESSO 7.2 `pw.in` from validated `protocol` and `wu`.
pub fn generate_pw_in(protocol: &ProtocolSpec, wu: &WorkUnitSpec) -> Result<String, QeError> {
    validate_qe_scf(protocol, wu)?;
    let st = &wu.structure;
    let p = &wu.parameters;
    let mut out = String::new();

    writeln!(out, "&CONTROL").unwrap();
    writeln!(out, "  calculation = 'scf'").unwrap();
    writeln!(out, "  restart_mode = '{}'", protocol.restart_mode).unwrap();
    writeln!(out, "  prefix = 'calcum'").unwrap();
    writeln!(out, "  outdir = '/work'").unwrap();
    writeln!(out, "  pseudo_dir = '/upf'").unwrap();
    writeln!(out, "  disk_io = '{}'", protocol.disk_io).unwrap();
    writeln!(out, "  wf_collect = {}", if protocol.wf_collect { ".true." } else { ".false." }).unwrap();
    writeln!(out, "  tprnfor = .true.").unwrap();
    writeln!(out, "  tstress = .true.").unwrap();
    writeln!(out, "/").unwrap();

    writeln!(out, "&SYSTEM").unwrap();
    writeln!(out, "  ibrav = 0").unwrap();
    writeln!(out, "  nat = {}", st.sites.len()).unwrap();
    writeln!(out, "  ntyp = {}", st.species.len()).unwrap();
    writeln!(out, "  ecutwfc = {:.6}", protocol.ecutwfc_ry).unwrap();
    writeln!(out, "  ecutrho = {:.6}", protocol.ecutrho_ry).unwrap();
    writeln!(out, "  occupations = '{}'", protocol.occupations).unwrap();
    if let Some(ref sm) = protocol.smearing {
        writeln!(out, "  smearing = '{sm}'").unwrap();
    }
    if let Some(dg) = protocol.degauss_ry {
        writeln!(out, "  degauss = {:.6}", dg).unwrap();
    }
    writeln!(out, "  nspin = {}", protocol.nspin).unwrap();
    if protocol.nspin == 2 {
        for (idx, sp) in st.species.iter().enumerate() {
            writeln!(out, "  starting_magnetization({}) = {:.6}", idx + 1, sp.starting_magnetization).unwrap();
        }
    }
    if protocol.tot_magnetization_mode != "unconstrained" {
        writeln!(out, "  tot_magnetization = {}", protocol.tot_magnetization_mode).unwrap();
    }
    if protocol.nbnd_policy != "qe_default" {
        writeln!(out, "  nbnd = {}", protocol.nbnd_policy).unwrap();
    }
    writeln!(out, "  nosym = {}", if protocol.nosym { ".true." } else { ".false." }).unwrap();
    writeln!(out, "  noinv = {}", if protocol.noinv { ".true." } else { ".false." }).unwrap();
    writeln!(out, "/").unwrap();

    writeln!(out, "&ELECTRONS").unwrap();
    writeln!(out, "  conv_thr = {:.6e}", protocol.conv_thr_ry).unwrap();
    writeln!(out, "  electron_maxstep = {}", p.electron_maxstep).unwrap();
    writeln!(out, "  mixing_mode = '{}'", protocol.mixing_mode).unwrap();
    writeln!(out, "  mixing_beta = {:.6}", protocol.mixing_beta).unwrap();
    writeln!(out, "  diagonalization = '{}'", protocol.diagonalization).unwrap();
    writeln!(out, "  startingwfc = '{}'", protocol.startingwfc).unwrap();
    writeln!(out, "  startingpot = '{}'", protocol.startingpot).unwrap();
    writeln!(out, "/").unwrap();

    writeln!(out, "ATOMIC_SPECIES").unwrap();
    for sp in &st.species {
        let mass = atomic_mass(&sp.element)?;
        let upf = &protocol.upf_by_element[&sp.element];
        writeln!(out, "  {} {:.4} {}", sp.species, mass, upf.filename).unwrap();
    }

    writeln!(out, "CELL_PARAMETERS (angstrom)").unwrap();
    for row in &st.cell_ang {
        writeln!(out, "  {:.8} {:.8} {:.8}", row[0], row[1], row[2]).unwrap();
    }

    writeln!(out, "ATOMIC_POSITIONS (crystal)").unwrap();
    for site in &st.sites {
        writeln!(out, "  {} {:.8} {:.8} {:.8}", site.species, site.frac[0], site.frac[1], site.frac[2]).unwrap();
    }

    writeln!(out, "K_POINTS (automatic)").unwrap();
    writeln!(
        out,
        "  {} {} {} {} {} {}",
        p.kgrid[0], p.kgrid[1], p.kgrid[2], p.kshift[0], p.kshift[1], p.kshift[2]
    )
    .unwrap();

    if let Some(ref proj) = protocol.hubbard_projector {
        let mut hub_lines: Vec<String> = Vec::new();
        for sp in &st.species {
            if let Some(term) = protocol.hubbard_terms_by_element.get(&sp.element) {
                hub_lines.push(format!("  U {}-{} {:.6}", sp.species, term.manifold, term.u_ev));
            }
        }
        if !hub_lines.is_empty() {
            writeln!(out, "HUBBARD ({proj})").unwrap();
            for line in hub_lines {
                writeln!(out, "{line}").unwrap();
            }
        }
    }

    Ok(out)
}

fn parse_f64_list(text: &str) -> Result<Vec<f64>, QeError> {
    let mut vals = Vec::new();
    for tok in text.split_whitespace() {
        let v: f64 = tok
            .parse()
            .map_err(|_| QeError::XmlParse(format!("invalid float token in XML: {tok}")))?;
        if !v.is_finite() {
            return Err(QeError::XmlParse(String::from("non-finite float in XML")));
        }
        vals.push(v);
    }
    Ok(vals)
}

fn parse_stdout_final_energy_ev(stdout: &str) -> Result<f64, QeError> {
    let mut last_ry: Option<f64> = None;
    for line in stdout.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("!    total energy") {
            if let Some((_, rhs)) = rest.split_once('=') {
                if let Some(tok) = rhs.split_whitespace().next() {
                    let ry: f64 = tok
                        .parse()
                        .map_err(|_| QeError::StdoutParse(format!("invalid Ry energy: {tok}")))?;
                    last_ry = Some(ry);
                }
            }
        }
    }
    last_ry
        .map(|ry| ry * RY_TO_EV)
        .ok_or_else(|| QeError::StdoutParse(String::from("missing '!    total energy' line in pw.out")))
}

fn parse_stdout_final_forces_ev_a(stdout: &str, nat: usize) -> Result<Vec<[f64; 3]>, QeError> {
    let lines: Vec<&str> = stdout.lines().collect();
    let mut last_block: Option<Vec<[f64; 3]>> = None;
    let mut i = 0;
    while i < lines.len() {
        if lines[i].contains("Forces acting on atoms") {
            let mut forces = Vec::new();
            let mut j = i + 1;
            while j < lines.len() && forces.len() < nat {
                let l = lines[j].trim();
                if l.starts_with("atom ") && l.contains("force =") {
                    if let Some((_, rhs)) = l.split_once("force =") {
                        let nums: Vec<f64> = rhs
                            .split_whitespace()
                            .take(3)
                            .map(|t| t.parse::<f64>())
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|_| QeError::StdoutParse(String::from("invalid stdout force value")))?;
                        if nums.len() == 3 {
                            forces.push([
                                nums[0] * RY_PER_BOHR_TO_EV_PER_A,
                                nums[1] * RY_PER_BOHR_TO_EV_PER_A,
                                nums[2] * RY_PER_BOHR_TO_EV_PER_A,
                            ]);
                        }
                    }
                }
                j += 1;
            }
            if forces.len() == nat {
                last_block = Some(forces);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    last_block.ok_or_else(|| QeError::StdoutParse(String::from("missing final force block in pw.out")))
}

fn parse_stdout_final_stress_kbar(stdout: &str) -> Result<[[f64; 3]; 3], QeError> {
    let lines: Vec<&str> = stdout.lines().collect();
    let mut last_tensor: Option<[[f64; 3]; 3]> = None;
    for (idx, line) in lines.iter().enumerate() {
        if line.contains("total   stress  (Ry/bohr**3)") && idx + 3 < lines.len() {
            let mut mat = [[0.0; 3]; 3];
            let mut ok = true;
            for r in 0..3 {
                let toks: Vec<&str> = lines[idx + 1 + r].split_whitespace().collect();
                if toks.len() < 6 {
                    ok = false;
                    break;
                }
                for c in 0..3 {
                    match toks[3 + c].parse::<f64>() {
                        Ok(v) if v.is_finite() => mat[r][c] = v,
                        _ => ok = false,
                    }
                }
            }
            if ok {
                last_tensor = Some(mat);
            }
        }
    }
    last_tensor.ok_or_else(|| QeError::StdoutParse(String::from("missing final stress block in pw.out")))
}

fn parse_stdout_site_moments(stdout: &str, wu: &WorkUnitSpec) -> Result<BTreeMap<String, f64>, QeError> {
    let nat = wu.structure.sites.len();
    let lines: Vec<&str> = stdout.lines().collect();
    let mut last_moments: Option<Vec<f64>> = None;
    let mut i = 0;
    while i < lines.len() {
        if lines[i].contains("Magnetic moment per site") {
            let mut vals = Vec::new();
            let mut j = i + 1;
            while j < lines.len() && vals.len() < nat {
                let l = lines[j].trim();
                if l.starts_with("atom") {
                    if let Some((_, after_m)) = l.split_once("magn=").or_else(|| l.split_once("magn:")) {
                        if let Some(tok) = after_m.split_whitespace().next() {
                            let m: f64 = tok
                                .parse()
                                .map_err(|_| QeError::StdoutParse(format!("invalid moment: {tok}")))?;
                            vals.push(m);
                        }
                    }
                }
                j += 1;
            }
            if vals.len() == nat {
                last_moments = Some(vals);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let moments = last_moments.unwrap_or_else(|| alloc::vec![0.0; nat]);
    let mut map = BTreeMap::new();
    for (site, m) in wu.structure.sites.iter().zip(moments.into_iter()) {
        map.insert(site.site_id.clone(), m);
    }
    Ok(map)
}

/// Parse QE 7.2 `data-file-schema.xml` (Hartree units) and cross-check against `pw.out` (Rydberg units).
pub fn parse_qe_scf(xml_str: &str, stdout_str: &str, wu: &WorkUnitSpec) -> Result<QeObservables, QeError> {
    let doc = roxmltree::Document::parse(xml_str)
        .map_err(|e| QeError::XmlParse(format!("XML parse error: {e}")))?;

    let output = doc
        .descendants()
        .filter(|n| n.has_tag_name("output"))
        .last()
        .ok_or_else(|| QeError::XmlParse(String::from("missing <output> element")))?;

    // 1. Convergence check (never trust JOB DONE alone)
    let scf_conv = output
        .descendants()
        .find(|n| n.has_tag_name("scf_conv"))
        .ok_or_else(|| QeError::XmlParse(String::from("missing <scf_conv>")))?;
    let achieved = scf_conv
        .children()
        .find(|n| n.has_tag_name("convergence_achieved"))
        .and_then(|n| n.text())
        .map(|t| t.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !achieved {
        return Err(QeError::NotConverged);
    }
    let scf_iterations: u32 = scf_conv
        .children()
        .find(|n| n.has_tag_name("n_scf_steps"))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse().ok())
        .ok_or_else(|| QeError::XmlParse(String::from("missing <n_scf_steps>")))?;

    // 2. Verify nat, species order, and 3x3 cell against manifest
    let atomic_struct = output
        .descendants()
        .find(|n| n.has_tag_name("atomic_structure"))
        .ok_or_else(|| QeError::XmlParse(String::from("missing <atomic_structure>")))?;
    let xml_nat: usize = atomic_struct
        .attribute("nat")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| QeError::XmlParse(String::from("missing nat attribute")))?;
    let expected_nat = wu.structure.sites.len();
    if xml_nat != expected_nat {
        return Err(QeError::ConsistencyMismatch(format!(
            "XML nat {xml_nat} != manifest nat {expected_nat}"
        )));
    }

    let xml_site_species: Vec<String> = atomic_struct
        .descendants()
        .filter(|n| n.has_tag_name("atom"))
        .filter_map(|n| n.attribute("name").map(|s| s.trim().to_string()))
        .collect();
    let manifest_site_species: Vec<String> = wu.structure.sites.iter().map(|s| s.species.clone()).collect();
    if xml_site_species != manifest_site_species {
        return Err(QeError::ConsistencyMismatch(String::from(
            "XML atom species/order does not match manifest sites",
        )));
    }

    let cell_node = atomic_struct
        .children()
        .find(|n| n.has_tag_name("cell"))
        .ok_or_else(|| QeError::XmlParse(String::from("missing <cell>")))?;
    for (r_idx, tag) in ["a1", "a2", "a3"].iter().enumerate() {
        let txt = cell_node
            .children()
            .find(|n| n.has_tag_name(*tag))
            .and_then(|n| n.text())
            .ok_or_else(|| QeError::XmlParse(format!("missing <{tag}>")))?;
        let vec_bohr = parse_f64_list(txt)?;
        if vec_bohr.len() != 3 {
            return Err(QeError::XmlParse(format!("<{tag}> must have 3 floats")));
        }
        for c_idx in 0..3 {
            let got_ang = vec_bohr[c_idx] * BOHR_TO_ANG;
            let exp_ang = wu.structure.cell_ang[r_idx][c_idx];
            if fabs(got_ang - exp_ang) > CELL_MATCH_TOL_ANG {
                return Err(QeError::ConsistencyMismatch(format!(
                    "XML cell[{r_idx}][{c_idx}]={got_ang} != manifest {exp_ang}"
                )));
            }
        }
    }

    // 3. Parse energies (Hartree -> eV)
    let te = output
        .descendants()
        .find(|n| n.has_tag_name("total_energy"))
        .ok_or_else(|| QeError::XmlParse(String::from("missing <total_energy>")))?;
    let etot_ha: f64 = te
        .children()
        .find(|n| n.has_tag_name("etot"))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse().ok())
        .ok_or_else(|| QeError::XmlParse(String::from("missing <etot>")))?;
    let demet_ha: f64 = te
        .children()
        .find(|n| n.has_tag_name("demet"))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0.0);
    let e_tot_ev = etot_ha * HA_TO_EV;
    let smearing_ts_ev = demet_ha * HA_TO_EV;

    // 4. Parse forces (Hartree/bohr -> eV/A)
    let forces_txt = output
        .descendants()
        .find(|n| n.has_tag_name("forces"))
        .and_then(|n| n.text())
        .ok_or_else(|| QeError::XmlParse(String::from("missing <forces>")))?;
    let flat_f = parse_f64_list(forces_txt)?;
    if flat_f.len() != expected_nat * 3 {
        return Err(QeError::XmlParse(String::from("forces length != 3 * nat")));
    }
    let mut forces_ev_a = Vec::with_capacity(expected_nat);
    let mut max_force_component_ev_a = 0.0_f64;
    for chunk in flat_f.chunks_exact(3) {
        let fvec = [
            chunk[0] * HA_PER_BOHR_TO_EV_PER_A,
            chunk[1] * HA_PER_BOHR_TO_EV_PER_A,
            chunk[2] * HA_PER_BOHR_TO_EV_PER_A,
        ];
        for &c in &fvec {
            let ac = fabs(c);
            if ac > max_force_component_ev_a {
                max_force_component_ev_a = ac;
            }
        }
        forces_ev_a.push(fvec);
    }

    // 5. Parse stress (Hartree/bohr^3 -> kbar) and pressure = +Tr(stress)/3 (QE sign convention)
    let stress_txt = output
        .descendants()
        .find(|n| n.has_tag_name("stress"))
        .and_then(|n| n.text())
        .ok_or_else(|| QeError::XmlParse(String::from("missing <stress>")))?;
    let flat_s = parse_f64_list(stress_txt)?;
    if flat_s.len() != 9 {
        return Err(QeError::XmlParse(String::from("stress length != 9")));
    }
    let mut stress_kbar = [[0.0; 3]; 3];
    for r in 0..3 {
        for c in 0..3 {
            stress_kbar[r][c] = flat_s[r * 3 + c] * HA_PER_BOHR3_TO_KBAR;
        }
    }
    let pressure_kbar = (stress_kbar[0][0] + stress_kbar[1][1] + stress_kbar[2][2]) / 3.0;

    // 6. Magnetization (mu_B)
    let mag_node = output.descendants().find(|n| n.has_tag_name("magnetization"));
    let total_magnetization_mu_b = mag_node
        .and_then(|m| m.children().find(|n| n.has_tag_name("total")))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0.0);
    let absolute_magnetization_mu_b = mag_node
        .and_then(|m| m.children().find(|n| n.has_tag_name("absolute")))
        .and_then(|n| n.text())
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0.0);

    // 7. Strict cross-file checks against pw.out (Rydberg / kbar)
    let stdout_e_ev = parse_stdout_final_energy_ev(stdout_str)?;
    if fabs(e_tot_ev - stdout_e_ev) > XML_STDOUT_ENERGY_TOL_EV {
        return Err(QeError::ConsistencyMismatch(format!(
            "XML energy {e_tot_ev} eV != pw.out energy {stdout_e_ev} eV"
        )));
    }
    let stdout_forces = parse_stdout_final_forces_ev_a(stdout_str, expected_nat)?;
    for (idx, (xf, sf)) in forces_ev_a.iter().zip(stdout_forces.iter()).enumerate() {
        for c in 0..3 {
            if fabs(xf[c] - sf[c]) > XML_STDOUT_FORCE_TOL_EV_A {
                return Err(QeError::ConsistencyMismatch(format!(
                    "XML force[{idx}][{c}]={} != pw.out {}",
                    xf[c], sf[c]
                )));
            }
        }
    }
    let stdout_stress = parse_stdout_final_stress_kbar(stdout_str)?;
    for r in 0..3 {
        for c in 0..3 {
            if fabs(stress_kbar[r][c] - stdout_stress[r][c]) > XML_STDOUT_STRESS_TOL_KBAR {
                return Err(QeError::ConsistencyMismatch(format!(
                    "XML stress[{r}][{c}]={} != pw.out {}",
                    stress_kbar[r][c], stdout_stress[r][c]
                )));
            }
        }
    }

    let site_magnetization_mu_b = parse_stdout_site_moments(stdout_str, wu)?;
    let nat_u32 = expected_nat as u32;
    let n_fu = wu.structure.formula_units_per_cell;
    let species_order: Vec<String> = wu.structure.species.iter().map(|s| s.species.clone()).collect();

    Ok(QeObservables {
        nat: nat_u32,
        formula_units_per_cell: n_fu,
        species_order,
        scf_converged: true,
        scf_iterations,
        e_tot_ev,
        e_ev_per_atom: e_tot_ev / (nat_u32 as f64),
        e_ev_per_fu: e_tot_ev / (n_fu as f64),
        smearing_ts_ev,
        max_force_component_ev_a,
        forces_ev_a,
        stress_kbar,
        pressure_kbar,
        total_magnetization_mu_b,
        absolute_magnetization_mu_b,
        site_magnetization_mu_b,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        HubbardElementTerm, QeParameters, ResourceSpec, SiteSpec, SpeciesSpec, StructureSpec, UpfPin,
    };

    fn sample_nio_protocol_and_wu() -> (ProtocolSpec, WorkUnitSpec) {
        let mut upf = BTreeMap::new();
        upf.insert(
            "Ni".into(),
            UpfPin {
                upf_id: "psl-0.1-Ni-kjpaw".into(),
                filename: "Ni.pbe-n-kjpaw_psl.0.1.UPF".into(),
                sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            },
        );
        upf.insert(
            "O".into(),
            UpfPin {
                upf_id: "psl-1.0.0-O-kjpaw".into(),
                filename: "O.pbe-n-kjpaw_psl.1.0.0.UPF".into(),
                sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            },
        );
        let mut hub = BTreeMap::new();
        hub.insert("Ni".into(), HubbardElementTerm { manifold: "3d".into(), u_ev: 4.0 });
        let protocol = ProtocolSpec {
            schema_version: "0.4".into(),
            engine: "qe-pw".into(),
            engine_version: "7.2".into(),
            allowed_runtime_classes: alloc::vec!["conda_qe72_x86_64".into()],
            functional: "PBE".into(),
            ecutwfc_ry: 55.0,
            ecutrho_ry: 440.0,
            conv_thr_ry: 1.0e-8,
            occupations: "smearing".into(),
            smearing: Some("mv".into()),
            degauss_ry: Some(0.005),
            energy_definition: "qe_etot_smeared_e_minus_ts".into(),
            nspin: 2,
            restart_mode: "from_scratch".into(),
            startingwfc: "atomic+random".into(),
            startingpot: "atomic".into(),
            disk_io: "low".into(),
            wf_collect: false,
            mixing_mode: "plain".into(),
            mixing_beta: 0.4,
            diagonalization: "david".into(),
            nosym: false,
            noinv: false,
            tot_magnetization_mode: "unconstrained".into(),
            nbnd_policy: "qe_default".into(),
            hubbard_projector: Some("ortho-atomic".into()),
            hubbard_terms_by_element: hub,
            upf_registry_version: "reg-2026.12.1".into(),
            upf_registry_sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
            upf_by_element: upf,
        };
        let wu = WorkUnitSpec {
            schema_version: "0.4".into(),
            engine: "qe-pw".into(),
            task: "scf".into(),
            protocol_id: "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            depends_on: Vec::new(),
            resources: ResourceSpec { tier: 1, min_cpu: 4, min_ram_gb: 8, device_class: "cpu_only".into(), timeout_s: 3600 },
            structure: StructureSpec {
                formula_canonical: "NiO".into(),
                formula_units_per_cell: 2,
                space_group_expected: "R-3m".into(),
                cell_convention: "row_vectors_angstrom".into(),
                coord_convention: "fractional_wrapped_0_1".into(),
                cell_ang: [[4.0, 0.0, 0.0], [0.0, 4.0, 0.0], [0.0, 0.0, 4.0]],
                species: alloc::vec![
                    SpeciesSpec { species: "Ni1".into(), element: "Ni".into(), upf_id: "psl-0.1-Ni-kjpaw".into(), starting_magnetization: 0.5 },
                    SpeciesSpec { species: "Ni2".into(), element: "Ni".into(), upf_id: "psl-0.1-Ni-kjpaw".into(), starting_magnetization: -0.5 },
                    SpeciesSpec { species: "O".into(), element: "O".into(), upf_id: "psl-1.0.0-O-kjpaw".into(), starting_magnetization: 0.0 },
                ],
                sites: alloc::vec![
                    SiteSpec { site_id: "Ni_1".into(), species: "Ni1".into(), frac: [0.0, 0.0, 0.0] },
                    SiteSpec { site_id: "Ni_2".into(), species: "Ni2".into(), frac: [0.5, 0.5, 0.5] },
                    SiteSpec { site_id: "O_1".into(), species: "O".into(), frac: [0.25, 0.25, 0.25] },
                    SiteSpec { site_id: "O_2".into(), species: "O".into(), frac: [0.75, 0.75, 0.75] },
                ],
            },
            parameters: QeParameters { kgrid: [6, 6, 6], kshift: [0, 0, 0], electron_maxstep: 200, tprnfor: true, tstress: true },
        };
        (protocol, wu)
    }

    #[test]
    fn qe_input_golden_species_and_hubbard() {
        let (p, wu) = sample_nio_protocol_and_wu();
        let pw_in = generate_pw_in(&p, &wu).unwrap();
        assert!(pw_in.contains("ntyp = 3"));
        assert!(pw_in.contains("starting_magnetization(1) = 0.500000"));
        assert!(pw_in.contains("starting_magnetization(2) = -0.500000"));
        assert!(pw_in.contains("tprnfor = .true."));
        assert!(pw_in.contains("tstress = .true."));
        assert!(pw_in.contains("HUBBARD (ortho-atomic)"));
        assert!(pw_in.contains("U Ni1-3d 4.000000"));
        assert!(pw_in.contains("U Ni2-3d 4.000000"));
    }

    #[test]
    fn qe_parser_golden_hartree_xml_and_ry_stdout() {
        let (_p, wu) = sample_nio_protocol_and_wu();
        let a_bohr = 4.0 / BOHR_TO_ANG;
        let etot_ha = -100.0_f64;
        let etot_ry = -200.0_f64; // Exact 2x factor: 1 Ha == 2 Ry
        let fx_ha = 0.001_f64;
        let fx_ry = 0.002_f64;
        let s_ha = 1.0e-5_f64;
        let s_kbar = s_ha * HA_PER_BOHR3_TO_KBAR;

        let xml = format!(
            r#"<qes:espresso xmlns:qes="http://www.quantum-espresso.org/ns/qes/qes-1.0">
            <output>
              <convergence_info><scf_conv><convergence_achieved>true</convergence_achieved><n_scf_steps>18</n_scf_steps></scf_conv></convergence_info>
              <atomic_structure nat="4">
                <atomic_positions>
                  <atom name="Ni1">0 0 0</atom>
                  <atom name="Ni2">1 1 1</atom>
                  <atom name="O">2 2 2</atom>
                  <atom name="O">3 3 3</atom>
                </atomic_positions>
                <cell>
                  <a1>{a_bohr:.12} 0.0 0.0</a1>
                  <a2>0.0 {a_bohr:.12} 0.0</a2>
                  <a3>0.0 0.0 {a_bohr:.12}</a3>
                </cell>
              </atomic_structure>
              <total_energy><etot>{etot_ha:.12}</etot><demet>-0.0001</demet></total_energy>
              <forces>{fx_ha:.12} 0.0 0.0  0.0 0.0 0.0  0.0 0.0 0.0  0.0 0.0 0.0</forces>
              <stress>{s_ha:.12} 0.0 0.0  0.0 {s_ha:.12} 0.0  0.0 0.0 {s_ha:.12}</stress>
              <magnetization><total>0.0</total><absolute>3.4</absolute></magnetization>
            </output></qes:espresso>"#
        );
        let stdout = format!(
            "!    total energy              =  {etot_ry:.10} Ry\n\
             Forces acting on atoms (cartesian axes, Ry/au):\n\
             atom    1 type  1   force =     {fx_ry:.10}    0.00000000    0.00000000\n\
             atom    2 type  2   force =     0.00000000    0.00000000    0.00000000\n\
             atom    3 type  3   force =     0.00000000    0.00000000    0.00000000\n\
             atom    4 type  3   force =     0.00000000    0.00000000    0.00000000\n\
             total   stress  (Ry/bohr**3)                   (kbar)     P=  2.94\n\
             0.0 0.0 0.0 {s_kbar:.6} 0.000000 0.000000\n\
             0.0 0.0 0.0 0.000000 {s_kbar:.6} 0.000000\n\
             0.0 0.0 0.0 0.000000 0.000000 {s_kbar:.6}\n\
             Magnetic moment per site  (integrated on atomic sphere of radius R)\n\
             atom   1 (R=0.168)  charge=  7.6859  magn=  1.6036\n\
             atom   2 (R=0.168)  charge=  7.6859  magn= -1.6036\n\
             atom   3 (R=0.168)  charge=  5.7113  magn=  0.0000\n\
             atom   4 (R=0.168)  charge=  5.7113  magn=  0.0000\n"
        );

        let obs = parse_qe_scf(&xml, &stdout, &wu).unwrap();
        assert!(fabs(obs.e_tot_ev - (-2721.1386245988)) < 1.0e-6);
        assert!(fabs(obs.forces_ev_a[0][0] - 0.05142208619) < 1.0e-7);
        assert!(obs.pressure_kbar > 2.9 && obs.pressure_kbar < 3.0);
        assert_eq!(obs.site_magnetization_mu_b["Ni_1"], 1.6036);
        assert_eq!(obs.site_magnetization_mu_b["Ni_2"], -1.6036);

        // Adversarial check: Ry/Ha factor-of-2 mismatch between XML and stdout MUST fail!
        let bad_stdout = stdout.replace(&format!("{etot_ry:.10}"), "-100.0000000000");
        assert!(matches!(parse_qe_scf(&xml, &bad_stdout, &wu), Err(QeError::ConsistencyMismatch(_))));

        // Adversarial check: swapped species order in XML MUST fail!
        let bad_xml = xml.replace("name=\"Ni1\"", "name=\"TMP\"").replace("name=\"Ni2\"", "name=\"Ni1\"").replace("name=\"TMP\"", "name=\"Ni2\"");
        assert!(matches!(parse_qe_scf(&bad_xml, &stdout, &wu), Err(QeError::ConsistencyMismatch(_))));
    }
}
