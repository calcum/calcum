//! Quantum ESPRESSO 7.2 SCF: validated inputs and cross-checked XML/stdio.
use crate::types::{ProtocolSpec, QeObservables, WorkUnitSpec};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use libm::{fabs, round};

mod input;
mod stdout;
mod xml;
pub use input::{
    generate_pw_in, generate_pw_in_with_dirs, parse_formula, valid_upf_filename, validate_qe_scf,
    validate_workunit,
};
pub use xml::scf_progress;

pub const HA_TO_EV: f64 = 27.211_386_245_988;
pub const HA_PER_BOHR_TO_EV_PER_A: f64 = 51.422_086_190_832_32;
pub const HA_PER_BOHR3_TO_KBAR: f64 = 294_210.156_97;
pub const RY_TO_EV: f64 = 13.605_693_122_994;
pub const RY_PER_BOHR_TO_EV_PER_A: f64 = 25.711_043_095_416_16;
pub const BOHR_TO_ANG: f64 = 0.529_177_210_903;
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

pub fn cell_volume_signed(c: &[[f64; 3]; 3]) -> f64 {
    c[0][0] * (c[1][1] * c[2][2] - c[1][2] * c[2][1])
        - c[0][1] * (c[1][0] * c[2][2] - c[1][2] * c[2][0])
        + c[0][2] * (c[1][0] * c[2][1] - c[1][1] * c[2][0])
}

/// Standalone reader. The runner always supplies the pinned protocol instead
/// of relying on mode information in the XML.
pub fn parse_qe_scf(xml: &str, stdout: &str, wu: &WorkUnitSpec) -> Result<QeObservables, QeError> {
    parse(xml, stdout, wu, None)
}

pub fn parse_qe_scf_with_protocol(
    xml: &str,
    stdout: &str,
    wu: &WorkUnitSpec,
    protocol: &ProtocolSpec,
) -> Result<QeObservables, QeError> {
    validate_qe_scf(protocol, wu)?;
    parse(xml, stdout, wu, Some(protocol))
}

fn parse(
    xml: &str,
    stdout: &str,
    wu: &WorkUnitSpec,
    protocol: Option<&ProtocolSpec>,
) -> Result<QeObservables, QeError> {
    validate_workunit(wu)?;
    let doc = roxmltree::Document::parse(xml).map_err(|e| QeError::XmlParse(e.to_string()))?;
    let data = xml::read(
        &doc,
        protocol,
        wu.structure
            .species
            .iter()
            .any(|sp| sp.starting_magnetization != 0.0),
    )?;
    let frame = stdout::read(stdout, wu.structure.sites.len())?;
    cross_check(data, frame, wu)
}

fn check(field: &str, a: f64, b: f64, tol: f64) -> Result<(), QeError> {
    if !(a.is_finite() && b.is_finite() && fabs(a - b) <= tol) {
        return Err(QeError::ConsistencyMismatch(format!("{field}: {a} vs {b}")));
    }
    Ok(())
}

fn geometry(data: &xml::Xml<'_>, wu: &WorkUnitSpec) -> Result<(), QeError> {
    let st = &wu.structure;
    if data.atoms.len() != st.sites.len()
        || data
            .species
            .iter()
            .copied()
            .ne(st.species.iter().map(|sp| sp.species.as_str()))
    {
        return Err(QeError::ConsistencyMismatch(
            "nat or atomic_species order".into(),
        ));
    }
    let cell = st.cell_ang;
    for (got, expected) in data.cell.iter().flatten().zip(cell.iter().flatten()) {
        check("cell", got * BOHR_TO_ANG, *expected, CELL_MATCH_TOL_ANG)?;
    }
    let volume = cell_volume_signed(&cell);
    for ((name, pos), site) in data.atoms.iter().zip(&st.sites) {
        if *name != site.species {
            return Err(QeError::ConsistencyMismatch("atom species/order".into()));
        }
        // Solve frac * cell = Cartesian by replacing each row in the
        // determinant. Subtract whole lattice translations, not Cartesian axes.
        let ang = pos.map(|x| x * BOHR_TO_ANG);
        let mut frac = site.frac;
        for (i, x) in frac.iter_mut().enumerate() {
            let mut rows = cell;
            rows[i] = ang;
            *x += round(cell_volume_signed(&rows) / volume - *x);
        }
        for (i, x) in ang.iter().enumerate() {
            let expected = (0..3).map(|k| frac[k] * cell[k][i]).sum();
            check("atom position", *x, expected, CELL_MATCH_TOL_ANG)?;
        }
    }
    Ok(())
}

fn cross_check(
    data: xml::Xml<'_>,
    frame: stdout::Frame,
    wu: &WorkUnitSpec,
) -> Result<QeObservables, QeError> {
    geometry(&data, wu)?;
    let nat = wu.structure.sites.len() as u32;
    let nfu = wu.structure.formula_units_per_cell;
    let energy = data.energy * HA_TO_EV;
    check(
        "energy",
        energy,
        frame
            .energy
            .ok_or_else(|| QeError::StdoutParse("energy".into()))?,
        XML_STDOUT_ENERGY_TOL_EV,
    )?;
    let mut forces = data.forces;
    let mut max_force = 0.0_f64;
    for (f, other) in forces
        .iter_mut()
        .flatten()
        .zip(frame.forces.iter().flatten())
    {
        *f *= HA_PER_BOHR_TO_EV_PER_A;
        check("force", *f, *other, XML_STDOUT_FORCE_TOL_EV_A)?;
        max_force = max_force.max(fabs(*f));
    }
    let stress = data.stress.map(|row| row.map(|x| x * HA_PER_BOHR3_TO_KBAR));
    let other = frame
        .stress
        .ok_or_else(|| QeError::StdoutParse("stress".into()))?;
    for (a, b) in stress.iter().flatten().zip(other.iter().flatten()) {
        check("stress", *a, *b, XML_STDOUT_STRESS_TOL_KBAR)?;
    }
    let pressure = (stress[0][0] + stress[1][1] + stress[2][2]) / 3.;
    if let Some(p) = frame.pressure {
        check("pressure", pressure, p, XML_STDOUT_STRESS_TOL_KBAR)?;
    }
    if data.spin && frame.moments.len() != nat as usize {
        return Err(QeError::StdoutParse("missing site moments".into()));
    }
    let moments = wu
        .structure
        .sites
        .iter()
        .enumerate()
        .map(|(i, s)| {
            (
                s.site_id.clone(),
                frame.moments.get(i).copied().unwrap_or(0.),
            )
        })
        .collect();
    let obs = QeObservables {
        nat,
        formula_units_per_cell: nfu,
        species_order: data.species.into_iter().map(String::from).collect(),
        scf_converged: true,
        scf_iterations: data.iterations,
        e_tot_ev: energy,
        e_ev_per_atom: energy / nat as f64,
        e_ev_per_fu: energy / nfu as f64,
        smearing_ts_ev: data.demet * HA_TO_EV,
        max_force_component_ev_a: max_force,
        forces_ev_a: forces,
        stress_kbar: stress,
        pressure_kbar: pressure,
        total_magnetization_mu_b: data.total,
        absolute_magnetization_mu_b: data.absolute,
        site_magnetization_mu_b: moments,
    };
    obs.validate().map_err(QeError::Validation)?;
    Ok(obs)
}

#[cfg(test)]
mod tests;
