use super::*;
use crate::types::valid_sha256;
use core::fmt::Write as _;

fn invalid(msg: &str) -> QeError {
    QeError::Validation(msg.into())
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
        other => Err(QeError::Validation(format!(
            "unsupported element mass: {other}"
        ))),
    }
}

fn overflow() -> QeError {
    invalid("stoichiometry overflow")
}

pub fn parse_formula(formula: &str) -> Result<BTreeMap<String, u32>, QeError> {
    let bytes = formula.as_bytes();
    let mut i = 0;
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    while i < bytes.len() {
        if !bytes[i].is_ascii_uppercase() {
            return Err(invalid("invalid formula syntax"));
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
        let count = if num_start == i {
            1
        } else {
            formula[num_start..i]
                .parse::<u32>()
                .map_err(|_| overflow())?
        };
        if count == 0 {
            return Err(invalid("zero stoichiometry"));
        }
        let total = counts.entry(el.into()).or_default();
        *total = total.checked_add(count).ok_or_else(overflow)?;
    }
    if counts.is_empty() {
        return Err(invalid("empty formula_canonical"));
    }
    Ok(counts)
}

pub fn valid_upf_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

pub fn validate_workunit(wu: &WorkUnitSpec) -> Result<(), QeError> {
    let p = &wu.parameters;
    if wu.engine != "qe-pw" || wu.task != "scf" || !p.tprnfor || !p.tstress {
        return Err(invalid("expected qe-pw scf with forces and stress"));
    }
    if p.kgrid
        .iter()
        .chain([&p.electron_maxstep])
        .any(|&n| n == 0 || n > i32::MAX as u32)
        || p.kshift.iter().any(|&s| s > 1)
    {
        return Err(invalid("invalid kgrid, kshift or electron_maxstep"));
    }
    let st = &wu.structure;
    if st.formula_units_per_cell == 0 || st.sites.is_empty() || st.sites.len() > i32::MAX as usize {
        return Err(invalid("invalid structure counts"));
    }
    if st.cell_convention != "row_vectors_angstrom"
        || st.coord_convention != "fractional_wrapped_0_1"
    {
        return Err(invalid("unsupported cell or coordinate convention"));
    }
    let vol = cell_volume_signed(&st.cell_ang);
    if !vol.is_finite() || vol <= 1e-6 {
        return Err(invalid("cell must be finite and right handed"));
    }
    let mut species = BTreeMap::new();
    for sp in &st.species {
        if sp.species.is_empty()
            || sp.species.len() > 3
            || !sp.species.bytes().all(|c| c.is_ascii_alphanumeric())
            || species.insert(&sp.species, &sp.element).is_some()
        {
            return Err(invalid("invalid or duplicate species label"));
        }
        atomic_mass(&sp.element)?;
        if !(-1.0..=1.0).contains(&sp.starting_magnetization) {
            return Err(invalid("invalid starting_magnetization"));
        }
    }
    let mut site_ids = BTreeSet::new();
    let mut actual = BTreeMap::<String, u32>::new();
    for site in &st.sites {
        if site.site_id.is_empty()
            || !site_ids.insert(&site.site_id)
            || site.frac.iter().any(|x| !(0.0..1.0).contains(x))
        {
            return Err(invalid("duplicate site or unwrapped coordinates"));
        }
        let element = species
            .get(&site.species)
            .ok_or_else(|| invalid("undeclared species"))?;
        let count = actual.entry((*element).clone()).or_default();
        *count = count.checked_add(1).ok_or_else(overflow)?;
    }
    let mut expected = parse_formula(&st.formula_canonical)?;
    for count in expected.values_mut() {
        *count = count
            .checked_mul(st.formula_units_per_cell)
            .ok_or_else(overflow)?;
    }
    if actual != expected {
        return Err(invalid("site stoichiometry does not match formula"));
    }
    Ok(())
}

fn overrides(p: &ProtocolSpec) -> Result<(Option<i32>, Option<f64>), QeError> {
    let bands = match p.nbnd_policy.as_str() {
        "qe_default" => None,
        s => Some(
            s.parse::<i32>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid("invalid nbnd"))?,
        ),
    };
    let mag = match p.tot_magnetization_mode.as_str() {
        "unconstrained" => None,
        s => Some(
            s.parse::<f64>()
                .ok()
                .filter(|m| m.is_finite() && p.nspin == 2)
                .ok_or_else(|| invalid("invalid tot_magnetization"))?,
        ),
    };
    Ok((bands, mag))
}

pub fn validate_qe_scf(p: &ProtocolSpec, wu: &WorkUnitSpec) -> Result<(), QeError> {
    validate_workunit(wu)?;
    if p.engine != "qe-pw"
        || p.engine_version != "7.2"
        || p.functional != "PBE"
        || !matches!(p.nspin, 1 | 2)
        || p.restart_mode != "from_scratch"
        || p.startingwfc != "atomic+random"
        || p.startingpot != "atomic"
        || p.disk_io != "low"
        || p.wf_collect
        || !matches!(p.mixing_mode.as_str(), "plain" | "local-TF")
        || p.diagonalization != "david"
    {
        return Err(invalid("unsupported QE 7.2 protocol mode"));
    }
    overrides(p)?;
    if [p.ecutwfc_ry, p.ecutrho_ry, p.conv_thr_ry, p.mixing_beta]
        .iter()
        .any(|v| !v.is_finite() || *v <= 0.)
        || p.ecutrho_ry < 4. * p.ecutwfc_ry
        || p.mixing_beta > 1.
    {
        return Err(invalid("invalid protocol numerical parameters"));
    }
    match (
        p.occupations.as_str(),
        p.energy_definition.as_str(),
        p.smearing.as_deref(),
        p.degauss_ry,
    ) {
        ("fixed", "qe_etot_fixed_occ", None, None) => {}
        (
            "smearing",
            "qe_etot_smeared_e_minus_ts",
            Some(
                "gaussian" | "gauss" | "mp" | "methfessel-paxton" | "mv" | "marzari-vanderbilt"
                | "cold" | "fd" | "fermi-dirac",
            ),
            Some(d),
        ) if d.is_finite() && d > 0. => {}
        _ => {
            return Err(invalid(
                "inconsistent occupations, smearing or energy definition",
            ));
        }
    }
    let mut names = BTreeSet::new();
    for pin in p.upf_by_element.values() {
        if !valid_upf_filename(&pin.filename)
            || !names.insert(&pin.filename)
            || !valid_sha256(&pin.sha256)
        {
            return Err(invalid("invalid UPF pin"));
        }
    }
    for sp in &wu.structure.species {
        if p.upf_by_element
            .get(&sp.element)
            .is_none_or(|pin| pin.upf_id != sp.upf_id)
        {
            return Err(invalid("missing or mismatched UPF"));
        }
        if p.nspin == 1 && sp.starting_magnetization != 0. {
            return Err(invalid("nonmagnetic protocol with magnetic seed"));
        }
    }
    if !matches!(
        (
            p.hubbard_projector.as_deref(),
            p.hubbard_terms_by_element.is_empty()
        ),
        (None, true) | (Some("ortho-atomic" | "atomic"), false)
    ) {
        return Err(invalid("inconsistent Hubbard projector and terms"));
    }
    for (el, term) in &p.hubbard_terms_by_element {
        if !matches!(
            term.manifold.as_bytes(),
            [b'1'..=b'7', b's'] | [b'2'..=b'7', b'p'] | [b'3'..=b'6', b'd'] | [b'4'..=b'5', b'f']
        ) || !term.u_ev.is_finite()
            || term.u_ev <= 0.
            || !wu.structure.species.iter().any(|s| &s.element == el)
        {
            return Err(invalid("invalid or unused Hubbard term"));
        }
    }
    Ok(())
}

pub fn generate_pw_in(protocol: &ProtocolSpec, wu: &WorkUnitSpec) -> Result<String, QeError> {
    generate_pw_in_with_dirs(protocol, wu, "/work", "/upf")
}

pub fn generate_pw_in_with_dirs(
    p: &ProtocolSpec,
    wu: &WorkUnitSpec,
    work: &str,
    upf: &str,
) -> Result<String, QeError> {
    validate_qe_scf(p, wu)?;
    for path in [work, upf] {
        if !path.starts_with('/')
            || path.len() > 240
            || path.contains(['\'', '"', '!'])
            || path.chars().any(char::is_control)
        {
            return Err(invalid("unsafe QE directory"));
        }
    }
    let (bands, mag) = overrides(p)?;
    let st = &wu.structure;
    let mut out = format!(
        "&CONTROL\n  calculation = 'scf'\n  restart_mode = '{}'\n  prefix = 'calcum'\n  outdir = '{work}'\n  pseudo_dir = '{upf}'\n  disk_io = '{}'\n  wf_collect = .false.\n  tprnfor = .true.\n  tstress = .true.\n/\n",
        p.restart_mode, p.disk_io
    );
    writeln!(
        out,
        "&SYSTEM\n  ibrav = 0\n  nat = {}\n  ntyp = {}",
        st.sites.len(),
        st.species.len()
    )
    .unwrap();
    writeln!(
        out,
        "  ecutwfc = {:?}\n  ecutrho = {:?}\n  occupations = '{}'",
        p.ecutwfc_ry, p.ecutrho_ry, p.occupations
    )
    .unwrap();
    if let (Some(sm), Some(d)) = (&p.smearing, p.degauss_ry) {
        writeln!(out, "  smearing = '{sm}'\n  degauss = {d:?}").unwrap();
    }
    writeln!(out, "  nspin = {}", p.nspin).unwrap();
    if p.nspin == 2 {
        for (i, sp) in st.species.iter().enumerate() {
            writeln!(
                out,
                "  starting_magnetization({}) = {:?}",
                i + 1,
                sp.starting_magnetization
            )
            .unwrap();
        }
    }
    if let Some(m) = mag {
        writeln!(out, "  tot_magnetization = {m:?}").unwrap();
    }
    if let Some(n) = bands {
        writeln!(out, "  nbnd = {n}").unwrap();
    }
    writeln!(out, "  nosym = .{}.\n  noinv = .{}.\n/", p.nosym, p.noinv).unwrap();
    writeln!(
        out,
        "&ELECTRONS\n  conv_thr = {:e}\n  electron_maxstep = {}",
        p.conv_thr_ry, wu.parameters.electron_maxstep
    )
    .unwrap();
    writeln!(
        out,
        "  mixing_mode = '{}'\n  mixing_beta = {:?}\n  diagonalization = '{}'",
        p.mixing_mode, p.mixing_beta, p.diagonalization
    )
    .unwrap();
    writeln!(
        out,
        "  startingwfc = '{}'\n  startingpot = '{}'\n/",
        p.startingwfc, p.startingpot
    )
    .unwrap();
    writeln!(out, "ATOMIC_SPECIES").unwrap();
    for sp in &st.species {
        writeln!(
            out,
            "  {} {:.4} {}",
            sp.species,
            atomic_mass(&sp.element)?,
            p.upf_by_element[&sp.element].filename
        )
        .unwrap();
    }
    writeln!(out, "CELL_PARAMETERS (angstrom)").unwrap();
    for [x, y, z] in st.cell_ang {
        writeln!(out, "  {x:?} {y:?} {z:?}").unwrap();
    }
    writeln!(out, "ATOMIC_POSITIONS (crystal)").unwrap();
    for s in &st.sites {
        let [x, y, z] = s.frac;
        writeln!(out, "  {} {x:?} {y:?} {z:?}", s.species).unwrap();
    }
    let [a, b, c] = wu.parameters.kgrid;
    let [x, y, z] = wu.parameters.kshift;
    writeln!(out, "K_POINTS (automatic)\n  {a} {b} {c} {x} {y} {z}").unwrap();
    if let Some(proj) = &p.hubbard_projector {
        writeln!(out, "HUBBARD ({proj})").unwrap();
        for sp in &st.species {
            if let Some(t) = p.hubbard_terms_by_element.get(&sp.element) {
                writeln!(out, "  U {}-{} {:?}", sp.species, t.manifold, t.u_ev).unwrap();
            }
        }
    }
    Ok(out)
}
