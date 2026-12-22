use super::*;

fn sample() -> (ProtocolSpec, WorkUnitSpec) {
    (
        serde_json::from_str(include_str!("../../tests/data/protocol.json")).unwrap(),
        serde_json::from_str(include_str!("../../tests/data/workunit.json")).unwrap(),
    )
}

#[test]
fn qe_input_golden_species_and_hubbard() {
    let (mut p, wu) = sample();
    p.mixing_beta = 1e-7;
    let input = generate_pw_in(&p, &wu).unwrap();
    for expected in [
        "ntyp = 3",
        "starting_magnetization(1) = 0.5",
        "starting_magnetization(2) = -0.5",
        "tprnfor = .true.",
        "tstress = .true.",
        "HUBBARD (ortho-atomic)",
        "U Ni1-3d 4.0",
        "U Ni2-3d 4.0",
        "mixing_beta = 1e-7",
        "outdir = '/work'",
        "pseudo_dir = '/upf'",
    ] {
        assert!(input.contains(expected), "{expected}");
    }
    let direct = generate_pw_in_with_dirs(&p, &wu, "/job/work", "/job/upf").unwrap();
    assert!(direct.contains("outdir = '/job/work'") && direct.contains("pseudo_dir = '/job/upf'"));
    assert!(generate_pw_in_with_dirs(&p, &wu, "/work'\n/", "/upf").is_err());
}

#[test]
fn validate_modes_lengths_and_overflow() {
    assert!(matches!(
        parse_formula("Ni4294967295Ni2"),
        Err(QeError::Validation(_))
    ));
    for name in [
        "../Ni",
        "/Ni",
        ".",
        "..",
        "Ni\n",
        "Ni/other",
        &"N".repeat(81),
    ] {
        assert!(!valid_upf_filename(name));
    }
    let (p, mut wu) = sample();
    for key in [
        "startingwfc",
        "mixing_mode",
        "nbnd_policy",
        "tot_magnetization_mode",
        "smearing",
        "disk_io",
        "diagonalization",
    ] {
        let mut v = serde_json::to_value(&p).unwrap();
        v[key] = "1\n/".into();
        assert!(generate_pw_in(&serde_json::from_value(v).unwrap(), &wu).is_err());
    }
    let mut bad = p.clone();
    bad.hubbard_projector = None;
    assert!(generate_pw_in(&bad, &wu).is_err());
    let mut bad = p.clone();
    bad.degauss_ry = None;
    assert!(generate_pw_in(&bad, &wu).is_err());
    wu.structure.species[0].species = "Ni12".into();
    assert!(generate_pw_in(&p, &wu).is_err());
}

fn outputs() -> (String, String) {
    let a = 4. / BOHR_TO_ANG;
    let (ni, o1, o2) = (0.5 * a, 0.25 * a, 0.75 * a);
    let xml = format!(
        r#"<espresso><output>
    <convergence_info><scf_conv><convergence_achieved>true</convergence_achieved><n_scf_steps>18</n_scf_steps></scf_conv></convergence_info>
    <atomic_species ntyp="3"><species name="Ni1"/><species name="Ni2"/><species name="O"/></atomic_species>
    <atomic_structure nat="4"><atomic_positions>
    <atom index="1" name="Ni1">0 0 0</atom>
    <atom index="2" name="Ni2">{ni} {ni} {ni}</atom>
    <atom index="3" name="O">{o1} {o1} {o1}</atom>
    <atom index="4" name="O">{o2} {o2} {o2}</atom>
    </atomic_positions><cell><a1>{a} 0 0</a1><a2>0 {a} 0</a2><a3>0 0 {a}</a3></cell></atomic_structure>
    <total_energy><etot>-100</etot><demet>-0.0001</demet></total_energy>
    <forces>0.001 0 0 0 0 0 0 0 0 0 0 0</forces>
    <stress>1e-5 0 0 0 1e-5 0 0 0 1e-5</stress>
    <magnetization><total>0</total><absolute>3.4</absolute></magnetization>
    </output></espresso>"#
    );
    let stdout = "Magnetic moment per site
    atom 1 (R=0.168) charge= 7.68 magn= 1.6036
    atom 2 (R=0.168) charge= 7.68 magn= -1.6036
    atom 3 (R=0.168) charge= 5.71 magn= 0
    atom 4 (R=0.168) charge= 5.71 magn= 0
    !    total energy = -200 Ry
    Forces acting on atoms (cartesian axes, Ry/au):
    atom 1 type 1 force = 0.002 0 0
    atom 2 type 2 force = 0 0 0
    atom 3 type 3 force = 0 0 0
    atom 4 type 3 force = 0 0 0
    The non-local contrib.  to forces
    atom 1 type 1 force = -0.07 0 0
    atom 2 type 2 force = 0 0 0
    atom 3 type 3 force = 0 0 0
    atom 4 type 3 force = 0 0 0
    total   stress  (Ry/bohr**3) (kbar) P= 2.94
    0 0 0 2.94 0 0
    0 0 0 0 2.94 0
    0 0 0 0 0 2.94\n";
    (xml, stdout.into())
}

#[test]
fn qe_parser_golden_hartree_xml_and_ry_stdout() {
    let (_, wu) = sample();
    let (xml, out) = outputs();
    let obs = parse_qe_scf(&xml, &out, &wu).unwrap();
    assert!(fabs(obs.e_tot_ev - (-2721.1386245988)) < 1e-6);
    assert!(fabs(obs.forces_ev_a[0][0] - 0.05142208619) < 1e-7);
    assert!(fabs(obs.pressure_kbar - 2.94) < 0.01);
    assert_eq!(obs.site_magnetization_mu_b["Ni_1"], 1.6036);
    assert_eq!(obs.site_magnetization_mu_b["Ni_2"], -1.6036);
    let shifted = xml.replace(
        ">0 0 0</atom>",
        &format!(">{} 0 0</atom>", 4. / BOHR_TO_ANG),
    );
    assert_eq!(parse_qe_scf(&shifted, &out, &wu).unwrap(), obs);
    for (from, to) in [
        ("-100", "NaN"),
        ("-0.0001", "bad"),
        ("<demet>-0.0001</demet>", ""),
        ("index=\"2\"", "index=\"1\""),
        ("species name=\"Ni1\"", "species name=\"Ni2\""),
        (">0 0 0</atom>", ">1 1 1</atom>"),
        ("3.4", "inf"),
    ] {
        assert!(
            parse_qe_scf(&xml.replace(from, to), &out, &wu).is_err(),
            "{from}"
        );
    }
    for bad in [
        out.replace("-200", "-100"),
        out.replace("P= 2.94", "P= -2.94"),
        out.replace("atom 2 type", "atom 1 type"),
        out.replace("The non-local contrib.  to forces", ""),
        out.replace("atom 1 type 1 force = -0.07 0 0", ""),
        out.replace("1.6036", "NaN"),
        format!("{out}Forces acting on atoms\n"),
        format!("{out}!    total energy = -200 Ry\n"),
        out.replace("!    total", "iteration # 20\n!    total"),
    ] {
        assert!(parse_qe_scf(&xml, &bad, &wu).is_err());
    }
}

#[test]
fn only_fixed_nonmagnetic_runs_can_omit_both_fields() {
    let (mut p, mut wu) = sample();
    let (xml, out) = outputs();
    let xml = xml.replace("<demet>-0.0001</demet>", "").replace(
        "<magnetization><total>0</total><absolute>3.4</absolute></magnetization>",
        "",
    );
    let out = &out[out.find('!').unwrap()..];
    p.occupations = "fixed".into();
    p.energy_definition = "qe_etot_fixed_occ".into();
    p.degauss_ry = None;
    p.smearing = None;
    assert!(parse_qe_scf_with_protocol(&xml, out, &wu, &p).is_err());
    p.nspin = 1;
    for s in &mut wu.structure.species {
        s.starting_magnetization = 0.;
    }
    assert!(parse_qe_scf_with_protocol(&xml, out, &wu, &p).is_ok());
    let xml = xml.replace("</output>", "<magnetization><lsda>false</lsda><absolute>0</absolute></magnetization><band_structure><occupations_kind>fixed</occupations_kind></band_structure></output>");
    assert!(parse_qe_scf(&xml, out, &wu).is_ok());
    assert!(parse_qe_scf_with_protocol(&xml, out, &wu, &p).is_ok());
    assert!(parse_qe_scf_with_protocol(&xml.replace("false", "true"), out, &wu, &p).is_err());
    assert!(parse_qe_scf_with_protocol(&xml.replace("fixed", "smearing"), out, &wu, &p).is_err());
    wu.structure.formula_units_per_cell = 0;
    assert!(parse_qe_scf_with_protocol(&xml, out, &wu, &p).is_err());
}
