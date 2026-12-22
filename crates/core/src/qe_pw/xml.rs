use super::*;
use roxmltree::{Document, Node};

fn invalid(tag: &str) -> QeError {
    QeError::XmlParse(format!("missing, duplicate or invalid {tag}"))
}
fn optional<'a>(n: Node<'a, 'a>, tag: &str) -> Result<Option<Node<'a, 'a>>, QeError> {
    let mut it = n.children().filter(|n| n.has_tag_name(tag));
    let first = it.next();
    if it.next().is_some() {
        return Err(invalid(tag));
    }
    Ok(first)
}
fn child<'a>(n: Node<'a, 'a>, tag: &str) -> Result<Node<'a, 'a>, QeError> {
    optional(n, tag)?.ok_or_else(|| invalid(tag))
}
fn text<'a>(n: Node<'a, 'a>) -> Result<&'a str, QeError> {
    if n.children().count() != 1 {
        return Err(invalid(n.tag_name().name()));
    }
    n.text()
        .map(str::trim)
        .ok_or_else(|| invalid(n.tag_name().name()))
}
fn number(s: &str) -> Result<f64, QeError> {
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| invalid("float"))
}
fn triple(s: &mut core::str::SplitWhitespace<'_>) -> Result<[f64; 3], QeError> {
    let mut v = [0.; 3];
    for x in &mut v {
        *x = number(s.next().ok_or_else(|| invalid("vector"))?)?;
    }
    Ok(v)
}
fn vector(n: Node<'_, '_>) -> Result<[f64; 3], QeError> {
    let mut tokens = text(n)?.split_whitespace();
    let v = triple(&mut tokens)?;
    if tokens.next().is_some() {
        return Err(invalid("triple"));
    }
    Ok(v)
}
fn boolean(n: Node<'_, '_>) -> Result<bool, QeError> {
    match text(n)? {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(invalid(n.tag_name().name())),
    }
}
fn convergence(output: Node<'_, '_>) -> Result<(bool, u32), QeError> {
    let scf = child(child(output, "convergence_info")?, "scf_conv")?;
    let achieved = boolean(child(scf, "convergence_achieved")?)?;
    let steps = text(child(scf, "n_scf_steps")?)?
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("n_scf_steps"))?;
    Ok((achieved, steps))
}

/// Diagnostic reader for nonzero exits; never interprets these as convergence.
pub fn scf_progress(xml: &str) -> Result<(bool, u32), QeError> {
    let doc = Document::parse(xml).map_err(|_| invalid("XML"))?;
    convergence(child(doc.root_element(), "output")?)
}

pub(super) struct Xml<'a> {
    pub iterations: u32,
    pub species: Vec<&'a str>,
    pub atoms: Vec<(&'a str, [f64; 3])>,
    pub cell: [[f64; 3]; 3],
    pub energy: f64,
    pub demet: f64,
    pub forces: Vec<[f64; 3]>,
    pub stress: [[f64; 3]; 3],
    pub total: f64,
    pub absolute: f64,
    pub spin: bool,
}

/// Only read the input and final output, never mode tags in an earlier step.
/// When the protocol is known, XML must not contradict it. When it isn't,
/// require explicit evidence of fixed occupations or a nonmagnetic run
/// before permitting missing measurements.
fn modes(
    root: Node<'_, '_>,
    out: Node<'_, '_>,
    protocol: Option<&ProtocolSpec>,
    magnetic_seed: bool,
) -> Result<(bool, bool), QeError> {
    let mut spin = protocol.map(|p| p.nspin == 2);
    let mut fixed = protocol.map(|p| p.occupations == "fixed");
    let input = optional(root, "input")?;
    let input_child = |tag| {
        input
            .map(|n| optional(n, tag))
            .transpose()
            .map(Option::flatten)
    };
    let bands = optional(out, "band_structure")?;
    for node in [input_child("spin")?, optional(out, "magnetization")?, bands]
        .into_iter()
        .flatten()
    {
        if optional(node, "noncolin")?.map(boolean).transpose()? == Some(true) {
            return Err(invalid("noncolin"));
        }
        if let Some(lsda) = optional(node, "lsda")? {
            let value = boolean(lsda)?;
            if spin.replace(value).is_some_and(|s| s != value) || (!value && magnetic_seed) {
                return Err(invalid("lsda"));
            }
        }
    }
    for (node, tag) in [
        (input_child("bands")?, "occupations"),
        (bands, "occupations_kind"),
    ] {
        if let Some(kind) = node.map(|n| optional(n, tag)).transpose()?.flatten() {
            let value = match text(kind)? {
                "fixed" => true,
                "smearing" => false,
                _ => return Err(invalid(tag)),
            };
            if fixed.replace(value).is_some_and(|s| s != value) {
                return Err(invalid(tag));
            }
        }
    }
    Ok((spin.unwrap_or(true), fixed.unwrap_or(false)))
}

pub(super) fn read<'a>(
    doc: &'a Document<'a>,
    protocol: Option<&ProtocolSpec>,
    magnetic_seed: bool,
) -> Result<Xml<'a>, QeError> {
    let root = doc.root_element();
    let out = child(root, "output")?;
    let (ok, iterations) = convergence(out)?;
    if !ok {
        return Err(QeError::NotConverged);
    }
    let atomic = child(out, "atomic_structure")?;
    let mut atoms = Vec::new();
    for n in child(atomic, "atomic_positions")?
        .children()
        .filter(Node::is_element)
    {
        if !n.has_tag_name("atom")
            || n.attribute("index")
                .and_then(|i| i.trim().parse::<usize>().ok())
                != Some(atoms.len() + 1)
        {
            return Err(invalid("atom index"));
        }
        atoms.push((
            n.attribute("name")
                .ok_or_else(|| invalid("atom name"))?
                .trim(),
            vector(n)?,
        ));
    }
    if atomic.attribute("nat").and_then(|s| s.trim().parse().ok()) != Some(atoms.len()) {
        return Err(invalid("nat"));
    }
    let mut species = Vec::new();
    let sp = child(out, "atomic_species")?;
    for n in sp.children().filter(Node::is_element) {
        if !n.has_tag_name("species") {
            return Err(invalid("species"));
        }
        species.push(
            n.attribute("name")
                .ok_or_else(|| invalid("species name"))?
                .trim(),
        );
    }
    if sp
        .attribute("ntyp")
        .is_some_and(|s| s.trim().parse().ok() != Some(species.len()))
    {
        return Err(invalid("ntyp"));
    }
    let c = child(atomic, "cell")?;
    let cell = [
        vector(child(c, "a1")?)?,
        vector(child(c, "a2")?)?,
        vector(child(c, "a3")?)?,
    ];
    let te = child(out, "total_energy")?;
    let energy = number(text(child(te, "etot")?)?)?;
    let (spin, fixed) = modes(root, out, protocol, magnetic_seed)?;
    let demet = match optional(te, "demet")? {
        Some(n) => number(text(n)?)?,
        None if fixed => 0.,
        _ => return Err(invalid("demet")),
    };
    let mut force_fields = text(child(out, "forces")?)?.split_whitespace();
    let forces = (0..atoms.len())
        .map(|_| triple(&mut force_fields))
        .collect::<Result<Vec<_>, _>>()?;
    let mut stress_fields = text(child(out, "stress")?)?.split_whitespace();
    let stress = [
        triple(&mut stress_fields)?,
        triple(&mut stress_fields)?,
        triple(&mut stress_fields)?,
    ];
    if force_fields.next().is_some() || stress_fields.next().is_some() {
        return Err(invalid("tensor dimensions"));
    }
    let mag = optional(out, "magnetization")?;
    let (total, absolute) = match mag {
        Some(m) => (
            match optional(m, "total")? {
                Some(n) => number(text(n)?)?,
                None if !spin => 0., // QE 7.2 omits total for nspin=1
                _ => return Err(invalid("total")),
            },
            number(text(child(m, "absolute")?)?)?,
        ),
        None if !spin => (0., 0.),
        _ => return Err(invalid("magnetization")),
    };
    Ok(Xml {
        iterations,
        species,
        atoms,
        cell,
        energy,
        demet,
        forces,
        stress,
        total,
        absolute,
        spin,
    })
}
