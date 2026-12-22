//! One forward scan. Never look past the next nonempty row of a block.
use super::*;

#[derive(Default)]
pub(super) struct Frame {
    pub energy: Option<f64>,
    pub forces: Vec<[f64; 3]>,
    pub stress: Option<[[f64; 3]; 3]>,
    pub pressure: Option<f64>,
    pub moments: Vec<f64>,
}

fn invalid() -> QeError {
    QeError::StdoutParse("invalid or incomplete SCF frame".into())
}
fn number(s: &str) -> Result<f64, QeError> {
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(invalid)
}
fn row<const N: usize>(s: &str) -> Result<[f64; N], QeError> {
    let mut fields = s.split_whitespace();
    let mut values = [0.0; N];
    for v in &mut values {
        *v = number(fields.next().ok_or_else(invalid)?)?;
    }
    if fields.next().is_some() {
        return Err(invalid());
    }
    Ok(values)
}
fn atom(line: &str, expected: usize) -> Result<(), QeError> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some("atom") || fields.next().and_then(|s| s.parse().ok()) != Some(expected)
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn read(s: &str, nat: usize) -> Result<Frame, QeError> {
    let mut f = Frame::default();
    let mut lines = s.lines().map(str::trim).filter(|s| !s.is_empty());
    while let Some(line) = lines.next() {
        if line.starts_with("iteration #")
            || line.starts_with("Self-consistent Calculation")
            || line.starts_with("Program PWSCF")
        {
            f = Frame::default();
        } else if line.starts_with("convergence NOT achieved") {
            return Err(QeError::NotConverged);
        } else if let Some(rest) = line
            .strip_prefix('!')
            .map(str::trim_start)
            .and_then(|s| s.strip_prefix("total energy"))
        {
            if f.energy.is_some() {
                f = Frame::default();
            }
            let rhs = rest.trim().strip_prefix('=').ok_or_else(invalid)?.trim();
            let ry = number(rhs.strip_suffix("Ry").ok_or_else(invalid)?.trim())?;
            f.energy = Some(ry * RY_TO_EV);
        } else if line.contains("Magnetic moment per site") {
            if !f.moments.is_empty() {
                return Err(invalid());
            }
            for i in 1..=nat {
                let l = lines.next().ok_or_else(invalid)?;
                atom(l, i)?;
                let (_, rhs) = l
                    .split_once("magn=")
                    .or_else(|| l.split_once("magn:"))
                    .ok_or_else(invalid)?;
                f.moments
                    .push(number(rhs.split_whitespace().next().ok_or_else(invalid)?)?);
            }
        } else if line.starts_with("Forces acting on atoms")
            || line.trim_end_matches(':').ends_with(" to forces")
        {
            // QE 7.2 prints the non-local, ionic, Hubbard etc. contributions
            // using the same atom rows as the total. Check their boundaries,
            // but never use a contribution in place of the measured force.
            let total = line.starts_with("Forces acting on atoms");
            if f.energy.is_none() || total != f.forces.is_empty() || f.stress.is_some() {
                return Err(invalid());
            }
            for i in 1..=nat {
                let l = lines.next().ok_or_else(invalid)?;
                atom(l, i)?;
                let (_, rhs) = l.split_once("force =").ok_or_else(invalid)?;
                let values = row::<3>(rhs)?;
                if total {
                    f.forces.push(values.map(|x| x * RY_PER_BOHR_TO_EV_PER_A));
                }
            }
        } else if line.starts_with("total")
            && line.contains("stress")
            && line.contains("Ry/bohr**3")
        {
            if f.energy.is_none() || f.stress.is_some() {
                return Err(invalid());
            }
            if let Some((_, p)) = line.split_once("P=") {
                f.pressure = Some(number(p.trim())?);
            }
            let mut stress = [[0.; 3]; 3];
            for r in &mut stress {
                let values = row::<6>(lines.next().ok_or_else(invalid)?)?;
                r.copy_from_slice(&values[3..]);
            }
            f.stress = Some(stress);
        } else if line.starts_with("atom ")
            && (line.contains("force =") || line.contains("magn=") || line.contains("magn:"))
        {
            return Err(invalid());
        }
    }
    if f.energy.is_none() || f.forces.len() != nat || f.stress.is_none() {
        return Err(invalid());
    }
    Ok(f)
}
