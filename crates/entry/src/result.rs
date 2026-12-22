//! The host and entrypoint independently derive the same report from captured bytes.
use crate::Job;
use calcum_core::qe_pw::{QeError, parse_qe_scf_with_protocol, scf_progress};
use calcum_core::types::*;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub fn envelope(
    job: &Job,
    profile: WorkerProfile,
    class: String,
    digest: String,
    headers: Vec<UpfHeaderMeta>,
) -> Result<EvidenceBundle, String> {
    Ok(EvidenceBundle {
        schema_version: "0.4".into(),
        engine: job.wu.engine.clone(),
        task: job.wu.task.clone(),
        execution_mode: ExecutionMode::Local,
        assignment_id: None,
        workunit_id: job.wid.clone(),
        claim_revision_id: None,
        protocol_id: job.wu.protocol_id.clone(),
        worker_id: "wk_00000000000000000000000000000000".into(),
        worker_profile: profile,
        runtime_class: class,
        runtime_digest: digest,
        created_at: OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|e| e.to_string())?,
        expires_at: None,
        parser_version: "calcum-qe-0.1.0".into(),
        status: RunStatus::EngineError,
        invalid_reasons: Vec::new(),
        failure_diagnostics: None,
        upf_metadata: headers,
        observables: None,
        artifacts: Vec::new(),
        signature: None,
    })
}

pub fn classify(
    job: &Job,
    ev: &mut EvidenceBundle,
    exit_code: Option<i32>,
    stderr_tail_sha256: Option<String>,
    stdout: &[u8],
    xml: Option<&[u8]>,
) -> Result<(), String> {
    let out = std::str::from_utf8(stdout).map_err(|e| e.to_string())?;
    let xml = xml
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|e| e.to_string())?;
    let parsed = match (exit_code, xml) {
        (Some(0), Some(s)) => Some(parse_qe_scf_with_protocol(s, out, &job.wu, &job.protocol)),
        _ => None,
    };
    if let Some(Ok(obs)) = parsed {
        ev.status = RunStatus::Converged;
        ev.observables = Some(obs);
        return Ok(());
    }
    let progress = xml.and_then(|s| scf_progress(s).ok());
    let reported = out.lines().rev().find_map(|line| {
        line.trim()
            .strip_prefix("convergence NOT achieved after ")?
            .split_whitespace()
            .next()?
            .parse::<u32>()
            .ok()
    });
    let last_scf_iter = progress.map(|(_, n)| n).or(reported).or_else(|| {
        out.lines().rev().find_map(|line| {
            line.trim()
                .strip_prefix("iteration #")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
    });
    // QE 7.2 returns 2 on SCF exhaustion. A bare 2 (or a contradicting
    // converged XML frame) is not sufficient to establish non-convergence.
    let (status, code, field) = match parsed {
        _ if matches!(exit_code, Some(0 | 2))
            && (matches!(progress, Some((false, _)))
                || (progress.is_none() && reported.is_some())) =>
        {
            (
                RunStatus::FailedConvergence,
                "scf_not_converged",
                "scf_conv".into(),
            )
        }
        Some(Err(QeError::ConsistencyMismatch(msg))) => {
            (RunStatus::InvalidPhysics, "xml_stdout_mismatch", msg)
        }
        Some(Err(e)) => (RunStatus::EngineError, "parse_error", format!("{e:?}")),
        _ => (
            RunStatus::EngineError,
            "solver_nonzero_or_missing_xml",
            "pw.x".into(),
        ),
    };
    ev.status = status;
    ev.invalid_reasons.push(InvalidReason {
        code: code.into(),
        field,
        threshold: None,
        observed: None,
    });
    ev.failure_diagnostics = Some(FailureDiagnostics {
        last_scf_iter,
        exit_code,
        stderr_tail_sha256,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonconvergence_requires_corroboration_and_preserves_steps() {
        let job = Job {
            wu: serde_json::from_str(include_str!("../../core/tests/data/workunit.json")).unwrap(),
            protocol: serde_json::from_str(include_str!("../../core/tests/data/protocol.json"))
                .unwrap(),
            wid: String::new(),
            manifest: Vec::new(),
            protocol_bytes: Vec::new(),
        };
        let run = |code, xml: Option<&[u8]>, out: &[u8]| {
            let mut ev = envelope(
                &job,
                WorkerProfile::LinuxBwrap,
                String::new(),
                String::new(),
                vec![],
            )
            .unwrap();
            classify(&job, &mut ev, Some(code), None, out, xml).unwrap();
            ev
        };
        let xml=b"<espresso><output><convergence_info><scf_conv><convergence_achieved>false</convergence_achieved><n_scf_steps>12</n_scf_steps></scf_conv></convergence_info></output></espresso>";
        let failed = run(2, Some(xml), b"");
        assert_eq!(failed.status, RunStatus::FailedConvergence);
        assert!(failed.observables.is_none());
        let diag = failed.failure_diagnostics.unwrap();
        assert_eq!((diag.exit_code, diag.last_scf_iter), (Some(2), Some(12)));
        assert_eq!(
            run(2, None, b"convergence NOT achieved after  21 iterations").status,
            RunStatus::FailedConvergence
        );
        assert_eq!(run(2, None, b"").status, RunStatus::EngineError);
        assert_eq!(run(1, Some(xml), b"").status, RunStatus::EngineError);
    }
}
