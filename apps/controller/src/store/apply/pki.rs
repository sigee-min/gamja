use super::{ApplyRejection, ApplyResult};
use crate::store::{
    AUDIT_LOG, CA_ROOT_KEY, CA_STATE_TABLE, ISSUED_CERTS_TABLE, JOIN_TOKENS_TABLE, MAX_RECORDS,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RenewSourceCert, RevokeCertCmd},
    snapshot::{RegisteredAutopilotCert, SnapshotDelta, TopologySnapshotDelta},
};
use crate::{
    audit::{AuditInput, append_audit_entry},
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenEnrollment, JoinTokenRecord},
};
use contracts::controller::{PeerRole, RevokeCertStatus};
use model::Error;

pub(super) fn apply_init_ca(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    root: CaRootRecord,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let mut ca_tbl = tx.open_table(CA_STATE_TABLE.def())?;
    if ca_tbl.get(CA_ROOT_KEY)?.is_none() {
        CA_STATE_TABLE.put_into(&mut ca_tbl, CA_ROOT_KEY, &root)?;
        meta.revision = meta.revision.saturating_add(1);
        delta.topology.ca_root = Some(root);
    }
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_issue_join_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: JoinTokenRecord,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(JOIN_TOKENS_TABLE.def())?;
    if let Some(existing) = JOIN_TOKENS_TABLE.get_from(&tbl, record.summary.token_id.as_slice())? {
        if existing.secret_hash == record.secret_hash
            && existing.summary.role == record.summary.role
            && existing.summary.node_hint == record.summary.node_hint
            && existing.summary.max_uses == record.summary.max_uses
        {
            return Ok((
                ApplyOutcome::Ok {
                    revision: meta.revision,
                    audit: None,
                },
                SnapshotDelta::default(),
            ));
        }
        return Err(ApplyRejection::conflict("join token ID already exists").into());
    }
    if tbl.len()? >= MAX_RECORDS {
        return Err(ApplyRejection::resource_exhausted("join_tokens table limit reached").into());
    }
    JOIN_TOKENS_TABLE.put_into(&mut tbl, record.summary.token_id.as_slice(), &record)?;
    drop(tbl);
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            join_tokens: vec![record],
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_revoke_join_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    token_id: [u8; 16],
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(JOIN_TOKENS_TABLE.def())?;
    let mut rec = JOIN_TOKENS_TABLE
        .get_from(&tbl, token_id.as_slice())?
        .ok_or_else(|| ApplyRejection::not_found("join token not found"))?;
    rec.summary.revoked = true;
    JOIN_TOKENS_TABLE.put_into(&mut tbl, token_id.as_slice(), &rec)?;
    drop(tbl);
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            join_tokens: vec![rec],
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_enroll_cert(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    token_id: [u8; 16],
    now_ms: u64,
    cert_record: IssuedCertRecord,
    audit: AuditInput,
) -> ApplyResult {
    let mut tok_tbl = tx.open_table(JOIN_TOKENS_TABLE.def())?;
    let mut tok = JOIN_TOKENS_TABLE
        .get_from(&tok_tbl, token_id.as_slice())?
        .ok_or_else(|| ApplyRejection::unauthorized("join token not found"))?;
    if tok.summary.revoked || now_ms >= tok.summary.expires_at_ms {
        return Err(ApplyRejection::unauthorized("join token revoked or expired").into());
    }
    if let Some(existing) = tok.find_enrollment(&cert_record.pubkey_sha256) {
        if existing.node_id != cert_record.node_id {
            return Err(ApplyRejection::conflict(
                "join token pubkey already enrolled for a different node_id",
            )
            .into());
        }
        return Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    }
    if tok.summary.used_count >= tok.summary.max_uses {
        return Err(ApplyRejection::conflict("join token already consumed").into());
    }
    tok.summary.used_count = tok.summary.used_count.saturating_add(1);
    tok.enrollments.push(JoinTokenEnrollment {
        pubkey_sha256: cert_record.pubkey_sha256,
        serial: cert_record.serial,
        node_id: cert_record.node_id.clone(),
    });
    JOIN_TOKENS_TABLE.put_into(&mut tok_tbl, token_id.as_slice(), &tok)?;
    drop(tok_tbl);

    record_issued_cert_in_tx(
        tx,
        meta,
        cert_record,
        audit,
        Some(tok),
        "ca_state root missing during enroll",
    )
}

pub(super) fn apply_renew_cert(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cert_record: IssuedCertRecord,
    source_cert: Option<RenewSourceCert>,
    audit: AuditInput,
) -> ApplyResult {
    if let Some(src) = source_cert {
        let cert_tbl = tx.open_table(ISSUED_CERTS_TABLE.def())?;
        match ISSUED_CERTS_TABLE.get_from(&cert_tbl, src.serial.to_be_bytes().as_slice())? {
            Some(existing) => {
                if existing.revoked {
                    return Err(
                        ApplyRejection::unauthorized("cannot renew revoked certificate").into(),
                    );
                }
                if existing.fingerprint != src.fingerprint
                    || existing.role != src.role
                    || existing.node_id != src.node_id
                {
                    return Err(ApplyRejection::unauthorized(
                        "renewing certificate identity does not match issuance record",
                    )
                    .into());
                }
            }
            None => {
                if src.role == PeerRole::Autopilot {
                    return Err(ApplyRejection::unauthorized(
                        "unregistered Autopilot peer certificate",
                    )
                    .into());
                }
            }
        }
    }
    record_issued_cert_in_tx(
        tx,
        meta,
        cert_record,
        audit,
        None,
        "ca_state root missing during renew",
    )
}

pub(super) fn apply_revoke_cert(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: RevokeCertCmd,
) -> ApplyResult {
    let ca_tbl = tx.open_table(CA_STATE_TABLE.def())?;
    let ca = CA_STATE_TABLE
        .get_from(&ca_tbl, CA_ROOT_KEY)?
        .ok_or_else(|| {
            ApplyRejection::resource_exhausted("controller Root CA is not initialized")
        })?;
    drop(ca_tbl);

    if !model::crypto::ct_eq_32(&cmd.issuer_ca_sha256_pin, &ca.ca_sha256_pin) {
        return Err(ApplyRejection::conflict("certificate issuer does not match active CA").into());
    }

    let mut cert_tbl = tx.open_table(ISSUED_CERTS_TABLE.def())?;
    let mut rec = ISSUED_CERTS_TABLE
        .get_from(&cert_tbl, cmd.serial.to_be_bytes().as_slice())?
        .ok_or_else(|| ApplyRejection::not_found("issued certificate not found"))?;

    if rec.serial != cmd.serial
        || rec.role != cmd.role
        || rec.node_id != cmd.node_id
        || rec.fingerprint != cmd.fingerprint
    {
        return Err(ApplyRejection::conflict(
            "certificate identity does not match persisted issuance record",
        )
        .into());
    }

    if !rec.cert_pem.is_empty() {
        let ca_dn = pki::cert_subject_dn_der(ca.root_cert_pem.as_bytes()).map_err(|_| {
            ApplyRejection::conflict("active CA certificate cannot be parsed for issuer match")
        })?;
        let leaf_id = pki::leaf_cert_identity(rec.cert_pem.as_bytes()).map_err(|_| {
            ApplyRejection::conflict("persisted certificate PEM cannot be parsed for issuer match")
        })?;
        if leaf_id.serial != rec.serial
            || leaf_id.issuer_dn_der != ca_dn
            || leaf_id.aki != Some(ca.ski)
            || leaf_id.principal.fingerprint != rec.fingerprint
            || leaf_id.principal.role != rec.role
            || leaf_id.principal.node_id != rec.node_id
        {
            return Err(ApplyRejection::conflict(
                "persisted certificate issuer or identity does not match active CA",
            )
            .into());
        }
    }

    if rec.revoked {
        let summary = rec.summary(ca.ca_sha256_pin);
        return Ok((
            ApplyOutcome::CertRevoked {
                revision: meta.revision,
                status: RevokeCertStatus::AlreadyRevoked,
                cert: Box::new(summary),
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    }

    rec.revoked = true;
    ISSUED_CERTS_TABLE.put_into(&mut cert_tbl, rec.serial.to_be_bytes().as_slice(), &rec)?;
    drop(cert_tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        cmd.audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);

    let autopilot_certs = (rec.role == PeerRole::Autopilot)
        .then(|| (rec.fingerprint, RegisteredAutopilotCert::from(&rec)))
        .into_iter()
        .collect();
    let summary = rec.summary(ca.ca_sha256_pin);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            autopilot_certs,
            revoked_cert_fingerprints: vec![(rec.fingerprint, rec.serial)],
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::CertRevoked {
            revision: meta.revision,
            status: RevokeCertStatus::Revoked,
            cert: Box::new(summary),
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

fn record_issued_cert_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cert_record: IssuedCertRecord,
    audit: AuditInput,
    consumed_token: Option<JoinTokenRecord>,
    missing_ca_msg: &'static str,
) -> ApplyResult {
    let mut ca_tbl = tx.open_table(CA_STATE_TABLE.def())?;
    let mut ca = CA_STATE_TABLE
        .get_from(&ca_tbl, CA_ROOT_KEY)?
        .ok_or_else(|| Error::Corruption(missing_ca_msg.into()))?;
    if cert_record.serial >= ca.next_serial {
        ca.next_serial = cert_record.serial.saturating_add(1);
        CA_STATE_TABLE.put_into(&mut ca_tbl, CA_ROOT_KEY, &ca)?;
    }
    drop(ca_tbl);

    let mut cert_tbl = tx.open_table(ISSUED_CERTS_TABLE.def())?;
    if cert_tbl
        .get(cert_record.serial.to_be_bytes().as_slice())?
        .is_some()
    {
        return Err(ApplyRejection::conflict("certificate serial already issued").into());
    }
    ISSUED_CERTS_TABLE.put_into(
        &mut cert_tbl,
        cert_record.serial.to_be_bytes().as_slice(),
        &cert_record,
    )?;
    let issued_certs_count = cert_tbl.len()? as usize;
    drop(cert_tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let autopilot_certs = (cert_record.role == PeerRole::Autopilot)
        .then(|| {
            (
                cert_record.fingerprint,
                RegisteredAutopilotCert::from(&cert_record),
            )
        })
        .into_iter()
        .collect();
    let revoked_cert_fingerprints = cert_record
        .revoked
        .then_some((cert_record.fingerprint, cert_record.serial))
        .into_iter()
        .collect();
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            ca_root: Some(ca),
            join_tokens: consumed_token.into_iter().collect(),
            issued_certs_count: Some(issued_certs_count),
            autopilot_certs,
            revoked_cert_fingerprints,
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_pki_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    match cmd {
        ControllerCommand::InitCa { root } => apply_init_ca(tx, meta, *root),
        ControllerCommand::IssueJoinToken { record, audit } => {
            apply_issue_join_token(tx, meta, *record, *audit)
        }
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            apply_revoke_join_token(tx, meta, token_id, *audit)
        }
        ControllerCommand::EnrollCert {
            token_id,
            now_ms,
            cert_record,
            audit,
        } => apply_enroll_cert(tx, meta, token_id, now_ms, *cert_record, *audit),
        ControllerCommand::RenewCert {
            cert_record,
            source_cert,
            audit,
        } => apply_renew_cert(tx, meta, *cert_record, source_cert.map(|src| *src), *audit),
        ControllerCommand::RevokeCert(cmd) => apply_revoke_cert(tx, meta, *cmd),
        _ => Err(ApplyRejection::invalid_arg("unexpected non-pki command").into()),
    }
}
