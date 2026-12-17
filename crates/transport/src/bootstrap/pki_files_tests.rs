use super::*;
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use std::net::{IpAddr, Ipv4Addr};

const STEPS: [PersistStep; 6] = [
    PersistStep::CaWritten,
    PersistStep::CertWritten,
    PersistStep::KeyWritten,
    PersistStep::GenerationSynced,
    PersistStep::AliasesLinked,
    PersistStep::Switched,
];

struct Triplet {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn issue(ca: &CaAuthority, ca_pem: &str, serial: u64) -> Result<Triplet> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial,
        role: PeerRole::Agent,
        node_id: "agent-1",
        dns_names: &[],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: pki::now_secs(),
    })?;
    Ok(Triplet {
        ca: ca_pem.as_bytes().to_vec(),
        cert: leaf.cert_pem.into_bytes(),
        key: kp.key_pem.as_bytes().to_vec(),
    })
}

/// Two consecutive generations (enrollment, then renewal with a fresh keypair).
fn generations() -> Result<(Triplet, Triplet)> {
    let (root, ca) = CaAuthority::generate("pki-gen-test", pki::now_secs())?;
    Ok((
        issue(&ca, &root.cert_pem, 2)?,
        issue(&ca, &root.cert_pem, 3)?,
    ))
}

fn write(dir: &Path, t: &Triplet) -> Result<()> {
    write_pki_files_atomic(dir, &t.ca, &t.cert, &t.key)
}

fn crash_at(dir: &Path, t: &Triplet, step: PersistStep) -> Result<()> {
    let err = persist_generation(dir, &t.ca, &t.cert, &t.key, &mut |s| {
        if s == step {
            Err(Error::corruption("injected crash"))
        } else {
            Ok(())
        }
    })
    .expect_err("injected crash must abort the commit");
    assert!(matches!(err, Error::Corruption(_)), "{err:?}");
    Ok(())
}

fn assert_selected(dir: &Path, t: &Triplet) -> Result<()> {
    let m = load_committed_pki(dir)?.expect("a committed generation must be selected");
    assert_eq!(
        (m.ca_pem.as_slice(), m.cert_pem.as_slice()),
        (&t.ca[..], &t.cert[..])
    );
    assert_eq!(m.key_pem.as_slice(), &t.key[..]);
    pki::tls::client(&m.ca_pem, &m.cert_pem, &m.key_pem)?;
    Ok(())
}

/// Triplet readable through the root `ca.crt`/`tls.crt`/`tls.key` paths, all-or-nothing: either
/// every root path resolves or none does, so root readers never observe a partial set.
fn root_view(dir: &Path) -> Result<Option<Triplet>> {
    let read = |name: &str| match model::fs::read_bounded(&dir.join(name), MAX_PEM_BYTES) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    match (read(CA_FILE)?, read(CERT_FILE)?, read(KEY_FILE)?) {
        (Some(ca), Some(cert), Some(key)) => Ok(Some(Triplet { ca, cert, key })),
        (None, None, None) => Ok(None),
        _ => panic!("root PKI paths expose a partial triplet"),
    }
}

/// Root paths expose exactly `want` (or nothing), and agree with the committed generation.
fn assert_root_view(dir: &Path, want: Option<&Triplet>, step: PersistStep) -> Result<()> {
    let view = root_view(dir)?;
    let got = view.as_ref().map(|t| (&t.ca, &t.cert, &t.key));
    assert_eq!(got, want.map(|t| (&t.ca, &t.cert, &t.key)), "{step:?}");
    Ok(())
}

/// After a completed commit exactly one generation, no staging links, and aliases that resolve
/// to the committed triplet.
fn assert_clean(dir: &Path, t: &Triplet) -> Result<()> {
    assert_selected(dir, t)?;
    let mut generations = 0;
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().into_string().expect("utf-8 name");
        generations += usize::from(parse_generation_name(&name).is_some());
        assert!(!name.ends_with(".next"), "stale staging link {name}");
    }
    assert_eq!(generations, 1);
    for (alias, want) in [(CA_FILE, &t.ca), (CERT_FILE, &t.cert), (KEY_FILE, &t.key)] {
        let path = dir.join(alias);
        assert!(std::fs::symlink_metadata(&path)?.file_type().is_symlink());
        assert_eq!(&model::fs::read_bounded(&path, MAX_PEM_BYTES)?, want);
    }
    Ok(())
}

#[test]
fn commit_round_trips_single_generation_with_aliases() -> Result<()> {
    let (a, b) = generations()?;
    let dir = tempfile::tempdir()?;
    assert!(load_committed_pki(dir.path())?.is_none());
    write(dir.path(), &a)?;
    assert_clean(dir.path(), &a)?;
    write(dir.path(), &b)?;
    assert_clean(dir.path(), &b)?;
    assert_eq!(active_generation(dir.path())?, Some(2));
    assert_eq!(
        committed_ca_path(dir.path())?,
        Some(dir.path().join(generation_name(2)).join(CA_FILE))
    );
    Ok(())
}

#[test]
fn crash_at_each_boundary_during_first_enrollment_selects_nothing_or_new() -> Result<()> {
    let (a, _) = generations()?;
    for step in STEPS {
        let dir = tempfile::tempdir()?;
        crash_at(dir.path(), &a, step)?;
        if step == PersistStep::Switched {
            assert_selected(dir.path(), &a)?;
            assert_root_view(dir.path(), Some(&a), step)?;
        } else {
            assert!(load_committed_pki(dir.path())?.is_none(), "{step:?}");
            assert!(committed_ca_path(dir.path())?.is_none(), "{step:?}");
            assert_root_view(dir.path(), None, step)?;
        }
        write(dir.path(), &a)?;
        assert_clean(dir.path(), &a)?;
    }
    Ok(())
}

#[test]
fn crash_at_each_boundary_during_renewal_selects_one_complete_generation() -> Result<()> {
    let (a, b) = generations()?;
    for step in STEPS {
        let dir = tempfile::tempdir()?;
        write(dir.path(), &a)?;
        crash_at(dir.path(), &b, step)?;
        let committed = if step == PersistStep::Switched {
            &b
        } else {
            &a
        };
        assert_selected(dir.path(), committed)?;
        assert_root_view(dir.path(), Some(committed), step)?;
        // Restart retries the renewal: residue from the interrupted commit is swept.
        write(dir.path(), &b)?;
        assert_clean(dir.path(), &b)?;
    }
    Ok(())
}

#[test]
fn mismatched_committed_cert_and_key_are_rejected_then_recovered() -> Result<()> {
    let (a, b) = generations()?;
    let dir = tempfile::tempdir()?;
    write(dir.path(), &a)?;
    let gen_dir = dir.path().join(generation_name(1));
    model::fs::atomic_write(&gen_dir.join(KEY_FILE), &b.key, Some(0o600))?;
    assert!(load_committed_pki(dir.path())?.is_none());
    std::fs::remove_file(gen_dir.join(CERT_FILE))?;
    assert!(load_committed_pki(dir.path())?.is_none());
    // Re-enrollment commits a fresh generation over the rejected one.
    write(dir.path(), &b)?;
    assert_clean(dir.path(), &b)?;
    Ok(())
}

#[test]
fn flat_three_file_layout_and_foreign_pointer_are_not_committed() -> Result<()> {
    let (a, b) = generations()?;
    let dir = tempfile::tempdir()?;
    for (name, bytes) in [(CA_FILE, &a.ca), (CERT_FILE, &a.cert), (KEY_FILE, &a.key)] {
        model::fs::atomic_write(&dir.path().join(name), bytes, Some(0o600))?;
    }
    assert!(load_committed_pki(dir.path())?.is_none());
    assert!(committed_ca_path(dir.path())?.is_none());
    create_symlink(Path::new("elsewhere"), &dir.path().join(CURRENT))?;
    assert!(load_committed_pki(dir.path())?.is_none());
    write(dir.path(), &b)?;
    assert_clean(dir.path(), &b)?;
    Ok(())
}

#[test]
fn crash_at_each_boundary_during_flat_layout_upgrade_keeps_root_paths_consistent() -> Result<()> {
    let (a, b) = generations()?;
    for step in STEPS {
        let dir = tempfile::tempdir()?;
        for (name, bytes) in [(CA_FILE, &a.ca), (CERT_FILE, &a.cert), (KEY_FILE, &a.key)] {
            model::fs::atomic_write(&dir.path().join(name), bytes, Some(0o600))?;
        }
        crash_at(dir.path(), &b, step)?;
        match step {
            // Commit point reached: both views expose the new generation.
            PersistStep::Switched => {
                assert_selected(dir.path(), &b)?;
                assert_root_view(dir.path(), Some(&b), step)?;
            }
            // Flat files replaced by aliases through the not-yet-committed `current`.
            PersistStep::AliasesLinked => {
                assert!(load_committed_pki(dir.path())?.is_none());
                assert_root_view(dir.path(), None, step)?;
            }
            // Nothing touched at the root yet: the untouched flat triplet stays intact.
            _ => {
                assert!(load_committed_pki(dir.path())?.is_none());
                assert_root_view(dir.path(), Some(&a), step)?;
            }
        }
        // Restart re-enrolls and commits the upgrade.
        write(dir.path(), &b)?;
        assert_clean(dir.path(), &b)?;
    }
    Ok(())
}
