//! Compact contract tests for explicit StorageTopology agent config parsing and runtime guards.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use gamja_agent::{AgentConfig, AgentNode};
use placement::{MediaClass, TierRole};
use std::{fs, path::Path, process::Command};

fn write_and_read(dir: &Path, name: &str, toml_text: &str) -> model::Result<AgentConfig> {
    let path = dir.join(name);
    fs::write(&path, toml_text).unwrap();
    AgentConfig::read(&path)
}

#[test]
fn storage_topology_config_round_trip_and_rejection_table() {
    let dir = tempfile::tempdir().unwrap();
    let base = |storage_extra: &str| {
        format!(
            "node_id = \"rel-agent-node-d-0\"\nrack = \"rack-0\"\ndevices = [\"/dev/gamja0\", \"/dev/gamja1\"]\njoin_candidates = [\"/dev/gamja-spare1\"]\nexpected_pool_id = \"{}\"\nrpc_bind = \"0.0.0.0:7000\"\nmetrics_bind = \"0.0.0.0:9090\"\n[storage]\nmedia_class = \"nvme\"\nzone = \"zone-a\"\nprimary_affinity = 70\n{storage_extra}\n[cluster]\ncontroller_seeds = [\"https://gamja-controller.gamja-control.svc.cluster.local:7443\"]\npki_dir = \"/run/gamja/pki\"\n",
            "ab".repeat(16)
        )
    };
    let valid = base(
        "[[storage.microstore_disks]]\ndisk_id = \"primary\"\ncontrol_path = \"/dev/gamja0\"\nmedia_class = \"nvme\"\ndisk_class = \"tier-fast\"\ntier_role = \"hot\"\n[storage.microstore_disks.labels]\nslot = \"bay-0\"\n[[storage.microstore_disks]]\ndisk_id = \"extra-1\"\ncontrol_path = \"/dev/gamja1\"\nmedia_class = \"hdd\"\ndisk_class = \"archive-hdd\"\ntier_role = \"hybrid\"\n[storage.microstore_disks.labels]\nbulk = \"true\"\n",
    );
    let cfg = write_and_read(dir.path(), "valid.toml", &valid).unwrap();
    assert_eq!(cfg.storage.microstore_disks.len(), 2);
    let primary = cfg.storage.disk_metadata("primary").unwrap();
    assert_eq!(
        (
            primary.media_class,
            primary.disk_class.as_deref(),
            primary.tier_role
        ),
        (MediaClass::Nvme, Some("tier-fast"), Some(TierRole::Hot))
    );
    assert_eq!(
        primary.labels.get("slot").map(String::as_str),
        Some("bay-0")
    );
    let extra = cfg.storage.disk_metadata("extra-1").unwrap();
    assert_eq!(
        (
            extra.media_class,
            extra.disk_class.as_deref(),
            extra.tier_role
        ),
        (MediaClass::Hdd, Some("archive-hdd"), Some(TierRole::Hybrid))
    );
    assert_eq!(cfg.storage.disk_metadata_by_id().len(), 2);

    for (label, extra_toml) in [
        (
            "cold-nvme-disk",
            "[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\nmedia_class = \"nvme\"\ntier_role = \"cold\"\n",
        ),
        (
            "cold-node-role",
            "tier_role = \"cold\"\n[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\nmedia_class = \"hdd\"\n",
        ),
        (
            "dup-disk-id",
            "[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\n[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja1\"\n",
        ),
        (
            "dup-control-path",
            "[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\n[[storage.microstore_disks]]\ndisk_id = \"d1\"\ncontrol_path = \"/dev/gamja0\"\n",
        ),
        (
            "candidate-overlap",
            "[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja-spare1\"\n",
        ),
        (
            "unknown-field",
            "[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\nunknown_key = true\n",
        ),
        (
            "bad-disk-class",
            "[[storage.microstore_disks]]\ndisk_id = \"d0\"\ncontrol_path = \"/dev/gamja0\"\ndisk_class = \"bad class!\"\n",
        ),
    ] {
        assert!(
            write_and_read(dir.path(), &format!("{label}.toml"), &base(extra_toml)).is_err(),
            "{label} must fail validation"
        );
    }

    // Two independent formatted pools without explicit microstore_disks must fail closed.
    let (p1, p2) = (dir.path().join("p1.img"), dir.path().join("p2.img"));
    drop(
        pool::Pool::create_self_contained_image(&p1, 32 << 20, volume::Limits::default()).unwrap(),
    );
    drop(
        pool::Pool::create_self_contained_image(&p2, 32 << 20, volume::Limits::default()).unwrap(),
    );
    let mut implicit_cfg = super::base_cfg(&p1, false);
    implicit_cfg.datasets.devices = vec![p1, p2];
    let err = AgentNode::start(implicit_cfg)
        .err()
        .expect("implicit independent devices must fail closed");
    assert!(
        err.to_string().contains("microstore_disks"),
        "unexpected error: {err}"
    );
}

#[test]
fn helm_rendered_heterogeneous_agent_configs_parse_in_agent() {
    if Command::new("helm").arg("version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let values = dir.path().join("values.json");
    let chart = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/deploy/helm");
    fs::write(
        &values,
        serde_json::json!({
            "storageTopology": {
                "schemaVersion": "v1alpha1",
                "nodeCount": 3,
                "nodes": {
                    "n0": {
                        "scheduling": { "hostname": "w0", "zone": "z-a", "rack": "r-0" },
                        "primaryAffinity": 90,
                        "disks": {
                            "primary": {
                                "primary": true,
                                "source": { "provision": { "capacity": "50Gi", "storageClass": "sc-a", "volumeMode": "Block", "accessMode": "ReadWriteOncePod" } },
                                "volumeMode": "Block",
                                "devicePath": "/dev/gamja0",
                                "mediaClass": "nvme",
                                "diskClass": "fast-tier",
                                "tierRole": "hot",
                                "labels": { "bay": "0" }
                            },
                            "extra-1": {
                                "primary": false,
                                "source": { "existingClaim": "c-n0-extra" },
                                "volumeMode": "Block",
                                "devicePath": "/dev/gamja1",
                                "mediaClass": "hdd",
                                "diskClass": "bulk-tier",
                                "labels": { "role": "extra" }
                            }
                        }
                    },
                    "n1": {
                        "scheduling": { "hostname": "w1", "zone": "z-b", "rack": "r-1" },
                        "disks": {
                            "primary": {
                                "primary": true,
                                "source": { "provision": { "capacity": "100Gi", "volumeMode": "Block", "accessMode": "ReadWriteOncePod" } },
                                "volumeMode": "Block",
                                "devicePath": "/dev/gamja0",
                                "mediaClass": "ssd"
                            }
                        }
                    },
                    "n2": {
                        "scheduling": { "hostname": "w2", "zone": "z-c", "rack": "r-2" },
                        "disks": {
                            "primary": {
                                "primary": true,
                                "source": { "provision": { "capacity": "200Gi", "volumeMode": "Block", "accessMode": "ReadWriteOncePod" } },
                                "volumeMode": "Block",
                                "devicePath": "/dev/gamja0",
                                "mediaClass": "ssd"
                            },
                            "cand-1": {
                                "primary": false,
                                "kind": "candidate",
                                "source": { "existingClaim": "c-n2-cand" },
                                "volumeMode": "Block",
                                "devicePath": "/dev/gamja-cand1",
                                "mediaClass": "nvme"
                            }
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new("helm")
        .args([
            "template",
            "rel",
            chart.to_str().unwrap(),
            "-f",
            values.to_str().unwrap(),
            "-s",
            "templates/configmap.yaml",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest = String::from_utf8(out.stdout).unwrap();
    let mut parsed = 0usize;
    for doc in manifest.split("\n---") {
        if !doc.contains("agent.toml: |") {
            continue;
        }
        let body = doc
            .split_once("agent.toml: |\n")
            .unwrap()
            .1
            .lines()
            .filter_map(|l| l.strip_prefix("    "))
            .collect::<Vec<_>>()
            .join("\n");
        let cfg = write_and_read(dir.path(), &format!("node-{parsed}.toml"), &body).unwrap();
        if cfg.identity.node_id.ends_with("-n0-0") {
            assert_eq!(
                cfg.storage
                    .disk_metadata("primary")
                    .unwrap()
                    .disk_class
                    .as_deref(),
                Some("fast-tier")
            );
            assert_eq!(
                cfg.storage.disk_metadata("extra-1").unwrap().media_class,
                MediaClass::Hdd
            );
        }
        if cfg.identity.node_id.ends_with("-n2-0") {
            assert_eq!(
                cfg.datasets.join_candidates,
                vec![std::path::PathBuf::from("/dev/gamja-cand1")]
            );
        }
        parsed += 1;
    }
    assert_eq!(parsed, 3);
}
