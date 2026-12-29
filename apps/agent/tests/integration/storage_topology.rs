//! Compact contract tests for explicit StorageTopology agent config parsing and runtime guards.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use contracts::files::FileKind;
use gamja_agent::{AgentConfig, AgentNode};
use placement::{MediaClass, TierRole};
use std::{fs, path::Path, process::Command};

fn write_and_read(dir: &Path, name: &str, toml_text: &str) -> model::Result<AgentConfig> {
    let path = dir.join(name);
    fs::write(&path, toml_text).unwrap();
    AgentConfig::read(&path)
}

#[test]
fn storage_topology_config_round_trip_and_rejection_table() -> model::Result<()> {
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
    let root = dir.path().join("stores");
    let images = (0..4)
        .map(|i| root.join(format!("shard-{i:03}/pool.img")))
        .collect::<Vec<_>>();
    let first = &images[0];
    let mut start = super::base_cfg(first, false);
    let mut implicit_cfg = start.clone();
    let mut disk = cfg.storage.microstore_disks[0].clone();
    disk.control_path = root.clone();
    disk.shards_override = Some(images.len());
    start.storage.microstore_disks = vec![disk];
    let cap = volume::block_container::MIN_CONTAINER_CAPACITY;
    gamja_agent::test_support::create_storage_images(&start, cap)?;
    implicit_cfg.datasets.devices = images[..2].to_vec();
    let err = AgentNode::start(implicit_cfg).err().unwrap();
    assert!(
        err.to_string().contains("microstore_disks"),
        "unexpected error: {err}"
    );
    fn tree(dir: &Path) -> model::Result<Vec<(std::path::PathBuf, Vec<u8>)>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let bytes = if path.is_dir() {
                entries.extend(tree(&path)?);
                Vec::new()
            } else {
                fs::File::open(&path)?.try_lock().unwrap();
                fs::read(&path)?
            };
            entries.push((path, bytes));
        }
        entries.sort();
        Ok(entries)
    }
    let missing = root.join("missing");
    let before = tree(dir.path())?;
    for (count, devices, name) in [
        (1, vec![missing.clone()], "missing"),
        (4, images[..2].to_vec(), "shard-001"),
        (2, vec![root.clone(), root.clone()], "duplicate"),
        (2, vec![first.clone(), missing], "missing"),
        (4, images.clone(), "expected_pool_id"),
    ] {
        let mut bad = start.clone();
        let disk = &mut bad.storage.microstore_disks[0];
        disk.shards_override = Some(count);
        disk.devices = devices;
        if name == "expected_pool_id" {
            bad.identity.expected_pool_id = Some("ab".repeat(16));
        }
        let err = AgentNode::start(bad).err().expect(name).to_string();
        assert!(
            err.contains("primary") && err.contains(name) && err.contains(root.to_str().unwrap()),
            "{err}"
        );
        assert!(tree(dir.path())? == before);
    }
    let mapped = root.join("mapped");
    let one = dir.path().join("one");
    let lone = one.join("shard-000/pool.img");
    for (control, count, devices) in [
        (&root, 4, vec![]),
        (&root, 4, vec![]),
        (&root, 4, vec![root.clone()]),
        (&mapped, 4, images.clone()),
        (&one, 1, vec![]),
        (&lone, 1, vec![lone.clone()]),
    ] {
        let disk = &mut start.storage.microstore_disks[0];
        disk.control_path = control.clone();
        disk.shards_override = Some(count);
        disk.devices = devices;
        if control == &one {
            // Three registered stores cannot just be left out; one lane takes its own pool.
            let mut fewer = start.clone();
            fewer.storage.microstore_disks[0].control_path = root.clone();
            let refused = AgentNode::start(fewer).err().unwrap().to_string();
            assert!(refused.contains("requires relocation"), "{refused}");
            start.identity.expected_pool_id = None;
            fs::create_dir(&one)?;
            gamja_agent::test_support::create_storage_images(&start, cap)?;
        }
        let create = start.identity.expected_pool_id.is_none();
        let node = AgentNode::start(start.clone())?;
        start.identity.expected_pool_id = Some(node.pool_id_hex());
        assert_eq!(node.microstore_router().shards().len(), count);
        for shard in node.microstore_router().shards().iter() {
            let fs = shard.filesystem(model::DatasetId(42), create)?;
            let name = format!("marker-{}", shard.shard_id);
            if create {
                fs.create_node(fs.root(), &name, FileKind::File, &Default::default(), None)?;
            }
            fs.lookup(fs.root(), &name)?;
        }
        node.shutdown()?;
    }
    let data = root.join("data");
    volume::device::Group::open(std::slice::from_ref(&lone))?.join_image(&data, cap)?;
    start.storage.microstore_disks[0].devices = vec![data, lone.clone()];
    let node = AgentNode::start(start)?;
    let fs = node.microstore_router().shards()[0].filesystem(model::DatasetId(42), false)?;
    fs.lookup(fs.root(), "marker-0")?;
    drop(fs);
    node.shutdown()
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
