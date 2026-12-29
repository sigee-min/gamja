use super::{
    AgentConfig, AgentDatasetConfig, AgentIdentityConfig, AgentNetworkConfig, AgentSecurityConfig,
    BlockConfig, ClusterConfig, EcSettings, GcSettings, LifecycleSettings, MemoryLimits,
    NfsRootConfig, StorageSettings, helpers::parse_hex16,
};
use contracts::replication::ReplicaId;
use gateway_kit::EnvReader;
use model::{Error, Result, env};
use transport::{BootstrapConfig, BootstrapMode};

impl AgentConfig {
    /// Build configuration solely from environment variables (for Docker Compose / K8s / E2E).
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic env-only constructor for unit testing.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut cfg = Self {
            identity: AgentIdentityConfig::default(),
            network: AgentNetworkConfig::default(),
            security: AgentSecurityConfig::default(),
            datasets: AgentDatasetConfig::default(),
            limits: MemoryLimits::default(),
            storage: StorageSettings::default(),
            gc: GcSettings::default(),
            ec: EcSettings::default(),
            lifecycle: LifecycleSettings::default(),
            cdc_retention_ms: super::default_cdc_retention_ms(),
            cluster: None,
            nfs_root: None,
            block: Some(BlockConfig::default()),
            replication: None,
        };
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        gateway_kit::bind_env!(self, &env;
            str_any [env::NODE_ID, "HOSTNAME"] => identity.node_id,
            str "GAMJA_RACK" => identity.rack,
            |c, e| {
                if let Some(v) = e.get("GAMJA_REPLICA_ID") {
                    c.identity.replica_id = Some(ReplicaId(parse_hex16(&v)?));
                }
            },
            csv_paths env::DEVICES => datasets.devices,
            opt_path env::METADATA_DIR => datasets.metadata_directory,
            opt_str "GAMJA_EXPECTED_POOL_ID" => identity.expected_pool_id,
            parse env::AGENT_BIND => network.rpc_bind,
            opt_str "GAMJA_AGENT_ADVERTISE" => network.advertise_addr,
            opt_str env::ID_VAULT_URL => network.id_vault_url,
            metrics_bind => network.metrics_bind,
            parse "GAMJA_HEARTBEAT_INTERVAL_MS" => network.heartbeat_interval_ms,
            opt_parse "GAMJA_MEMORY_BYTES" => limits.memory_bytes,
            parse "GAMJA_MAX_BLOCKING_WORKERS" => network.max_blocking_workers,
            parse env::DRAIN_TIMEOUT_SECS => network.drain_timeout_seconds,
            csv_paths "GAMJA_JOIN_CANDIDATES" => datasets.join_candidates,
            opt_path env::TLS_DIR => security.tls_dir,
            opt_str env::S3_FUNCTION_ENDPOINT => network.s3_function_endpoint,
            bool "GAMJA_AGENT_ALLOW_CONSOLE_ADMIN" => security.allow_console_admin,
            parse "GAMJA_GC_INTERVAL_SECS" => gc.interval_secs,
            parse "GAMJA_GC_BANDWIDTH_MIB_S" => gc.bandwidth_mib_s,
            parse "GAMJA_GC_SNAPSHOT_PIN_TTL_SECS" => gc.snapshot_pin_ttl_secs,
            parse "GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS" => gc.high_pressure_pin_ttl_secs,
            parse "GAMJA_SCRUB_INTERVAL_SECS" => gc.scrub_interval_secs,
            bool "GAMJA_EC_AUTO_SEAL_ENABLED" => ec.auto_seal_enabled,
            parse "GAMJA_EC_AUTO_SEAL_INTERVAL_SECS" => ec.auto_seal_interval_secs,
            parse "GAMJA_EC_RECLAIM_INTERVAL_SECS" => ec.reclaim_interval_secs,
            parse "GAMJA_ILM_INTERVAL_SECS" => lifecycle.ilm_interval_secs,
            parse "GAMJA_ILM_BATCH_SIZE" => lifecycle.ilm_batch_size,
            parse "GAMJA_SNAPSHOT_INTERVAL_SECS" => lifecycle.snapshot_interval_secs,
            parse "GAMJA_MEDIA_CLASS" => storage.media_class,
            parse "GAMJA_NVME_SHARDS_PER_DISK" => storage.nvme_shards_per_disk,
            parse "GAMJA_SSD_SHARDS_PER_DISK" => storage.ssd_shards_per_disk,
            opt_str "GAMJA_ZONE" => storage.zone,
            opt_parse "GAMJA_TIER_ROLE" => storage.tier_role,
            opt_parse "GAMJA_PRIMARY_AFFINITY" => storage.primary_affinity,
            opt_parse "GAMJA_MAX_CONNECTIONS" => storage.max_connections,
            opt_parse "GAMJA_MEMTABLE_BUDGET_BYTES" => storage.memtable_budget_bytes,
            opt_parse "GAMJA_WAL_GROUP_COMMIT_MAX" => storage.wal_group_commit_max,
            opt_parse "GAMJA_SCRUB_IOPS_CAP" => storage.scrub_iops_cap,
            opt_parse "GAMJA_BACKGROUND_WORKER_THREADS" => storage.background_worker_threads,
            |c, e| {
                let dataset = gateway_kit::config::parse_env(e, env::NFS_DATASET, None)?;
                let tenant = e.getter()("GAMJA_NFS_ROOT_TENANT");
                let create = e.get_bool("GAMJA_NFS_CREATE")?;
                let read_only = e.get_bool("GAMJA_NFS_READ_ONLY")?;
                let root_mode = e
                    .get("GAMJA_NFS_ROOT_MODE")
                    .map(|m| {
                        u32::from_str_radix(m.trim_start_matches("0o"), 8)
                            .map_err(|err| Error::invalid_input("invalid GAMJA_NFS_ROOT_MODE", err))
                    })
                    .transpose()?;
                let root_uid = gateway_kit::config::parse_env(e, "GAMJA_NFS_ROOT_UID", None)?;
                let root_gid = gateway_kit::config::parse_env(e, "GAMJA_NFS_ROOT_GID", None)?;
                if let Some(root) = c
                    .nfs_root
                    .as_mut()
                    .filter(|r| dataset.is_none_or(|d| d == r.dataset))
                {
                    if let Some(tenant) = tenant { root.tenant = tenant; }
                    root.create = create.unwrap_or(root.create);
                    root.read_only = read_only.unwrap_or(root.read_only);
                    root.root_mode = root_mode.or(root.root_mode);
                    root.root_uid = root_uid.or(root.root_uid);
                    root.root_gid = root_gid.or(root.root_gid);
                } else if let Some(dataset) = dataset {
                    c.nfs_root = Some(NfsRootConfig {
                        tenant: tenant.unwrap_or_default(),
                        dataset,
                        create: create.unwrap_or(true),
                        read_only: read_only.unwrap_or(false),
                        root_mode,
                        root_uid,
                        root_gid,
                    });
                }
                if let Some(shard) = gateway_kit::config::parse_env(e, "GAMJA_BLOCK_SHARD", None)? {
                    c.block.get_or_insert_with(BlockConfig::default).shard = shard;
                }
                for (key, is_writer) in [("GAMJA_BLOCK_WRITER", true), ("GAMJA_BLOCK_ADMIN_ID", false)] {
                    if let Some(v) = e.get(key) {
                        let block = c.block.get_or_insert_with(BlockConfig::default);
                        if is_writer {
                            block.local_writer = Some(v);
                        } else {
                            block.admin_identity = Some(v);
                        }
                    }
                }
                if e.has(env::CONTROLLER) {
                    let boot = BootstrapConfig::from_env_with(e.getter())?;
                    let parsed = match boot.mode {
                        BootstrapMode::Cluster {
                            controller_seeds, join_token, pki_dir, node_id, dns_names, ip_addrs,
                            renew_before_secs, ..
                        } => Some((
                            controller_seeds,
                            join_token.map(|t| contracts::SecretString::new(t.as_str())),
                            pki_dir, node_id, dns_names, ip_addrs, renew_before_secs,
                        )),
                        BootstrapMode::ClusterK8s {
                            controller_seeds, pki_dir, node_id, dns_names, ip_addrs,
                            renew_before_secs, ..
                        } => Some((
                            controller_seeds, None, pki_dir, node_id, dns_names, ip_addrs,
                            renew_before_secs,
                        )),
                        BootstrapMode::DirectAgent { .. } => None,
                    };
                    if let Some((controller_seeds, join_token, pki_dir, node_id, dns_names, ip_addrs, renew_before_secs)) = parsed {
                        c.identity.node_id = node_id;
                        c.cluster = Some(ClusterConfig {
                            controller_seeds, join_token, pki_dir, dns_names, ip_addrs,
                            renew_before_secs,
                        });
                    }
                }
                if let Some(cluster) = c.cluster.as_mut() {
                    e.set_csv(env::CERT_DNS, &mut cluster.dns_names);
                    e.set_csv(env::CERT_IPS, &mut cluster.ip_addrs);
                }
            },
        );
        Ok(())
    }
}
