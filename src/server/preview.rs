//! Read-only preview of the startup reconciliation policy.
use anyhow::{Result, bail};
use serde::Serialize;

use crate::config::{ServerConfig, hash_token, ips_conflict, normalize_and_validate_hostname};
use crate::proto::DEFAULT_UDP_IDLE_SECS;
use crate::server::store::Store;

#[derive(Debug, Serialize)]
pub struct PreviewItem {
    kind: &'static str,
    id: String,
    disposition: &'static str,
    differing_fields: Vec<&'static str>,
}

fn item(
    kind: &'static str,
    id: &str,
    disposition: &'static str,
    differing_fields: Vec<&'static str>,
) -> PreviewItem {
    PreviewItem {
        kind,
        id: id.into(),
        disposition,
        differing_fields,
    }
}

fn default_name<'a>(name: &'a str, id: &'a str) -> &'a str {
    if name.is_empty() { id } else { name }
}

macro_rules! difference {
    ($list:ident, $field:literal, $left:expr, $right:expr) => {
        if $left != $right {
            $list.push($field);
        }
    };
}

pub fn preview(cfg: &ServerConfig) -> Result<Vec<PreviewItem>> {
    cfg.validate()
        .map_err(|_| anyhow::anyhow!("configuration validation failed"))?;
    match std::fs::symlink_metadata(cfg.server.data_dir.join(".portlink-incomplete")) {
        Ok(_) => bail!("incomplete backup or restore; do not use this directory"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let snapshot = Store::config_snapshot(&cfg.server.data_dir.join("portlink.db"))
        .map_err(|_| anyhow::anyhow!("could not read current database schema and rules"))?;
    let (clients, forwards, routes) = (snapshot.clients, snapshot.forwards, snapshot.routes);
    let mut result = Vec::new();
    for desired in &cfg.clients {
        let conflicting_name = clients
            .iter()
            .any(|row| row.id != desired.id && row.name == desired.name)
            || cfg
                .clients
                .iter()
                .any(|other| other.id != desired.id && other.name == desired.name);
        let mut fields = Vec::new();
        let existing = clients.iter().find(|row| row.id == desired.id);
        let disposition = if conflicting_name {
            "possible_name_conflict"
        } else if let Some(row) = existing {
            difference!(fields, "name", row.name, desired.name);
            difference!(fields, "enabled", row.enabled, desired.enabled);
            // Hashes are compared but neither hash nor token is returned.
            difference!(
                fields,
                "token",
                row.token_hash,
                hash_token(desired.token.expose())
            );
            if fields.is_empty() {
                "unchanged"
            } else {
                "startup_updates"
            }
        } else {
            "startup_inserts"
        };
        result.push(item("client", &desired.id, disposition, fields));
    }
    for row in &clients {
        if !cfg.clients.iter().any(|desired| desired.id == row.id) {
            result.push(item("client", &row.id, "database_only_preserved", vec![]));
        }
    }

    for desired in &cfg.forwards {
        let mut fields = Vec::new();
        let disposition = if let Some(row) = forwards.iter().find(|row| row.id == desired.id) {
            difference!(
                fields,
                "name",
                row.name,
                default_name(&desired.name, &desired.id)
            );
            difference!(fields, "client_id", row.client_id, desired.client_id);
            difference!(fields, "proto", row.proto, desired.proto);
            difference!(fields, "bind_addr", row.bind_addr, desired.bind_addr);
            difference!(fields, "public_port", row.public_port, desired.public_port);
            difference!(fields, "target_host", row.target_host, desired.target_host);
            difference!(fields, "target_port", row.target_port, desired.target_port);
            difference!(
                fields,
                "proxy_protocol",
                row.proxy_protocol,
                desired.proxy_protocol
            );
            difference!(fields, "allow_cidrs", row.allow_cidrs, desired.allow_cidrs);
            difference!(
                fields,
                "max_conns",
                row.max_conns,
                desired
                    .max_conns
                    .unwrap_or(cfg.limits.max_conns_per_rule_default)
            );
            difference!(
                fields,
                "udp_idle_secs",
                row.udp_idle_secs,
                desired.udp_idle_secs.unwrap_or(DEFAULT_UDP_IDLE_SECS)
            );
            difference!(
                fields,
                "unbind_when_offline",
                row.unbind_when_offline,
                desired.unbind_when_offline
            );
            difference!(fields, "enabled", row.enabled, desired.enabled);
            if fields.is_empty() {
                "unchanged"
            } else {
                "database_rule_preserved"
            }
        } else if routes.iter().any(|row| row.id == desired.id) {
            "possible_rule_id_conflict"
        } else if desired.enabled
            && forwards.iter().any(|row| {
                row.enabled
                    && row.public_port == desired.public_port
                    && row.proto.overlaps(desired.proto)
                    && ips_conflict(row.bind_addr, desired.bind_addr)
            })
        {
            "possible_listener_conflict"
        } else {
            "startup_inserts"
        };
        result.push(item("forward", &desired.id, disposition, fields));
    }
    for row in &forwards {
        if !cfg.forwards.iter().any(|desired| desired.id == row.id) {
            result.push(item("forward", &row.id, "database_only_preserved", vec![]));
        }
    }

    for desired in &cfg.https_routes {
        let mut fields = Vec::new();
        let hostname = normalize_and_validate_hostname(&desired.hostname)
            .map_err(|_| anyhow::anyhow!("invalid HTTPS hostname"))?;
        let disposition = if let Some(row) = routes.iter().find(|row| row.id == desired.id) {
            difference!(
                fields,
                "name",
                row.name,
                default_name(&desired.name, &desired.id)
            );
            difference!(fields, "client_id", row.client_id, desired.client_id);
            difference!(fields, "hostname", row.hostname, hostname);
            difference!(fields, "target_host", row.target_host, desired.target_host);
            difference!(fields, "target_port", row.target_port, desired.target_port);
            difference!(fields, "allow_cidrs", row.allow_cidrs, desired.allow_cidrs);
            difference!(
                fields,
                "preserve_host",
                row.preserve_host,
                desired.preserve_host
            );
            difference!(
                fields,
                "max_conns",
                row.max_conns,
                desired
                    .max_conns
                    .unwrap_or(cfg.https_proxy.max_conns_per_route_default)
                    .max(1)
            );
            difference!(fields, "enabled", row.enabled, desired.enabled);
            if fields.is_empty() {
                "unchanged"
            } else {
                "database_rule_preserved"
            }
        } else if forwards.iter().any(|row| row.id == desired.id) {
            "possible_rule_id_conflict"
        } else if routes.iter().any(|row| row.hostname == hostname) {
            "hostname_conflict"
        } else {
            "startup_inserts"
        };
        result.push(item("https_route", &desired.id, disposition, fields));
    }
    for row in &routes {
        if !cfg.https_routes.iter().any(|desired| desired.id == row.id) {
            result.push(item(
                "https_route",
                &row.id,
                "database_only_preserved",
                vec![],
            ));
        }
    }
    Ok(result)
}
