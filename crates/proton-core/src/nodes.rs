//! Proton VPN logical server directory parsing and selection.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub load: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_endpoint: Option<Endpoint>,
}

impl Node {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty()
            || self.id.len() > 256
            || !self.id.is_ascii()
            || self.id.chars().any(char::is_control)
            || self.name.is_empty()
            || self.name.len() > 64
            || self.name.chars().any(char::is_control)
            || self.city.len() > 128
            || self.city.chars().any(char::is_control)
            || self.country.len() != 2
            || !self.country.bytes().all(|c| c.is_ascii_uppercase())
            || self.load > 100
        {
            return Err("invalid_node".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SelectedNode {
    pub metadata: Node,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub domain: String,
    pub endpoint: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_endpoint: Option<Endpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_endpoint: Option<Endpoint>,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl SelectedNode {
    pub fn validate(&self) -> Result<(), String> {
        self.metadata.validate()?;
        if self
            .state
            .as_ref()
            .is_some_and(|state| state.len() > 128 || state.chars().any(char::is_control))
        {
            return Err("invalid_node".into());
        }
        if self.label.as_ref().is_some_and(|label| !valid_label(label)) {
            return Err("invalid_node".into());
        }
        let domain = self.domain.as_str();
        if domain.len() > 253
            || domain.is_empty()
            || !domain.is_ascii()
            || domain.split('.').count() < 2
            || domain.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid_node".into());
        }
        if self.endpoint.host.parse::<Ipv4Addr>().is_err()
            || self.endpoint.port == 0
            || self.public_key.len() != 44
        {
            return Err("invalid_node".into());
        }
        if let Some(ep) = &self.tcp_endpoint {
            if ep.host.parse::<Ipv4Addr>().is_err() || ep.port == 0 {
                return Err("invalid_node".into());
            }
        }
        if let Some(ep) = &self.tls_endpoint {
            if ep.host.parse::<Ipv4Addr>().is_err() || ep.port == 0 {
                return Err("invalid_node".into());
            }
        }
        Ok(())
    }

    pub fn socket_addr(&self) -> Result<std::net::SocketAddr, String> {
        let ip: Ipv4Addr = self
            .endpoint
            .host
            .parse()
            .map_err(|_| "invalid_node".to_string())?;
        Ok(std::net::SocketAddr::from((ip, self.endpoint.port)))
    }

    pub fn tcp_socket_addr(&self) -> Result<Option<std::net::SocketAddr>, String> {
        let Some(ep) = &self.tcp_endpoint else {
            return Ok(None);
        };
        let ip: Ipv4Addr = ep.host.parse().map_err(|_| "invalid_node".to_string())?;
        Ok(Some(std::net::SocketAddr::from((ip, ep.port))))
    }

    pub fn tls_socket_addr(&self) -> Result<Option<std::net::SocketAddr>, String> {
        let Some(ep) = &self.tls_endpoint else {
            return Ok(None);
        };
        let ip: Ipv4Addr = ep.host.parse().map_err(|_| "invalid_node".to_string())?;
        Ok(Some(std::net::SocketAddr::from((ip, ep.port))))
    }
}

pub fn valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 64 || !label.is_ascii() {
        return false;
    }
    label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub fn default_ports(config: &Value) -> Result<Vec<u16>, String> {
    config
        .pointer("/DefaultPorts/WireGuard/UDP")
        .and_then(Value::as_array)
        .filter(|ports| !ports.is_empty() && ports.len() <= 32)
        .ok_or_else(|| "invalid_client_configuration".to_string())?
        .iter()
        .map(|port| {
            port.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .ok_or_else(|| "invalid_client_configuration".to_string())
        })
        .collect()
}

pub fn collect_for_tier(
    directory: &Value,
    config: &Value,
    max_tier: u32,
) -> Result<Vec<SelectedNode>, String> {
    let fallback = config
        .pointer("/DefaultPorts/WireGuard/UDP")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 32)
        .ok_or_else(|| "invalid_client_configuration".to_string())?;
    let port = |value: &Value| {
        value
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| *v > 0)
    };
    if fallback.iter().any(|v| port(v).is_none()) {
        return Err("invalid_client_configuration".into());
    }
    let tcp_default_port = config
        .pointer("/DefaultPorts/WireGuard/TCP")
        .and_then(Value::as_array)
        .and_then(|v| v.first())
        .and_then(port)
        .unwrap_or(443);
    let tls_default_port = config
        .pointer("/DefaultPorts/WireGuard/TLS")
        .and_then(Value::as_array)
        .and_then(|v| v.first())
        .and_then(port)
        .unwrap_or(443);
    let extract_alt_endpoint = |physical: &Value, proto_key: &str, default_port: u16, fallback_ip: Ipv4Addr| -> Option<Endpoint> {
        let entry = physical
            .get("EntryPerProtocol")
            .and_then(Value::as_object)
            .and_then(|m| m.get(proto_key))
            .and_then(Value::as_object);
        let addr = entry
            .and_then(|e| e.get("IPv4"))
            .and_then(Value::as_str)
            .and_then(|v| v.parse::<Ipv4Addr>().ok())
            .filter(public)
            .unwrap_or(fallback_ip);
        let alt_port = entry
            .and_then(|e| e.get("Ports"))
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(port)
            .unwrap_or(default_port);
        Some(Endpoint {
            host: addr.to_string(),
            port: alt_port,
        })
    };
    let logicals = directory
        .get("LogicalServers")
        .and_then(Value::as_array)
        .filter(|v| v.len() <= 20000)
        .ok_or_else(|| "invalid_server_directory".to_string())?;
    let mut output = Vec::new();
    let mut ids = BTreeSet::new();
    for logical in logicals {
        if logical
            .get("Tier")
            .and_then(Value::as_u64)
            .is_none_or(|tier| tier > u64::from(max_tier))
            || logical.get("Status").and_then(Value::as_u64).unwrap_or(1) != 1
            || logical
                .get("Features")
                .and_then(Value::as_u64)
                .is_none_or(|v| v & 33 != 0)
        {
            continue;
        }
        let Some(logical_id) = text(logical.get("ID"), 100) else {
            continue;
        };
        if ids.contains(logical_id) {
            continue;
        }
        let Some(name) = text(logical.get("Name"), 64) else {
            continue;
        };
        let Some(country) = logical
            .get("ExitCountry")
            .and_then(Value::as_str)
            .filter(|v| v.len() == 2 && v.bytes().all(|v| v.is_ascii_uppercase()))
        else {
            continue;
        };
        let Some(physicals) = logical.get("Servers").and_then(Value::as_array) else {
            continue;
        };
        for physical in physicals {
            if physical.get("Status").and_then(Value::as_u64) != Some(1) {
                continue;
            }
            let entry = match physical.get("EntryPerProtocol") {
                None | Some(Value::Null) => None,
                Some(Value::Object(protocols)) => match protocols.get("WireGuardUDP") {
                    None => None,
                    Some(Value::Object(entry)) => Some(entry),
                    _ => continue,
                },
                _ => continue,
            };
            let Some(address) = entry
                .map_or_else(|| physical.get("EntryIP"), |entry| entry.get("IPv4"))
                .and_then(Value::as_str)
                .and_then(|v| v.parse::<Ipv4Addr>().ok())
                .filter(public)
            else {
                continue;
            };
            let ports = match entry.and_then(|entry| entry.get("Ports")) {
                None | Some(Value::Null) => fallback,
                Some(Value::Array(ports)) => ports,
                _ => continue,
            };
            if ports.is_empty() || ports.len() > 32 || ports.iter().any(|v| port(v).is_none()) {
                continue;
            }
            let Some(port) = ports.first().and_then(port) else {
                continue;
            };
            let Some(public_key) = physical
                .get("X25519PublicKey")
                .and_then(Value::as_str)
                .filter(|v| v.len() == 44)
            else {
                continue;
            };
            let Ok(raw) = STANDARD.decode(public_key) else {
                continue;
            };
            if raw.len() != 32 || raw.iter().all(|v| *v == 0) || STANDARD.encode(raw) != public_key {
                continue;
            }
            let Some(domain) = text(physical.get("Domain"), 253) else {
                continue;
            };
            let label = match physical.get("Label") {
                None | Some(Value::Null) => None,
                Some(Value::String(label)) if label.trim().is_empty() => None,
                Some(Value::String(label)) if valid_label(label) => Some(label.clone()),
                _ => continue,
            };
            let tcp_endpoint = extract_alt_endpoint(physical, "WireGuardTCP", tcp_default_port, address);
            let node = SelectedNode {
                state: Some(text(logical.get("State"), 128).unwrap_or("").into()),
                metadata: Node {
                    id: logical_id.into(),
                    name: name.into(),
                    country: country.into(),
                    city: text(logical.get("City"), 128).unwrap_or("").into(),
                    load: logical
                        .get("Load")
                        .and_then(Value::as_u64)
                        .unwrap_or(100)
                        .min(100) as u32,
                    tcp_endpoint: tcp_endpoint.clone(),
                },
                domain: domain.into(),
                endpoint: Endpoint {
                    host: address.to_string(),
                    port,
                },
                tcp_endpoint,
                tls_endpoint: extract_alt_endpoint(physical, "WireGuardTLS", tls_default_port, address),
                public_key: public_key.into(),
                label,
            };
            if node.validate().is_ok() {
                output.push(node);
                ids.insert(logical_id);
                break;
            }
        }
    }
    output.sort_by(|a, b| {
        (a.metadata.load, &a.metadata.name, &a.metadata.id).cmp(&(
            b.metadata.load,
            &b.metadata.name,
            &b.metadata.id,
        ))
    });
    output.dedup_by(|a, b| a.metadata.id == b.metadata.id);
    if output.is_empty() {
        return Err("no_free_wireguard_nodes".into());
    }
    Ok(output)
}

fn text(value: Option<&Value>, max: usize) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= max && !v.chars().any(char::is_control))
}

fn public(ip: &Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || a == 100 && (64..=127).contains(&b)
        || a == 169 && b == 254
        || a == 172 && (16..=31).contains(&b)
        || a == 192 && (b == 168 || b == 0 && (c == 0 || c == 2))
        || a == 192 && b == 88 && c == 99
        || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Value {
        json!({"Code":1000,"DefaultPorts":{"WireGuard":{"UDP":[443,51820]}}})
    }

    fn directory() -> Value {
        json!({"Code":1000,"StatusID":"synthetic-status","LogicalServers":[{
            "ID":"logical","Name":"Synthetic Free","Tier":0,"Features":0,
            "ExitCountry":"IS","City":null,
            "StatusReference":{"Index":0,"Penalty":0.0,"Cost":0},
            "Servers":[{"ID":"physical","Status":1,"EntryIP":"8.8.8.8",
                "Domain":"agent.example.invalid","X25519PublicKey":STANDARD.encode([8u8;32])}]
        }]})
    }

    #[test]
    fn v2_directory_yields_free_wireguard_nodes() {
        let nodes = collect_for_tier(&directory(), &config(), 0).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].endpoint.host, "8.8.8.8");
        assert_eq!(nodes[0].endpoint.port, 443);
        assert_eq!(nodes[0].metadata.id, "logical");
        assert_eq!(nodes[0].metadata.load, 100);
        assert_eq!(nodes[0].state.as_deref(), Some(""));
    }

    #[test]
    fn protocol_specific_entry_and_ports_override_defaults() {
        let mut value = directory();
        value["LogicalServers"][0]["Servers"][0]["EntryPerProtocol"] = json!({
            "WireGuardUDP": {"IPv4":"9.9.9.9","Ports":[1194]}
        });
        let nodes = collect_for_tier(&value, &config(), 0).unwrap();
        assert_eq!(nodes[0].endpoint.host, "9.9.9.9");
        assert_eq!(nodes[0].endpoint.port, 1194);
    }

    #[test]
    fn private_or_malformed_entries_are_rejected() {
        let mut value = directory();
        value["LogicalServers"][0]["Servers"][0]["EntryIP"] = json!("127.0.0.1");
        assert!(collect_for_tier(&value, &config(), 0).is_err());
        let mut value = directory();
        value["LogicalServers"][0]["Tier"] = json!(2);
        assert!(collect_for_tier(&value, &config(), 0).is_err());
        assert!(collect_for_tier(&value, &config(), 2).is_ok());
    }
}
