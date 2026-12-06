//! Conditional hosts-file DNS over restricted SSH, with direct resolver A verification.
use crate::{
    Config, DeploymentId, Error, ManagedDnsRecord, Result, VmId, backend::DnsBackend,
    config::ManagementConfig,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

pub struct SshDnsBackend {
    management: ManagementConfig,
    host: String,
    host_alias: String,
    resolver: IpAddr,
}

#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "lowercase")]
enum Request<'a> {
    Get {
        fqdn: &'a str,
    },
    Upsert {
        expected: Option<&'a ManagedDnsRecord>,
        desired: &'a ManagedDnsRecord,
    },
    Delete {
        expected: &'a ManagedDnsRecord,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecord {
    fqdn: String,
    address: IpAddr,
    vm_id: String,
    deployment: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    record: Option<WireRecord>,
}

impl SshDnsBackend {
    pub fn new(config: &Config) -> Result<Self> {
        config.validate()?;
        let host = if config.dns.host.is_empty() {
            &config.infra.host
        } else {
            &config.dns.host
        };
        if host.is_empty() {
            return Err(Error::InvalidConfig("DNS management host required".into()));
        }
        let alias = if host.contains('.') {
            host.clone()
        } else {
            format!("{host}.{}", config.dns.zone)
        };
        let target = if host == &config.infra.host {
            config
                .infra
                .address
                .map(|a| a.to_string())
                .unwrap_or_else(|| alias.clone())
        } else {
            alias.clone()
        };
        Ok(Self {
            management: config.management.clone(),
            host: target,
            host_alias: alias,
            resolver: config
                .dns
                .resolver
                .ok_or_else(|| Error::InvalidConfig("DNS resolver required".into()))?,
        })
    }

    async fn request(&self, request: &Request<'_>) -> Result<Option<ManagedDnsRecord>> {
        let input = serde_json::to_vec(request)
            .map_err(|_| Error::InvalidConfig("cannot encode DNS request".into()))?;
        let bytes =
            crate::ssh::dns_request(&self.management, &self.host, &self.host_alias, &input).await?;
        let response: Response = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Transport("invalid DNS manager response".into()))?;
        Ok(response.record.map(|r| ManagedDnsRecord {
            fqdn: r.fqdn,
            address: r.address,
            vm_id: VmId(r.vm_id),
            deployment: DeploymentId(r.deployment),
        }))
    }
}

impl DnsBackend for SshDnsBackend {
    async fn read_exact(&self, fqdn: &str) -> Result<Option<ManagedDnsRecord>> {
        let record = self.request(&Request::Get { fqdn }).await?;
        if let Some(record) = &record
            && record.fqdn != fqdn
        {
            return Err(Error::Conflict(
                "DNS manager returned a different name".into(),
            ));
        }
        Ok(record)
    }

    async fn upsert(
        &self,
        expected: Option<&ManagedDnsRecord>,
        desired: &ManagedDnsRecord,
    ) -> Result<()> {
        if self
            .request(&Request::Upsert { expected, desired })
            .await?
            .as_ref()
            != Some(desired)
        {
            return Err(Error::AmbiguousOutcome(format!(
                "DNS update for VM {} requires reread",
                desired.vm_id.0
            )));
        }
        Ok(())
    }

    async fn delete_exact(&self, expected: &ManagedDnsRecord) -> Result<()> {
        if self.request(&Request::Delete { expected }).await?.is_some() {
            return Err(Error::AmbiguousOutcome(format!(
                "DNS deletion for VM {} requires reread",
                expected.vm_id.0
            )));
        }
        Ok(())
    }

    async fn resolves_to(&self, fqdn: &str, address: IpAddr) -> Result<bool> {
        lookup_a(self.resolver, fqdn, address).await
    }
}

fn malformed() -> Error {
    Error::Transport("invalid response from configured DNS resolver".into())
}

fn word(data: &[u8], offset: usize) -> Result<u16> {
    let b = data.get(offset..offset + 2).ok_or_else(malformed)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_name(data: &[u8], offset: &mut usize) -> Result<String> {
    let mut cursor = *offset;
    let mut jumped = false;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let byte = *data.get(cursor).ok_or_else(malformed)?;
        cursor += 1;
        match byte {
            0 => {
                if !jumped {
                    *offset = cursor;
                }
                let name = labels.join(".");
                if name.len() > 253 {
                    return Err(malformed());
                }
                return Ok(name);
            }
            0xc0..=0xff => {
                let low = *data.get(cursor).ok_or_else(malformed)?;
                if !jumped {
                    *offset = cursor + 1;
                    jumped = true;
                }
                cursor = (usize::from(byte & 0x3f) << 8) | usize::from(low);
            }
            1..=63 => {
                let end = cursor + usize::from(byte);
                let label = data.get(cursor..end).ok_or_else(malformed)?;
                if !label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                {
                    return Err(malformed());
                }
                labels.push(
                    std::str::from_utf8(label)
                        .map_err(|_| malformed())?
                        .to_ascii_lowercase(),
                );
                cursor = end;
            }
            _ => return Err(malformed()),
        }
    }
    Err(malformed())
}

async fn lookup_a(resolver: IpAddr, fqdn: &str, expected: IpAddr) -> Result<bool> {
    let IpAddr::V4(expected) = expected else {
        return Err(Error::UnsupportedCapability(
            "DNS readiness requires A/IPv4".into(),
        ));
    };
    let nonce = crate::ssh::request_nonce()?;
    let id = u16::from_str_radix(&nonce[..4], 16).map_err(|_| malformed())?;
    let mut query = Vec::with_capacity(fqdn.len() + 18);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in fqdn.split('.') {
        let length = u8::try_from(label.len()).map_err(|_| malformed())?;
        if length == 0
            || length > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidConfig("invalid DNS query name".into()));
        }
        query.push(length);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let bind = if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|_| Error::Transport("cannot bind DNS query socket".into()))?;
    socket
        .connect(SocketAddr::new(resolver, 53))
        .await
        .map_err(|_| Error::Transport("cannot contact configured DNS resolver".into()))?;
    socket
        .send(&query)
        .await
        .map_err(|_| Error::Transport("DNS query send failed".into()))?;
    let mut packet = [0u8; 4096];
    let length = timeout(Duration::from_secs(3), socket.recv(&mut packet))
        .await
        .map_err(|_| Error::Timeout("configured DNS resolver A lookup".into()))?
        .map_err(|_| Error::Transport("configured DNS resolver receive failed".into()))?;
    let packet = &packet[..length];
    if word(packet, 0)? != id || word(packet, 4)? != 1 {
        return Err(malformed());
    }
    let flags = word(packet, 2)?;
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 {
        return Err(malformed());
    }
    if flags & 0xf == 3 {
        return Ok(false);
    }
    if flags & 0xf != 0 {
        return Err(Error::Transport(
            "configured DNS resolver returned failure".into(),
        ));
    }
    if packet.get(12..query.len()) != query.get(12..) {
        return Err(malformed());
    }
    let mut offset = query.len();
    let mut addresses = BTreeSet::new();
    for _ in 0..word(packet, 6)? {
        let owner = read_name(packet, &mut offset)?;
        let kind = word(packet, offset)?;
        let class = word(packet, offset + 2)?;
        let size = usize::from(word(packet, offset + 8)?);
        offset += 10;
        let data = packet.get(offset..offset + size).ok_or_else(malformed)?;
        if kind == 1 && class == 1 && owner == fqdn {
            let bytes: [u8; 4] = data.try_into().map_err(|_| malformed())?;
            addresses.insert(Ipv4Addr::from(bytes));
        }
        offset += size;
    }
    Ok(addresses.len() == 1 && addresses.contains(&expected))
}

#[cfg(test)]
mod tests {
    use super::read_name;

    #[test]
    fn compressed_dns_names_keep_resource_record_offset_and_reject_cycles() {
        let packet = b"\x03app\x04test\0\xc0\x00";
        let mut offset = 10;
        assert_eq!(read_name(packet, &mut offset).unwrap(), "app.test");
        assert_eq!(offset, 12);
        assert!(read_name(b"\xc0\x00", &mut 0).is_err());
        assert!(read_name(b"\x05app", &mut 0).is_err());
    }
}
