use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};

// Value normally accepts duplicate object keys; requests must reject them at every depth.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON value without duplicate keys")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut values = Map::new();
                while let Some((key, Unique(value))) = map.next_entry::<String, Unique>()? {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                }
                Ok(Unique(Value::Object(values)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
    fqdn: String,
    address: String,
    deployment: String,
    vm_id: String,
}

fn name(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
}
fn fqdn(value: &str, zone: &str) -> bool {
    name(value) && (value == zone || value.strip_suffix(zone).is_some_and(|s| s.ends_with('.')))
}
fn identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
struct Scope {
    network: u32,
    mask: u32,
    prefix: u32,
}
impl Scope {
    fn parse(cidr: &str) -> Result<Self, u8> {
        let (address, suffix) = cidr.split_once('/').unwrap_or((cidr, "32"));
        let address = u32::from(address.parse::<Ipv4Addr>().map_err(|_| 4u8)?);
        let prefix = if suffix.contains('.') {
            let mut mask = u32::from(suffix.parse::<Ipv4Addr>().map_err(|_| 4u8)?);
            if mask != 0 && mask >> 24 == 0 {
                mask = !mask;
            }
            let prefix = mask.leading_ones();
            if mask != u32::MAX.checked_shl(32 - prefix).unwrap_or(0) {
                return Err(4);
            }
            prefix
        } else {
            if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                return Err(4);
            }
            suffix.parse::<u32>().map_err(|_| 4u8)?
        };
        if prefix == 0 || prefix > 32 {
            return Err(4);
        }
        let mask = u32::MAX << (32 - prefix);
        if address & mask != address {
            return Err(4);
        }
        Ok(Self {
            network: address,
            mask,
            prefix,
        })
    }
    fn record(&self, value: Value, zone: &str) -> Result<Record, u8> {
        let record: Record = serde_json::from_value(value).map_err(|_| 4u8)?;
        let ip = record.address.parse::<Ipv4Addr>().map_err(|_| 4u8)?;
        let address = u32::from(ip);
        if !fqdn(&record.fqdn, zone)
            || !identity(&record.deployment)
            || !identity(&record.vm_id)
            || address & self.mask != self.network
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
            || (self.prefix < 31
                && (address == self.network || address == self.network | !self.mask))
        {
            return Err(4);
        }
        Ok(record)
    }
}
fn io<T>(value: std::io::Result<T>) -> Result<T, u8> {
    value.map_err(|_| 4)
}
fn open(path: &Path, flags: rustix::fs::OFlags, mode: rustix::fs::Mode) -> Result<File, u8> {
    rustix::fs::open(path, flags | rustix::fs::OFlags::NOFOLLOW, mode)
        .map(File::from)
        .map_err(|_| 4)
}
fn execute(args: &[String]) -> Result<Value, u8> {
    let mut raw = Vec::new();
    io(std::io::stdin().take(65537).read_to_end(&mut raw))?;
    if raw.len() > 65536 {
        return Err(4);
    }
    let Unique(request) = serde_json::from_slice(&raw).map_err(|_| 4u8)?;
    let request = request.as_object().ok_or(4u8)?;
    let operation = request
        .get("operation")
        .and_then(Value::as_str)
        .ok_or(4u8)?;
    let keys: &[&str] = match operation {
        "get" => &["operation", "fqdn"],
        "upsert" => &["operation", "expected", "desired"],
        "delete" => &["operation", "expected"],
        _ => return Err(4),
    };
    if request.len() != keys.len() || keys.iter().any(|key| !request.contains_key(*key)) {
        return Err(4);
    }
    let (path, zone, cidr) = match args {
        [a, path, b, zone, c, cidr] if a == "--hosts-file" && b == "--zone" && c == "--cidr" => {
            (path.clone(), zone.clone(), cidr.clone())
        }
        [] => {
            let settings: Value =
                serde_json::from_slice(&io(fs::read("/etc/xenkeep/bootstrap.json"))?)
                    .map_err(|_| 4u8)?;
            let setting = |key| {
                settings
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or(4u8)
            };
            (setting("hosts_file")?, setting("zone")?, setting("cidr")?)
        }
        _ => return Err(4),
    };
    if !name(&zone) || !path.starts_with('/') || path.split('/').any(|s| s == "..") {
        return Err(4);
    }
    let scope = Scope::parse(&cidr)?;
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
        || fs::symlink_metadata(format!("{path}.lock")).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(4);
    }
    let expected = request
        .get("expected")
        .filter(|v| !v.is_null())
        .map(|v| scope.record(v.clone(), &zone))
        .transpose()?;
    let desired = if operation == "upsert" {
        Some(scope.record(request["desired"].clone(), &zone)?)
    } else {
        None
    };
    let target = match operation {
        "get" => request["fqdn"]
            .as_str()
            .filter(|s| fqdn(s, &zone))
            .ok_or(4u8)?,
        "upsert" => {
            let desired = desired.as_ref().ok_or(4u8)?;
            if expected.as_ref().is_some_and(|e| {
                e.fqdn != desired.fqdn
                    || e.vm_id != desired.vm_id
                    || e.deployment != desired.deployment
            }) {
                return Err(3);
            }
            &desired.fqdn
        }
        _ => &expected.as_ref().ok_or(4u8)?.fqdn,
    };
    let path = Path::new(&path);
    let lock = open(
        Path::new(&format!("{}.lock", path.display())),
        rustix::fs::OFlags::CREATE | rustix::fs::OFlags::RDWR,
        rustix::fs::Mode::from_raw_mode(0o600),
    )?;
    io(lock.lock())?;
    let mut source = open(path, rustix::fs::OFlags::RDONLY, rustix::fs::Mode::empty())?;
    let metadata = io(source.metadata())?;
    if !metadata.is_file() {
        return Err(4);
    }
    let mut data = Vec::new();
    io(source.read_to_end(&mut data))?;
    let mut lines = Vec::new();
    let mut start = 0;
    let mut end = 0;
    while end < data.len() {
        if data[end] == b'\r' || data[end] == b'\n' {
            if data[end] == b'\r' && data.get(end + 1) == Some(&b'\n') {
                end += 1;
            }
            lines.push(&data[start..=end]);
            start = end + 1;
        }
        end += 1;
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    let mut current = None;
    let mut matched = None;
    for (index, line) in lines.iter().enumerate() {
        let text = String::from_utf8_lossy(line);
        let (content, comment) = text.split_once('#').unwrap_or((&text, ""));
        let fields: Vec<_> = content.split_whitespace().collect();
        if fields.len() < 2
            || !fields[1..]
                .iter()
                .any(|s| s.to_lowercase().trim_end_matches('.') == target)
        {
            continue;
        }
        let tags: Vec<_> = comment.split_whitespace().collect();
        if matched.is_some()
            || fields.len() != 2
            || fields[1] != target
            || tags.len() != 3
            || tags[0] != "xenkeep"
        {
            return Err(3);
        }
        current = Some(
            scope
                .record(
                    json!({"fqdn":target,"address":fields[0],"deployment":tags[1],"vm_id":tags[2]}),
                    &zone,
                )
                .map_err(|_| 3u8)?,
        );
        matched = Some(index);
    }
    if operation == "get" || (operation == "delete" && current.is_none()) {
        return Ok(json!({"record":current}));
    }
    if current != expected {
        return Err(3);
    }
    if operation == "upsert" && current == desired {
        return Ok(json!({"record":current}));
    }
    let parent = path.parent().ok_or(4u8)?;
    let mut temporary = io(tempfile::Builder::new()
        .prefix(".xenkeep-")
        .tempfile_in(parent))?;
    if rustix::process::geteuid().is_root() {
        io(std::os::unix::fs::chown(
            temporary.path(),
            Some(metadata.uid()),
            Some(metadata.gid()),
        ))?;
    }
    io(temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o7777)))?;
    let replacement = desired
        .as_ref()
        .map(|r| {
            format!(
                "{}\t{}\t# xenkeep {} {}\n",
                r.address, r.fqdn, r.deployment, r.vm_id
            )
        })
        .unwrap_or_default();
    for (index, line) in lines.iter().enumerate() {
        io(temporary.write_all(if matched == Some(index) {
            replacement.as_bytes()
        } else {
            line
        }))?;
    }
    if matched.is_none() {
        if !data.is_empty() && !data.ends_with(b"\n") {
            io(temporary.write_all(b"\n"))?;
        }
        io(temporary.write_all(replacement.as_bytes()))?;
    }
    io(temporary.as_file().sync_all())?;
    temporary.persist(path).map_err(|_| 4u8)?;
    io(File::open(parent).and_then(|directory| directory.sync_all()))?;
    Ok(json!({"record":desired}))
}

pub fn run(args: &[String]) -> u8 {
    match execute(args) {
        Ok(value) => {
            if writeln!(std::io::stdout().lock(), "{value}").is_ok() {
                0
            } else {
                4
            }
        }
        Err(code) => {
            let message = if code == 3 {
                "conflict"
            } else {
                "invalid request"
            };
            let _ = writeln!(std::io::stderr().lock(), "{}", json!({"error":message}));
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_request_and_record_keys_are_rejected() {
        for input in [
            r#"{"operation":"get","operation":"delete","fqdn":"a.test.invalid"}"#,
            r#"{"operation":"upsert","expected":null,"desired":{"fqdn":"a.test.invalid","fqdn":"b.test.invalid"}}"#,
        ] {
            assert!(serde_json::from_str::<Unique>(input).is_err());
        }
    }

    #[test]
    fn scope_accepts_netmasks_but_rejects_noncanonical_or_unusable_addresses() {
        for cidr in [
            "192.0.2.0/24",
            "192.0.2.0/255.255.255.0",
            "192.0.2.0/0.0.0.255",
        ] {
            let scope = Scope::parse(cidr).unwrap();
            for address in [
                "192.0.2.0",
                "192.0.2.255",
                "192.0.2.020",
                "::ffff:192.0.2.20",
            ] {
                assert!(scope.record(json!({"fqdn":"a.test.invalid","address":address,"deployment":"lab","vm_id":"vm-a"}), "test.invalid").is_err());
            }
            assert!(scope.record(json!({"fqdn":"a.test.invalid","address":"192.0.2.20","deployment":"lab","vm_id":"vm-a"}), "test.invalid").is_ok());
        }
        for cidr in [
            "192.0.2.1/24",
            "0.0.0.0/0",
            "192.0.2.0/255.0.255.0",
            "::/64",
        ] {
            assert!(Scope::parse(cidr).is_err());
        }
        for address in ["192.0.2.0", "192.0.2.1"] {
            assert!(Scope::parse("192.0.2.0/31").unwrap().record(json!({"fqdn":"a.test.invalid","address":address,"deployment":"lab","vm_id":"vm-a"}), "test.invalid").is_ok());
        }
    }
}
