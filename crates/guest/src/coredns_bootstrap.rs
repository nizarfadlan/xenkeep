use crate::artifact::{self, Pin};
use crate::common::{self, Incident, RunOpts};
use serde::Deserialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct Config {
    artifact: String,
    sha256: String,
    hosts_file: PathBuf,
    #[serde(rename = "zone")]
    _zone: String,
    #[serde(rename = "cidr")]
    _cidr: String,
}

fn failure() -> Incident {
    Incident::new(1, "CoreDNS bootstrap failed")
}

fn binary(reader: impl Read) -> Result<Vec<u8>, Incident> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    for entry in archive.entries().map_err(|_| failure())? {
        let mut entry = entry.map_err(|_| failure())?;
        if entry.path().map_err(|_| failure())?.as_ref() != Path::new("coredns") {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(Incident::new(1, "CoreDNS binary absent"));
        }
        // Bound decompressed data as well as the downloaded archive.
        if entry.size() > 128 * 1024 * 1024 {
            return Err(failure());
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).map_err(|_| failure())?;
        return Ok(bytes);
    }
    Err(Incident::new(1, "CoreDNS binary absent"))
}

fn hosts_file(path: &Path) -> Result<(), Incident> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| failure())?;
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
    {
        Ok(file) => file
            .set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|_| failure()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(failure()),
    }
}

fn bootstrap() -> Result<(), Incident> {
    let config: Config =
        serde_json::from_reader(File::open("/etc/xenkeep/bootstrap.json").map_err(|_| failure())?)
            .map_err(|_| failure())?;
    let work = tempfile::tempdir().map_err(|_| failure())?;
    let archive = work.path().join("coredns.tar.gz");
    artifact::fetch(
        &Pin {
            version: String::new(),
            url: config.artifact,
            sha256: config.sha256,
        },
        &archive,
    )?;
    let bytes = binary(File::open(archive).map_err(|_| failure())?)?;
    common::atomic(Path::new("/usr/local/bin/coredns"), &bytes, 0o755, "root")?;
    hosts_file(&config.hosts_file)?;
    common::run(["systemctl", "daemon-reload"], RunOpts::default())?;
    common::run(
        ["systemctl", "enable", "--now", "coredns.service"],
        RunOpts::default(),
    )
}

pub fn run() -> u8 {
    match bootstrap() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{}", error.message);
            error.code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(name: &str, kind: tar::EntryType) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(3);
        header.set_mode(0o755);
        header.set_cksum();
        archive.append_data(&mut header, name, &b"dns"[..]).unwrap();
        archive.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn selects_only_regular_coredns_member() {
        assert_eq!(
            binary(&archive("coredns", tar::EntryType::Regular)[..]).ok(),
            Some(b"dns".to_vec())
        );
        assert!(binary(&archive("other", tar::EntryType::Regular)[..]).is_err());
        assert!(binary(&archive("coredns", tar::EntryType::Symlink)[..]).is_err());
    }

    #[test]
    fn preserves_existing_hosts_records() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns/hosts");
        hosts_file(&path).unwrap_or_else(|_| panic!("hosts creation failed"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::write(&path, b"127.0.0.1 localhost\n").unwrap();
        hosts_file(&path).unwrap_or_else(|_| panic!("hosts preservation failed"));
        assert_eq!(fs::read(&path).unwrap(), b"127.0.0.1 localhost\n");
    }
}
