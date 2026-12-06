use crate::common::{self, Incident, RunOpts};
use reqwest::{Url, blocking::Client, redirect::Policy};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub struct Pin {
    pub version: String,
    pub url: String,
    pub sha256: String,
}
fn error(message: &'static str) -> Incident {
    Incident::new(1, message)
}
fn archive_error() -> Incident {
    error("unsafe or invalid archive")
}
pub fn redirect_allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "ftp.postgresql.org"
            )
        )
}
pub fn approved_initial_url(url: &Url) -> bool {
    redirect_allowed(url)
}
pub fn public_client() -> Result<Client, Incident> {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 || !redirect_allowed(attempt.url()) {
                attempt.error("artifact redirect left approved HTTPS hosts")
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|_| error("artifact HTTP client unavailable"))
}
fn version_valid(version: &str) -> bool {
    let mut plus = version.split('+');
    let base = plus.next().unwrap_or_default();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if plus
        .next()
        .is_some_and(|build| !digits(build) || plus.next().is_some())
    {
        return false;
    }
    let mut count = 0;
    for part in base.split('.') {
        if !digits(part) {
            return false;
        }
        count += 1;
    }
    (2..=4).contains(&count)
}
fn sha_valid(sha: &str) -> bool {
    sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn pins(names: &[&str]) -> Result<HashMap<String, Pin>, Incident> {
    let platform = match std::env::consts::ARCH {
        "x86_64" => "linux-amd64",
        "aarch64" => "linux-arm64",
        _ => return Err(error("unsupported guest architecture")),
    };
    let lock: serde_yaml::Value = serde_yaml::from_slice(&fs::read(common::trusted(
        "/usr/local/libexec/versions.lock.yaml",
        false,
    )?)?)
    .map_err(|_| error("invalid artifact lock"))?;
    if lock["format"].as_u64() != Some(2) {
        return Err(error("unsupported artifact lock format"));
    }
    let mut result = HashMap::new();
    for name in names {
        let component = &lock["components"][*name];
        let version = component["version"]
            .as_str()
            .ok_or_else(|| error("missing artifact version"))?;
        let artifacts = &component["artifacts"];
        let artifact = artifacts
            .get(platform)
            .or_else(|| artifacts.get("any"))
            .ok_or_else(|| error("missing platform artifact pin"))?;
        let url = artifact["url"]
            .as_str()
            .ok_or_else(|| error("missing artifact URL"))?;
        let sha = artifact["sha256"]
            .as_str()
            .ok_or_else(|| error("missing artifact checksum"))?;
        if !version_valid(version) || !sha_valid(sha) {
            return Err(error("unresolved artifact pin"));
        }
        let parsed = Url::parse(url).map_err(|_| error("unapproved artifact origin"))?;
        if !approved_initial_url(&parsed)
            || !matches!(parsed.host_str(), Some("github.com" | "ftp.postgresql.org"))
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(error("unapproved artifact origin"));
        }
        result.insert(
            (*name).to_owned(),
            Pin {
                version: version.to_owned(),
                url: url.to_owned(),
                sha256: sha.to_owned(),
            },
        );
    }
    Ok(result)
}
fn download(mut source: impl Read, mut output: impl Write, sha: &str) -> Result<(), Incident> {
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let started = Instant::now();
    let mut buffer = [0u8; 65536];
    loop {
        let n = source
            .read(&mut buffer)
            .map_err(|_| error("artifact download failed"))?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > 1024 * 1024 * 1024 || started.elapsed() > Duration::from_secs(300) {
            return Err(error("artifact exceeds download bound"));
        }
        hash.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
    }
    if hex::encode(hash.finalize()) != sha {
        return Err(error("artifact SHA256 mismatch"));
    }
    Ok(())
}
pub fn fetch(pin: &Pin, path: impl AsRef<Path>) -> Result<(), Incident> {
    let url = Url::parse(&pin.url).map_err(|_| error("unapproved artifact origin"))?;
    if !approved_initial_url(&url) {
        return Err(error("unapproved artifact origin"));
    }
    let response = public_client()?
        .get(url)
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|_| error("artifact download failed"))?;
    let path = path.as_ref();
    let output = OpenOptions::new().create_new(true).write(true).open(path)?;
    let result = download(response, output, &pin.sha256);
    if result.is_err() {
        fs::remove_file(path)?;
    }
    result
}
fn safe_path(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}
const MAX_SIZE: u64 = 4 * 1024 * 1024 * 1024;
fn extract_tar(reader: impl Read, target: &Path) -> Result<(), Incident> {
    let mut archive = tar::Archive::new(reader);
    let mut count = 0u64;
    let mut size = 0u64;
    for entry in archive.entries().map_err(|_| archive_error())? {
        let mut entry = entry.map_err(|_| archive_error())?;
        count += 1;
        size = size.checked_add(entry.size()).ok_or_else(archive_error)?;
        if count > 100000 || size > MAX_SIZE {
            return Err(error("archive exceeds extraction bound"));
        }
        let path = entry.path().map_err(|_| archive_error())?.into_owned();
        if !safe_path(&path) {
            return Err(error("unsafe archive member"));
        }
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir() || kind.is_symlink() || kind.is_hard_link()) {
            return Err(error("unsafe archive member"));
        }
        if kind.is_symlink() || kind.is_hard_link() {
            let link = entry
                .link_name()
                .map_err(|_| archive_error())?
                .ok_or_else(archive_error)?;
            if link.is_absolute() {
                return Err(error("unsafe archive member"));
            }
            let mut depth = if kind.is_symlink() {
                path.parent().map_or(0, |p| {
                    p.components()
                        .filter(|c| matches!(c, Component::Normal(_)))
                        .count()
                })
            } else {
                0
            };
            for component in link.components() {
                match component {
                    Component::Normal(_) => depth += 1,
                    Component::CurDir => {}
                    Component::ParentDir if depth > 0 => depth -= 1,
                    _ => return Err(error("unsafe archive member")),
                }
            }
        }
        // tar's unpack_in additionally refuses writes through escaping symlink parents.
        entry.set_preserve_permissions(false);
        if !entry.unpack_in(target).map_err(|_| archive_error())? {
            return Err(error("unsafe archive member"));
        }
    }
    Ok(())
}
pub fn unpack(path: impl AsRef<Path>, target: impl AsRef<Path>) -> Result<(), Incident> {
    let path = path.as_ref();
    let target = target.as_ref();
    fs::create_dir(target)?;
    let mut file = File::open(path)?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    if n >= 2 && &magic[..2] == b"PK" {
        let mut zip = zip::ZipArchive::new(File::open(path)?).map_err(|_| archive_error())?;
        if zip.len() > 100000 {
            return Err(error("archive exceeds extraction bound"));
        }
        let mut size = 0u64;
        for index in 0..zip.len() {
            let mut member = zip.by_index(index).map_err(|_| archive_error())?;
            size = size.checked_add(member.size()).ok_or_else(archive_error)?;
            if size > MAX_SIZE {
                return Err(error("archive exceeds extraction bound"));
            }
            let relative = member
                .enclosed_name()
                .ok_or_else(|| error("unsafe archive member"))?;
            if !safe_path(&relative)
                || member
                    .unix_mode()
                    .is_some_and(|mode| mode & 0o170000 == 0o120000)
            {
                return Err(error("unsafe archive member"));
            }
            if member.is_dir() {
                continue;
            }
            let destination = target.join(relative);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)?;
            std::io::copy(&mut member, &mut output).map_err(|_| archive_error())?;
            fs::set_permissions(destination, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    } else if n >= 2 && magic[..2] == [0x1f, 0x8b] {
        extract_tar(flate2::read::GzDecoder::new(File::open(path)?), target)
    } else if n >= 3 && &magic[..3] == b"BZh" {
        extract_tar(bzip2::read::BzDecoder::new(File::open(path)?), target)
    } else {
        extract_tar(File::open(path)?, target)
    }
}
fn copy_tree(source: &Path, target: &Path) -> Result<(), Incident> {
    fs::create_dir(target)?;
    fs::set_permissions(target, fs::metadata(source)?.permissions())?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let destination = target.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &destination)?;
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path())?, destination)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), destination)?;
        } else {
            return Err(archive_error());
        }
    }
    Ok(())
}
pub fn install_tree(name: &str, pin: &Pin, stage: impl AsRef<Path>) -> Result<PathBuf, Incident> {
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || name.is_empty()
        || !version_valid(&pin.version)
    {
        return Err(error("invalid artifact installation name"));
    }
    let prefix = Path::new("/opt/xenkeep");
    let destination = prefix.join(format!("{name}-{}", pin.version));
    match fs::symlink_metadata(&destination) {
        Ok(m) => {
            if !m.is_dir()
                || m.file_type().is_symlink()
                || fs::read_to_string(destination.join(".artifact-sha256"))? != pin.sha256
            {
                return Err(error("installed artifact does not match reviewed version"));
            }
            return Ok(destination);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let archive = stage.as_ref().join(format!("{name}.archive"));
    fetch(pin, &archive)?;
    let extracted = stage.as_ref().join(format!("{name}.tree"));
    let root = if name == "grafana" {
        fs::create_dir(&extracted)?;
        common::run(
            [
                OsStr::new("/usr/bin/dpkg-deb"),
                OsStr::new("-x"),
                archive.as_os_str(),
                extracted.as_os_str(),
            ],
            RunOpts::default(),
        )?;
        extracted.join("usr/share/grafana")
    } else {
        unpack(&archive, &extracted)?;
        let children = fs::read_dir(&extracted)?.collect::<Result<Vec<_>, _>>()?;
        if children.len() == 1 && children[0].file_type()?.is_dir() {
            children[0].path()
        } else {
            extracted
        }
    };
    fs::create_dir_all(prefix)?;
    let pending = tempfile::Builder::new()
        .prefix(&format!(".{name}-"))
        .tempdir_in(prefix)?;
    let tree = pending.path().join("tree");
    copy_tree(&root, &tree)?;
    common::atomic(
        tree.join(".artifact-sha256"),
        pin.sha256.as_bytes(),
        0o644,
        "root",
    )?;
    fs::rename(tree, &destination)?;
    File::open(prefix)?.sync_all()?;
    Ok(destination)
}
use std::ffi::OsStr;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_zip_traversal() {
        let temp = tempfile::tempdir().expect("temp");
        let archive = temp.path().join("a.zip");
        let mut zip = zip::ZipWriter::new(File::create(&archive).expect("archive"));
        zip.start_file("../escape", zip::write::SimpleFileOptions::default())
            .expect("member");
        zip.write_all(b"bad").expect("write");
        zip.finish().expect("finish");
        assert!(unpack(archive, temp.path().join("tree")).is_err());
        assert!(!temp.path().join("escape").exists());
    }
    #[test]
    fn rejects_checksum_mismatch() {
        let result = download(&b"artifact"[..], Vec::new(), &"0".repeat(64));
        assert_eq!(
            result.expect_err("mismatch").message,
            "artifact SHA256 mismatch"
        );
    }
    #[test]
    fn rejects_disallowed_redirect() {
        assert!(!redirect_allowed(
            &Url::parse("https://example.com/x").expect("url")
        ));
        assert!(!redirect_allowed(
            &Url::parse("http://github.com/x").expect("url")
        ));
    }
    #[test]
    fn formats_ip_literals() {
        assert_eq!(
            common::ip_literal("2001:db8::1").expect("ip"),
            "[2001:db8::1]"
        );
        assert_eq!(common::ip_literal("10.0.0.1").expect("ip"), "10.0.0.1");
    }
    #[test]
    fn rejects_unapproved_initial_url() {
        assert!(!approved_initial_url(
            &Url::parse("https://example.com/x").expect("url")
        ));
    }
}
