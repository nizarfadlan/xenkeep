use std::path::Path;
use std::process::Command;

fn assets() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets"))
}

fn python(script: &str) {
    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(assets())
        .output()
        .expect("Python 3 is required for the guest installer contract");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn prometheus_scrapes_only_installed_loopback_sources() {
    let value: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(assets().join("prometheus.yml")).unwrap()).unwrap();
    let jobs = value["scrape_configs"].as_sequence().unwrap();
    let expected = [
        ("prometheus", "127.0.0.1:9090"),
        ("node", "127.0.0.1:9100"),
        ("alloy", "127.0.0.1:12345"),
        ("loki", "127.0.0.1:3100"),
    ];
    assert_eq!(jobs.len(), expected.len());
    for (name, endpoint) in expected {
        let job = jobs
            .iter()
            .find(|job| job["job_name"].as_str() == Some(name))
            .unwrap();
        assert_eq!(
            job["static_configs"][0]["targets"][0].as_str(),
            Some(endpoint)
        );
    }
}

#[test]
fn spool_survives_reinstall_and_shipment_failure_and_refuses_symlinks() {
    python(
        r#"
import ast, configparser, pathlib, os, sys, tempfile
from unittest import mock
assets = pathlib.Path(sys.argv[1])
source = '\n'.join((assets / 'openbao-install.sh').read_text().splitlines()[3:-1])
tree = ast.parse(source)
selected = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
            or isinstance(node, ast.ClassDef) and node.name == 'Incident'
            or isinstance(node, ast.FunctionDef) and node.name in ('prepare_audit_spool', 'install_audit_shipper')]
namespace = {}
exec(compile(ast.Module(body=selected, type_ignores=[]), '<installer>', 'exec'), namespace)
with tempfile.TemporaryDirectory() as directory:
    spool = pathlib.Path(directory) / 'audit' / 'audit.json'
    with mock.patch('os.chown') as owner, mock.patch('os.fchown') as file_owner:
        namespace['prepare_audit_spool'](spool, 1234)
        owner.assert_called_with(spool.parent, 0, 1234)
        file_owner.assert_called_once()
        assert file_owner.call_args.args[1:] == (0, 1234)
        spool.write_bytes(b'previous durable audit event\n')
        namespace['prepare_audit_spool'](spool, 1234)
    assert spool.read_bytes() == b'previous durable audit event\n'
    assert spool.stat().st_mode & 0o777 == 0o660
    assert spool.parent.stat().st_mode & 0o777 == 0o750
    outside = pathlib.Path(directory) / 'foreign'
    outside.write_bytes(b'do not change')
    spool.unlink()
    spool.symlink_to(outside)
    with mock.patch('os.chown'):
        try:
            namespace['prepare_audit_spool'](spool, 1234)
        except OSError:
            pass
        else:
            raise AssertionError('symlink spool was accepted')
    assert outside.read_bytes() == b'do not change'
    spool.unlink()
    spool.write_bytes(b'local audit survives offline Loki\n')
    namespace['atomic'] = mock.Mock()
    namespace['download'] = mock.Mock(side_effect=namespace['Incident']('offline'))
    namespace['run'] = mock.Mock()
    request = dict(alloy_config='reviewed', audit_shipper_unit='reviewed',
                   alloy_artifact_url='https://github.com/grafana/alloy/releases/download/fixture',
                   alloy_sha256='0' * 64)
    with mock.patch.object(pathlib.Path, 'mkdir'), mock.patch.object(pathlib.Path, 'is_symlink', return_value=False):
        try:
            namespace['install_audit_shipper'](request)
        except namespace['Incident']:
            pass
        else:
            raise AssertionError('shipment installation error was hidden')
    namespace['run'].assert_not_called()
    assert spool.read_bytes() == b'local audit survives offline Loki\n'

bao = configparser.ConfigParser(interpolation=None, strict=False)
bao.read(assets / 'openbao.service')
shipper = configparser.ConfigParser(interpolation=None, strict=False)
shipper.read(assets / 'audit-shipper.service')
for dependency in ('Requires', 'BindsTo', 'PartOf'):
    assert 'audit-shipper' not in bao['Unit'].get(dependency, '')
    assert 'openbao.service' not in shipper['Unit'].get(dependency, '')
assert 'LogsDirectory' not in bao['Service']  # systemd must not chown root's spool directory.
assert shipper['Service']['ReadOnlyPaths'] == '/var/log/openbao'
assert shipper['Service']['ReadWritePaths'] == '/var/lib/audit-shipper'
assert shipper['Service']['CapabilityBoundingSet'] == ''
"#,
    );
}

#[test]
fn identity_probe_records_real_failure_without_leaking_response_data() {
    python(
        r#"
import ast, io, json, pathlib, sys, tempfile, urllib.error
from unittest import mock
assets = pathlib.Path(sys.argv[1])
source = '\n'.join((assets / 'obs-install.sh').read_text().splitlines()[3:])
tree = ast.parse(source)
probe = next(ast.literal_eval(node.value) for node in tree.body
             if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'IDENTITY_PROBE' for target in node.targets))
issuer = 'https://identity.example.test/realms/infra'
with tempfile.TemporaryDirectory() as directory:
    output = pathlib.Path(directory) / 'identity.prom'
    program = probe.replace('__ISSUER__', repr(issuer)).replace('/var/lib/node-exporter/textfile/identity.prom', str(output))
    for actual, expected in ((issuer, 1), ('https://wrong.example.test', 0), (None, 0)):
        opener = mock.Mock()
        response = io.BytesIO(json.dumps(dict(issuer=actual, password='must-not-be-exported')).encode())
        response.url = issuer + '/.well-known/openid-configuration'
        if actual is None:
            opener.open.side_effect = urllib.error.URLError('private response content')
        else:
            opener.open.return_value = response
        with mock.patch('ssl.create_default_context', return_value=object()), mock.patch('urllib.request.build_opener', return_value=opener):
            exec(compile(program, '<identity-probe>', 'exec'), {})
        metrics = dict(line.split() for line in output.read_text().splitlines())
        assert metrics['xenkeep_identity_discovery_success'] == str(expected)
        assert int(metrics['xenkeep_identity_discovery_checked_seconds']) > 0
        assert len(metrics) == 2
        assert 'must-not-be-exported' not in output.read_text()
        assert output.stat().st_mode & 0o777 == 0o644
"#,
    );
}

#[test]
#[ignore = "requires the pinned Alloy binary from the isolated guest asset harness"]
fn pinned_alloy_accepts_the_shipping_configuration() {
    let binary = std::env::var_os("XENKEEP_ALLOY_BIN")
        .expect("explicit path to the digest-verified pinned Alloy binary is required");
    let output = Command::new(binary)
        .arg("validate")
        .arg(assets().join("alloy.conf"))
        .env(
            "XENKEEP_LOKI_URL",
            "https://loki.example.test/loki/api/v1/push",
        )
        .output()
        .expect("pinned Alloy validator must start");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn openbao_installer_builds_transit_raft_configuration_and_rejects_foreign_peers() {
    python(
        r#"
import ast, pathlib, sys
from unittest import mock
assets = pathlib.Path(sys.argv[1])
source = '\n'.join((assets / 'openbao-install.sh').read_text().splitlines()[3:-1])
tree = ast.parse(source)
selected = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign, ast.ClassDef, ast.FunctionDef))]
namespace = {}
exec(compile(ast.Module(body=selected, type_ignores=[]), '<installer>', 'exec'), namespace)
request = dict(
    artifact_url='https://github.com/openbao/openbao/releases/download/v2.0.0/bao_2.0.0_linux_amd64.tar.gz',
    sha256='0' * 64, address='192.0.2.10', management_cidr='192.0.2.0/24',
    node_id='infra01', endpoint_host='bao.example.invalid',
    ca_cert_pem='-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----',
    server_cert_pem='-----BEGIN CERTIFICATE-----\nserver\n-----END CERTIFICATE-----',
    server_key_pem='-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----',
    loki_host='obs.example.invalid',
    loki_ca_cert_pem='-----BEGIN CERTIFICATE-----\nloki\n-----END CERTIFICATE-----',
    alloy_artifact_url='https://github.com/grafana/alloy/releases/download/v1.0.0/alloy-linux-amd64.zip',
    alloy_sha256='1' * 64, alloy_config='reviewed', audit_shipper_unit='reviewed',
    raft_peers='192.0.2.13,192.0.2.14', seal='transit',
    transit_address='https://transit.example.invalid:8200', transit_mount='transit',
    transit_key='autounseal', transit_token='transit-token',
    transit_ca_cert_pem='-----BEGIN CERTIFICATE-----\ntransit\n-----END CERTIFICATE-----',
)
with mock.patch.object(namespace['ssl'], 'create_default_context'), mock.patch.object(namespace['socket'], 'getaddrinfo', return_value=[(namespace['socket'].AF_INET, namespace['socket'].SOCK_STREAM, 6, '', ('203.0.113.9', 8200))]):
    address, network = namespace['validate'](request)
    hcl, _, _, _, service = namespace['config_files'](request, address, network)
    hcl, service = hcl.decode(), service.decode()
    invalid = dict(request, raft_peers='198.51.100.7')
    try:
        namespace['validate'](invalid)
    except namespace['Incident']:
        pass
    else:
        raise AssertionError('foreign Raft peer was accepted')
assert hcl.count('retry_join {') == 2
assert 'leader_api_addr = "https://192.0.2.13:8200"' in hcl
assert 'leader_api_addr = "https://192.0.2.14:8200"' in hcl
assert 'seal "transit" {' in hcl and 'mount_path = "transit/"' in hcl
assert 'transit-token' not in hcl
assert 'IPAddressAllow=203.0.113.9' in service
shamir = dict(request, seal='shamir', raft_peers='')
for key in list(shamir):
    if key.startswith('transit_'):
        del shamir[key]
with mock.patch.object(namespace['ssl'], 'create_default_context'):
    address, network = namespace['validate'](shamir)
    hcl, _, _, _, service = namespace['config_files'](shamir, address, network)
    hcl, service = hcl.decode(), service.decode()
assert 'retry_join {' not in hcl and 'seal "transit" {' not in hcl
assert 'IPAddressAllow=203.0.113.9' not in service
"#,
    );
}

#[test]
fn guest_reload_unit_is_added_to_allowlisted_services() {
    python(
        r#"
import ast, pathlib, sys
assets = pathlib.Path(sys.argv[1])
source = (assets / 'guest-enroll.sh').read_text().split("<<'PY'\n", 1)[1].split("\ntry:\n    main()", 1)[0]
tree = ast.parse(source)
selected = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
            or isinstance(node, ast.ClassDef) and node.name == 'Incident'
            or isinstance(node, ast.FunctionDef) and node.name in ('fail', 'reload_units')]
namespace = {}
exec(compile(ast.Module(body=selected, type_ignores=[]), '<guest-installer>', 'exec'), namespace)
assert namespace['reload_units']({'reload_services': [], 'reload_unit': 'app.service'}) == {'caddy.service', 'app.service'}
try:
    namespace['reload_units']({'reload_services': [], 'reload_unit': '../x.service'})
except namespace['Incident']:
    pass
else:
    raise AssertionError('unsafe reload unit accepted')
"#,
    );
}

#[test]
fn idp_bootstrap_completion_strips_bootstrap_templates_and_preserves_others() {
    python(
        r#"
import ast, pathlib, re, sys
assets = pathlib.Path(sys.argv[1])
source = (assets / 'idp-install.sh').read_text()
payload = source.split('# Python payload; install adjacent to deployment.py and reviewed assets.\n', 1)[1]
tree = ast.parse(payload)
selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'strip_bootstrap_template']
namespace = {'re': re}
exec(compile(ast.Module(body=selected, type_ignores=[]), '<idp-installer>', 'exec'), namespace)
other = '''template {
  contents = "keep"
  destination = "/etc/keycloak/database.env"
  exec {
    command = ["reload"]
  }
}
'''
generic = '''template {
  contents = "{{ with secret 'custom-kv/data/tenant/keycloak/admin' }}"
  destination = "/var/lib/xenkeep/rendered/secret-0.json"
  exec {
    command = ["reload"]
  }
}
'''
bootstrap = '''template {
  contents = "remove"
  destination = "/var/lib/xenkeep/rendered/keycloak-bootstrap.json"
  exec {
    command = ["reload"]
  }
}
'''
strip = namespace['strip_bootstrap_template']
result = strip(other + generic + bootstrap + other)
assert result == other + other
assert strip(result) == result
"#,
    );
}
