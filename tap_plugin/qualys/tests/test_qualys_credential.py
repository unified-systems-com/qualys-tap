"""The credential envelope and the run configuration's settings (req-qualys-connection, req-qualys-run-configuration).

Envelopes are written into a private temporary secrets root per test; ``~/tap-secrets`` is never touched.
Test passwords are assembled at run time so no credential-shaped literal sits in the tree.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from tap_plugin.qualys import credential as cred
from tap_plugin.qualys.identity import subscription_key

PASSWORD = "".join(["hunter", "-", "two", "-", "pw"])
USER = "acme" + "_ro"
HOST = "https://qualysapi.qg2.apps.qualys.com"
GATEWAY = "https://gateway.qg2.apps.qualys.com"


def _data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {"api_host": HOST, "gateway_host": GATEWAY, "username": USER, "password": PASSWORD}
    data.update(overrides)
    return {k: v for k, v in data.items() if v is not None}


def _write(root: Path, key: str, data: dict[str, Any], *, scope: str = "qualys", kind: str = "qualys_api_credential") -> Path:
    path = root / f"{key}.secret.json"
    path.write_text(json.dumps({"scope": scope, "key": key, "kind": kind, "description": "test envelope", "data": data}))
    return path


def _one(root: Path) -> cred.Credential:
    usable, errors = cred.discover(root)
    assert errors == [], errors
    (only,) = usable
    return only


class TestValid:
    def test_canonical_host_and_key(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data(api_host="HTTPS://QualysAPI.qg2.apps.qualys.com/"))
        c = _one(tmp_path)
        assert c.api_host == HOST and c.basic == (USER, PASSWORD) and c.ca_bundle is None

    def test_the_gateway_host_is_declared_and_canonical(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data(gateway_host="HTTPS://Gateway.QG2.apps.qualys.com/"))
        assert _one(tmp_path).gateway_host == GATEWAY

    def test_ca_bundle(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data(ca_bundle="/etc/ssl/qualys.pem"))
        assert _one(tmp_path).ca_bundle == "/etc/ssl/qualys.pem"

    def test_a_resolved_secret_builds_the_same_credential(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data())
        assert cred.credential_from_secret("qualys:acme", "qualys_api_credential", _data()) == _one(tmp_path)

    def test_other_scopes_and_examples_are_ignored(self, tmp_path: Path) -> None:
        _write(tmp_path, "gh", {"token": "x"}, scope="github_core", kind="github_pat")
        (tmp_path / "qualys-example.secret.example.json").write_text("{}")
        assert cred.discover(tmp_path) == ([], [])


class TestRefused:
    @pytest.mark.parametrize(
        "api_host",
        ["http://qualysapi.qg2.apps.qualys.com", "https://u:p@qualysapi.qg2.apps.qualys.com", "https://qualysapi.qg2.apps.qualys.com/api",
         "https://qualysapi.qg2.apps.qualys.com?x=1", "https://qualysapi.qg2.apps.qualys.com#f"],
    )
    def test_not_a_bare_https_root(self, tmp_path: Path, api_host: str) -> None:
        _write(tmp_path, "acme", _data(api_host=api_host))
        usable, (error,) = cred.discover(tmp_path)
        assert usable == [] and error.qualified == "qualys:acme"

    @pytest.mark.parametrize(
        "gateway_host",
        ["http://gateway.qg2.apps.qualys.com", "https://u:p@gateway.qg2.apps.qualys.com", "https://gateway.qg2.apps.qualys.com/auth",
         "https://gateway.qg2.apps.qualys.com?x=1"],
    )
    def test_a_gateway_host_not_a_bare_https_root(self, tmp_path: Path, gateway_host: str) -> None:
        _write(tmp_path, "acme", _data(gateway_host=gateway_host))
        usable, (error,) = cred.discover(tmp_path)
        assert usable == [] and error.qualified == "qualys:acme"

    @pytest.mark.parametrize(
        "data",
        # A run setting in the envelope is refused: it belongs to the run configuration (req-qualys-run-configuration).
        # The gateway host is required: it is declared, never derived from the API host (req-qualys-account-token).
        [_data(extra="x"), _data(password=None), _data(gateway_host=None), _data(ca_bundle="relative.pem"), _data(subscription="acme-prod"),
         _data(scope={"tag_ids": [2]}), _data(sources={"tags": False})],
    )
    def test_strict_schema(self, tmp_path: Path, data: dict[str, Any]) -> None:
        _write(tmp_path, "acme", data)
        usable, (error,) = cred.discover(tmp_path)
        assert usable == [] and "qualys_api_credential schema" in error.reason

    def test_wrong_kind_fails_only_itself(self, tmp_path: Path) -> None:
        _write(tmp_path, "bad", _data(), kind="github_pat")
        _write(tmp_path, "good", _data())
        usable, (error,) = cred.discover(tmp_path)
        assert [c.qualified for c in usable] == ["qualys:good"] and error.qualified == "qualys:bad" and "kind" in error.reason

    def test_an_unreadable_envelope_is_reported_not_skipped(self, tmp_path: Path) -> None:
        (tmp_path / "acme.secret.json").write_text('{"scope": "qualys", "key": "acme", "data": {"password": "' + PASSWORD + '"')
        usable, (error,) = cred.discover(tmp_path)
        assert usable == [] and error.qualified == "qualys:acme" and "not a readable secret envelope" in error.reason
        assert PASSWORD not in str(error)

    def test_username_with_a_colon_refused(self, tmp_path: Path) -> None:
        # HTTP Basic joins user and password with ':', so the server would split this user name (qualys-tap#29).
        _write(tmp_path, "acme", _data(username="acme:ro"))
        usable, (error,) = cred.discover(tmp_path)
        assert usable == [] and "at username (pattern)" in error.reason and "acme:ro" not in str(error)

    def test_non_latin1_password_refused(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data(password="pāss"))
        _, (error,) = cred.discover(tmp_path)
        assert "Latin-1" in error.reason


class TestNeverEchoed:
    def test_repr_and_errors_carry_no_value(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data())
        c = _one(tmp_path)
        assert PASSWORD not in repr(c) and USER not in repr(c)
        _write(tmp_path, "acme", _data(api_host="http://x.example", password=PASSWORD))
        _, (error,) = cred.discover(tmp_path)
        assert PASSWORD not in str(error) and USER not in str(error)

    def test_a_wrong_kind_echoes_nothing_from_the_envelope(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data(), kind="qualys_" + PASSWORD)
        _, (error,) = cred.discover(tmp_path)
        assert PASSWORD not in str(error) and "kind" in error.reason

    def test_schema_failure_names_no_value(self, tmp_path: Path) -> None:
        _write(tmp_path, "acme", _data(password=PASSWORD * 200))
        _, (error,) = cred.discover(tmp_path)
        assert PASSWORD not in str(error)


def _settings(**overrides: Any) -> dict[str, Any]:
    settings: dict[str, Any] = {
        "subscription": "acme-prod",
        "scope": {"by": "all", "max_days_since_last_vm_scan": None},
        "sources": {"detections": True, "knowledgebase": True, "tags": True, "host_assets": False},
        "integrations": {"aws": False, "aws_network_owner": "unknown"},
        "networks": {"mode": "none"},
        "account": {"source": "gateway_token"},
    }
    settings.update(overrides)
    return {k: v for k, v in settings.items() if v is not None}


@pytest.mark.spec("req-qualys-run-configuration-2")
class TestSettings:
    def test_the_label_and_the_credential_host_key_the_subscription(self) -> None:
        sub = cred.subscription_from_settings(_settings(), HOST)
        assert sub.label == "acme-prod" and sub.key == subscription_key(HOST, "acme-prod")
        assert sub.standing_scope == {} and sub.networks is None and sub.integrations == {"aws": False}

    def test_two_host_spellings_give_one_key(self) -> None:
        assert cred.subscription_from_settings(_settings(), HOST).key == cred.subscription_from_settings(_settings(), "https://qualysapi.qg2.apps.qualys.com").key

    @pytest.mark.parametrize(("scope", "standing"), [({"by": "tags", "tag_ids": [9, 3], "exclude_tag_ids": [], "max_days_since_last_vm_scan": None}, {"tag_ids": [3, 9]}), ({"by": "asset_groups", "asset_group_ids": [4], "max_days_since_last_vm_scan": None}, {"asset_group_ids": [4]})])
    def test_scope(self, scope: dict[str, Any], standing: dict[str, list[int]]) -> None:
        sub = cred.subscription_from_settings(_settings(scope=scope), HOST)
        assert sub.standing_scope == standing
        # A caller changing what it was handed changes nothing the settings hold.
        sub.standing_scope.clear()
        assert sub.standing_scope == standing

    def test_declared_networks(self) -> None:
        networks = {"mode": "declared", "default": "corp", "vpcs": {"vpc-0123456789abcdef0": "prod"}}
        assert cred.subscription_from_settings(_settings(networks=networks), HOST).networks == {"default": "corp", "vpcs": {"vpc-0123456789abcdef0": "prod"}}

    @pytest.mark.parametrize(
        "settings",
        [
            # Every setting is required: nothing is inferred from absence (explicit over silent defaults).
            _settings(subscription=None), _settings(scope=None), _settings(sources=None), _settings(integrations=None), _settings(networks=None),
            _settings(sources={"detections": True}), _settings(integrations={}), _settings(scope={}), _settings(scope={"by": "tags", "exclude_tag_ids": [], "max_days_since_last_vm_scan": None}),
            _settings(scope={"by": "tags", "tag_ids": [], "exclude_tag_ids": [], "max_days_since_last_vm_scan": None}), _settings(networks={"mode": "declared"}), _settings(subscription="has space"),
            _settings(extra="x"), _settings(account=None), _settings(account={}), _settings(account={"source": "header"}),
        ],
    )
    def test_strict_schema(self, settings: dict[str, Any]) -> None:
        with pytest.raises(cred.SettingsError, match="settings do not match"):
            cred.subscription_from_settings(settings, HOST)

    @pytest.mark.spec("req-qualys-account-token-3")
    @pytest.mark.parametrize("source", cred.ACCOUNT_SOURCES)
    def test_the_account_source_is_carried_as_declared(self, source: str) -> None:
        assert cred.subscription_from_settings(_settings(account={"source": source}), HOST).account_source == source

    def test_every_source_off_is_refused(self) -> None:
        with pytest.raises(cred.SettingsError, match="nothing to read"):
            cred.subscription_from_settings(_settings(sources=dict.fromkeys(cred.SOURCES, False)), HOST)


@pytest.mark.parametrize("path", [cred.SCHEMA_PATH, cred.SETTINGS_SCHEMA_PATH])
def test_every_schema_field_is_described(path: Path) -> None:
    schema = json.loads(path.read_text())
    assert schema["description"] and schema["additionalProperties"] is False

    def walk(node: dict[str, Any], where: str) -> None:
        for i, option in enumerate(node.get("oneOf", [])):
            walk(option, f"{where}.oneOf[{i}]")
        for name, sub in node.get("properties", {}).items():
            assert sub.get("description") or "oneOf" in sub, f"{where}.{name}"
            walk(sub, f"{where}.{name}")

    walk(schema, "data")


def test_the_liveness_fields_are_not_masked() -> None:
    # The API host, the gateway host and the CA bundle are what a liveness check needs; the masker leaves only these readable.
    props = json.loads(cred.SCHEMA_PATH.read_text())["properties"]
    assert {name for name, sub in props.items() if sub.get("x-tap-secret") is False} == {"api_host", "gateway_host", "ca_bundle"}


def test_the_example_template_validates() -> None:
    from tap.runtime_secrets import load_secret_envelope

    path = Path(cred.__file__).resolve().parent / "schemas" / "examples" / "qualys-example.secret.example.json"
    c = cred.credential_from_envelope(load_secret_envelope(path))
    assert c.qualified == "qualys:qualys-example"


def test_no_credential_pattern_is_added() -> None:
    # These credentials have no scannable shape (req-qualys-connection-6): nothing in core names this kind.
    from tap.credential_patterns import CREDENTIAL_PATTERNS

    assert not [p for p in CREDENTIAL_PATTERNS if "qualys" in repr(p).lower()]
