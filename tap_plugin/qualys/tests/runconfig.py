"""Run-configuration test seam: one envelope plus one configuration's settings (req-qualys-run-configuration).

Tests describe a subscription the way an envelope used to, one dict holding the login and the run settings, and
``install`` splits it: the login and the subscription's name (its ``instance_name``, from the old ``subscription``
label) go behind a fake ``resolve_secret`` for ``qualys:acme``, both the collector's and the one core's
``confirm_instance`` reads the envelope through, and the settings into the configuration ``config`` builds. Every
setting the dict leaves out is written explicitly with the value a test means by leaving it out (all sources on
but host assets, no integration, no scope, no networks, the account confirmed by the X-Powered-By header), because
the settings schema requires each one; an envelope without a ``gateway_host`` gets the platform's gateway, which
the envelope schema requires.
"""

import uuid
from types import SimpleNamespace
from typing import Any

import pytest

import tap_cares.secrets.registry as secrets_registry
from tap_cares.collectors.config import CollectorConfig
from tap_cares.run_configuration import assert_config_schema
from tap_plugin.qualys.collectors import qualys_collector
from tap_plugin.qualys.credential import KIND

SECRET_REF = "qualys:acme"
_ENVELOPE_FIELDS = ("api_host", "gateway_host", "username", "password", "ca_bundle")
GATEWAY = "https://gateway.qg2.apps.qualys.com"
_SOURCES = {"detections": True, "knowledgebase": True, "tags": True, "host_assets": False}
_current: dict[str, Any] = {"settings": {}, "secret_ref": SECRET_REF}


def split(legacy: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """(envelope data, settings) from one dict in the old envelope shape."""
    data = {"instance_name": legacy.get("subscription", "acme-prod"), "gateway_host": GATEWAY,
            **{k: v for k, v in legacy.items() if k in _ENVELOPE_FIELDS}}
    scope = legacy.get("scope") or {}
    if "asset_group_ids" in scope:
        by: dict[str, Any] = {"by": "asset_groups", "asset_group_ids": scope["asset_group_ids"]}
    elif "tag_ids" in scope:
        by = {"by": "tags", "tag_ids": scope["tag_ids"], "exclude_tag_ids": scope.get("exclude_tag_ids", [])}
    else:
        by = {"by": "all"}
    by["max_days_since_last_vm_scan"] = scope.get("max_days_since_last_vm_scan")
    networks = legacy.get("networks")
    settings = {
        "scope": by,
        "sources": {**_SOURCES, **(legacy.get("sources") or {})},
        "integrations": {"aws": False, "aws_network_owner": "unknown", **(legacy.get("integrations") or {})},
        "networks": {"mode": "declared", **networks} if networks else {"mode": "none"},
        "account": {"source": legacy.get("account_source", "powered_by")},
        "complete_read_interval_hours": legacy.get("complete_read_interval_hours", 168),
        "absence_retires": legacy.get("absence_retires", False),
        "ignored_leaves_open_set": legacy.get("ignored_leaves_open_set", False),
        "retire_on": legacy.get("retire_on", []),
        "suspend_on": legacy.get("suspend_on", []),
        "provider_nodes": legacy.get("provider_nodes", "none"),
    }
    return data, settings


def install(monkeypatch: pytest.MonkeyPatch, legacy: dict[str, Any], *, kind: str = KIND, secret_ref: str = SECRET_REF) -> None:
    """Make ``secret_ref`` resolve to the login in ``legacy``, and the next ``config`` carry its settings."""
    data, settings = split(legacy)
    # Core declares the kind's x-tap-instance marks when it checks the collector's declaration (at boot and before
    # a run); the author helper runs the same check here, so confirm_instance finds the envelope's instance.
    assert_config_schema(qualys_collector.QualysCollector)

    def resolve(ref: Any) -> Any:
        if f"{ref.scope}:{ref.key}" != secret_ref:
            raise LookupError("not loaded")
        return SimpleNamespace(kind=kind, data=data, scope=ref.scope, key=ref.key, qualified=f"{ref.scope}:{ref.key}")

    monkeypatch.setattr(qualys_collector, "resolve_secret", resolve)
    monkeypatch.setattr(secrets_registry, "resolve_secret", resolve)
    monkeypatch.setitem(_current, "settings", settings)
    monkeypatch.setitem(_current, "secret_ref", secret_ref)


def config(*, settings: dict[str, Any] | None = None, secret_ref: str | None = None) -> CollectorConfig:
    """The CollectorConfig a run of the installed configuration receives."""
    return CollectorConfig(
        collector_entity_id=uuid.uuid4(),
        collection_job_entity_id=uuid.uuid4(),
        run_configuration_entity_id=uuid.uuid4(),
        run_configuration_history_id=1,
        run_configuration_version=1,
        settings=dict(_current["settings"]) if settings is None else settings,
        secret_ref=_current["secret_ref"] if secret_ref is None else secret_ref,
    )
