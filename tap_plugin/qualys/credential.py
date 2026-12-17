"""The Qualys credential envelope and run settings: validation, canonical identity, discovery.

A qualys run reads one run configuration (req-qualys-run-configuration): its settings say what is in scope, what
a run reads and what it may write; its ``secret_ref`` names one envelope of scope ``qualys`` and kind
``qualys_api_credential``, which names the subscription (``instance_name``, the whole of its identity, owner ruling
IR1) and holds the login and what a liveness check needs to reach it (the API host, the gateway host and CA
bundle) (req-qualys-connection, req-tap-cares-runconfig-credential). This module is the consumer-side check the
secrets spec leaves to the consumer (``req-tap-cares-secrets-validation``): it validates each against the plugin's
own schema and derives the canonical hosts and the subscription key.

These credentials have no scannable shape (a Qualys user name carries a subscription prefix but no issuer
marker, and the password is free text), so no ``CredentialPattern`` is added; protection rests on the envelope
layer, the leak guard, ``.gitignore`` and redaction (req-qualys-connection-6). Secret material lives only in
:class:`Credential`'s private fields, whose ``repr`` omits them, and no message built here contains a value.
"""

import json
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from collections.abc import Mapping
from typing import Any

import jsonschema
from tap_plugin.qualys.identity import canonical_api_host, subscription_key

from tap.runtime_secrets import RuntimeSecretError, SecretEnvelope, load_secret_envelope
from tap.secret_naming import SECRET_EXAMPLE_SUFFIX, SECRET_SUFFIX

SCOPE = "qualys"
KIND = "qualys_api_credential"
SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "qualys_api_credential.schema.json"
SETTINGS_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "qualys_run_configuration.schema.json"
#: The kinds of Qualys data a run can read, each declared on or off in the settings (req-qualys-sources).
SOURCES = ("detections", "knowledgebase", "tags", "host_assets")
#: What a run may write beyond Qualys's own types, each declared on or off in the settings (req-qualys-aws).
INTEGRATIONS = ("aws",)
#: Who owns the network the AWS integration mints, declared in the settings (req-qualys-aws-4).
NETWORK_OWNERS = ("instance_account", "unknown")
#: How a run may confirm which account its credential reached, declared in the settings (req-qualys-account-token).
ACCOUNT_SOURCES = ("gateway_token", "powered_by", "none")
#: The settings' scope choice -> the standing-scope kind it fills ("all" fills none).
_SCOPE_BY = {"all": None, "asset_groups": "asset_group_ids", "tags": "tag_ids"}
#: The scope's two filters (req-qualys-scope-filters): part of the standing scope, recorded only when they filter.
MAX_DAYS = "max_days_since_last_vm_scan"
EXCLUDE_TAG_IDS = "exclude_tag_ids"


class SettingsError(Exception):
    """A run configuration's settings cannot be used. The message names where, never a value."""


class CredentialError(Exception):
    """An envelope cannot be used. The message names ``qualys:<key>`` and a reason, never a value."""

    def __init__(self, qualified: str, reason: str) -> None:
        super().__init__(f"{qualified}: {reason}")
        self.qualified = qualified
        self.reason = reason


@dataclass(frozen=True)
class Credential:
    """One validated login. ``repr`` names the envelope, instance and hosts, never the user or password."""

    qualified: str
    #: The subscription's name (owner ruling IR1): not a secret (IR7).
    instance_name: str
    api_host: str
    gateway_host: str
    ca_bundle: str | None
    _username: str = field(repr=False)
    _password: str = field(repr=False)

    def __repr__(self) -> str:
        return (f"Credential(qualified={self.qualified!r}, instance_name={self.instance_name!r}, "
                f"api_host={self.api_host!r}, gateway_host={self.gateway_host!r})")

    @property
    def basic(self) -> tuple[str, str]:
        """(user, password) for HTTP Basic auth; the only way the material leaves this object."""
        return self._username, self._password


@dataclass(frozen=True)
class Subscription:
    """One run configuration's validated settings, keyed by its envelope's ``instance_name``."""

    instance_name: str
    key: str
    _scope: tuple[tuple[str, tuple[int, ...] | int], ...]
    _sources: tuple[tuple[str, bool], ...]
    _integrations: tuple[tuple[str, bool], ...]
    _networks: tuple[str, tuple[tuple[str, str], ...]] | None
    #: How a run confirms which account the credential reached (req-qualys-account-token): one of ACCOUNT_SOURCES.
    account_source: str
    #: Who owns the VPCs, subnets and security groups the AWS integration mints (req-qualys-aws-4): one of NETWORK_OWNERS.
    aws_network_owner: str
    #: How long after the last complete read the next run reads the whole standing scope again (Q48e; qualys-tap#148).
    complete_read_interval: timedelta
    #: Whether absence from a fully complete read withdraws open detections and their findings (Q48; qualys-tap#147).
    absence_retires: bool
    #: Whether a detection Qualys reports ignored or disabled is withdrawn (Q47c, Q50; qualys-tap#150).
    ignored_leaves_open_set: bool
    #: Lifecycle words in which a host is withdrawn with its open detections (req-qualys-lifecycle; Q207).
    retire_on: frozenset[str]
    #: Lifecycle words in which a host's open detections leave the open set, the host kept current (Q207).
    suspend_on: frozenset[str]
    #: ``none`` or ``minted``: whether a retired host's provider nodes Qualys holds are tombstoned (Q208).
    provider_nodes: str

    @property
    def standing_scope(self) -> dict[str, Any]:
        """The validated standing scope, as a fresh copy each time, so no caller can change what was validated."""
        return {kind: list(value) if isinstance(value, tuple) else value for kind, value in self._scope}

    @property
    def sources(self) -> dict[str, bool]:
        """Each source in ``SOURCES``, on or off, as a fresh copy each time."""
        return dict(self._sources)

    @property
    def integrations(self) -> dict[str, bool]:
        """Each integration in ``INTEGRATIONS``, on or off, as a fresh copy each time."""
        return dict(self._integrations)

    @property
    def networks(self) -> dict[str, Any] | None:
        """The declared networks (req-qualys-host-network), as a fresh copy each time; None when none is declared."""
        if self._networks is None:
            return None
        default, vpcs = self._networks
        return {"default": default, "vpcs": dict(vpcs)}


def credential_schema() -> dict[str, Any]:
    """The envelope's data schema (the collector's SECRET_KINDS entry), freshly loaded."""
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def settings_schema() -> dict[str, Any]:
    """The run configuration's settings schema (the collector's CONFIG_SCHEMA), freshly loaded."""
    return json.loads(SETTINGS_SCHEMA_PATH.read_text(encoding="utf-8"))


def _schema_reason(exc: jsonschema.ValidationError) -> str:
    """Where the data failed the schema, without the offending value."""
    where = "/".join(str(p) for p in exc.absolute_path) or "(data)"
    return f"data does not match the {KIND} schema at {where} ({exc.validator})"


def credential_from_envelope(envelope: SecretEnvelope) -> Credential:
    """Validate one envelope and build its :class:`Credential` (req-qualys-connection-3, -5).

    Raises CredentialError naming ``qualys:<key>`` and a reason. The reason never contains a value.
    """
    return _credential(envelope.qualified, envelope.scope, envelope.kind, envelope.data)


def credential_from_secret(qualified: str, kind: str, data: Mapping[str, Any]) -> Credential:
    """Validate a resolved secret (``tap_cares.secrets.registry.resolve_secret``) and build its Credential."""
    return _credential(qualified, qualified.partition(":")[0], kind, data)


def _credential(qualified: str, scope: str, kind: str, raw: Mapping[str, Any]) -> Credential:
    if scope != SCOPE:
        raise CredentialError(qualified, f"the envelope's scope is not {SCOPE!r}")
    if kind != KIND:
        raise CredentialError(qualified, f"the envelope's kind is not {KIND!r}")
    data = dict(raw)
    try:
        jsonschema.validate(data, credential_schema())
    except jsonschema.ValidationError as exc:
        raise CredentialError(qualified, _schema_reason(exc)) from None
    try:
        host = canonical_api_host(data["api_host"])
    except ValueError:
        raise CredentialError(qualified, "api_host is not a bare https API root (no userinfo, path, query or fragment)") from None
    try:
        gateway = canonical_api_host(data["gateway_host"])
    except ValueError:
        raise CredentialError(qualified, "gateway_host is not a bare https gateway root (no userinfo, path, query or fragment)") from None
    for name in ("username", "password"):
        try:
            data[name].encode("latin-1")
        except UnicodeEncodeError:
            raise CredentialError(qualified, f"{name} has characters HTTP Basic auth cannot carry (Latin-1 only)") from None
    return Credential(
        qualified=qualified,
        instance_name=data["instance_name"],
        api_host=host,
        gateway_host=gateway,
        ca_bundle=data.get("ca_bundle"),
        _username=data["username"],
        _password=data["password"],
    )


def settings_1_to_2(settings: dict[str, Any]) -> dict[str, Any]:
    """The run-configuration step from schema version 1 to 2 (req-qualys-scope-filters-7): pure, never filling in.

    Version 2 requires ``scope.max_days_since_last_vm_scan`` and, with a tag scope, ``scope.exclude_tag_ids``.
    Settings that already declare them (saved while v0.16.0 stamped them version 1) pass through unchanged.
    Settings that do not are refused, naming what is missing, because a value chosen here would be a choice
    the operator never made; core then marks the configuration invalid and leaves it as it is.
    """
    scope = settings.get("scope")
    if not isinstance(scope, Mapping):
        return settings  # the current schema refuses it, with its own reason
    missing = [name for name in (MAX_DAYS, *((EXCLUDE_TAG_IDS,) if scope.get("by") == "tags" else ())) if name not in scope]
    if missing:
        raise ValueError(
            f"scope must declare {' and '.join(missing)}; edit the configuration to declare "
            f"{'them' if len(missing) > 1 else 'it'} (null and [] read what an earlier version read)"
        )
    return settings


def settings_2_to_3(settings: dict[str, Any]) -> dict[str, Any]:
    """The run-configuration step from schema version 2 to 3 (req-qualys-aws-4): pure, never filling in.

    Version 3 requires ``integrations.aws_network_owner``. Settings that already declare it pass through; settings
    that do not are refused, naming it, because whether these accounts' network is shared is the operator's to say.
    """
    integrations = settings.get("integrations")
    if isinstance(integrations, Mapping) and "aws_network_owner" not in integrations:
        raise ValueError(
            "integrations must declare aws_network_owner (instance_account or unknown); edit the configuration "
            "to declare it (unknown writes what an earlier version wrote)"
        )
    return settings


def settings_3_to_4(settings: dict[str, Any]) -> dict[str, Any]:
    """The run-configuration step from schema version 3 to 4 (owner rulings IR1, IR2): pure, never filling in.

    Version 4 drops ``subscription``: the subscription is now the envelope's ``instance_name``. Settings that no
    longer carry it pass through. Settings that do are refused, naming where it goes, because dropping it here
    would let the run key its records on whatever name the envelope holds, a choice the operator never made.
    """
    if "subscription" in settings:
        raise ValueError(
            "subscription is no longer a run setting: put the same label in the envelope as instance_name, "
            "then remove subscription from the configuration (owner ruling IR1)"
        )
    return settings


def settings_4_to_5(settings: dict[str, Any]) -> dict[str, Any]:
    """The run-configuration step from schema version 4 to 5 (George, Q48e; qualys-tap#148): pure, never filling in.

    Version 5 requires three settings: ``complete_read_interval_hours``, which replaced a fixed seven days (Q48e);
    ``absence_retires`` (Q48; qualys-tap#147); and ``ignored_leaves_open_set`` (Q47c, Q50; qualys-tap#150). Settings that
    already declare all three pass through. Settings that do not are refused, naming each missing one, because how
    often a run pays for a complete read, and whether Qualys's absence or its ignore flag closes anything, are the
    operator's to say.
    """
    hints = {
        "complete_read_interval_hours": "the hours after the last complete read before the next run reads the whole scope "
        "again (168 reads what an earlier version read; 0 makes every run complete)",
        "absence_retires": "whether absence from a complete read withdraws open detections (false keeps what an earlier version did)",
        "ignored_leaves_open_set": "whether a detection ignored or disabled in Qualys is withdrawn (false keeps what an earlier version did)",
    }
    missing = [name for name in hints if name not in settings]
    if missing:
        raise ValueError("version 5 settings must declare " + "; ".join(f"{name}: {hints[name]}" for name in missing))
    return settings


def settings_5_to_6(settings: dict[str, Any]) -> dict[str, Any]:
    """The run-configuration step from schema version 5 to 6 (George, Q207, Q208; req-qualys-lifecycle): pure, never filling in.

    Version 6 requires ``retire_on``, ``suspend_on`` and ``provider_nodes``. Settings that already declare all three pass
    through. Settings that do not are refused, naming each missing one, because which provider states withdraw a host
    or set its detections aside, and whether Qualys tombstones what it minted, are the operator's to say.
    """
    hints = {
        "retire_on": "the lifecycle words (running, stopped, terminated) in which a host is withdrawn with its open detections "
        "([] keeps what an earlier version did)",
        "suspend_on": "the lifecycle words in which a host's open detections leave the open set until it runs again "
        "([] keeps what an earlier version did)",
        "provider_nodes": "none or minted: whether a retired host's EC2 instance and interfaces Qualys created are tombstoned "
        "(none keeps what an earlier version did)",
    }
    missing = [name for name in hints if name not in settings]
    if missing:
        raise ValueError("version 6 settings must declare " + "; ".join(f"{name}: {hints[name]}" for name in missing))
    return settings


def subscription_from_settings(settings: Mapping[str, Any], instance_name: str) -> Subscription:
    """Validate one run configuration's settings and key them by the envelope's ``instance_name``.

    Raises SettingsError naming where the settings failed, never a value. Core validated the settings when the
    configuration was saved; this check is the run's own, so a run never reads on settings it cannot trust.
    """
    data = dict(settings)
    declared = data.get("scope")
    if isinstance(declared, Mapping) and declared.get("by") != "tags" and EXCLUDE_TAG_IDS in declared:
        # Said plainly rather than left to the schema's oneOf, whose failure names no reason.
        raise SettingsError("scope/exclude_tag_ids needs scope by tags: Qualys excludes a tag only alongside an include tag")
    try:
        jsonschema.validate(data, settings_schema())
    except jsonschema.ValidationError as exc:
        where = "/".join(str(p) for p in exc.absolute_path) or "(settings)"
        raise SettingsError(f"settings do not match the qualys run configuration schema at {where} ({exc.validator})") from None
    sources = tuple((name, bool(data["sources"][name])) for name in SOURCES)
    if not any(on for _, on in sources):
        raise SettingsError("every source is switched off, so there is nothing to read")
    declared = data["scope"]
    # JSON Schema's integer admits 30.0, which would reach Qualys as "30.0" and be refused by the transport only
    # when the read is built; refused here instead, with the rest of the settings.
    numbers = [declared[MAX_DAYS], *[i for name in ("asset_group_ids", "tag_ids", EXCLUDE_TAG_IDS) for i in declared.get(name, ())]]
    if type(data["complete_read_interval_hours"]) is not int:
        raise SettingsError("complete_read_interval_hours is not a whole number of hours (such as 24.0); write it without a fraction")
    if any(n is not None and type(n) is not int for n in numbers):
        raise SettingsError("scope holds a number that is not a whole integer (such as 30.0); write it without a fraction")
    kind = _SCOPE_BY[declared["by"]]
    scope: list[tuple[str, tuple[int, ...] | int]] = [] if kind is None else [(kind, tuple(sorted(declared[kind])))]
    # The schema requires exclude_tag_ids with a tag scope and refuses it with any other, so absence here means
    # a scope that cannot carry one. Each filter is recorded only when it filters: a standing scope names the
    # filters Qualys applied, so a subscription recorded before they existed still matches the same read.
    excluded = tuple(sorted(declared.get(EXCLUDE_TAG_IDS, ())))
    if set(excluded) & set(declared.get("tag_ids", ())):
        raise SettingsError("scope/exclude_tag_ids names a tag that scope/tag_ids also includes")
    if excluded:
        scope.append((EXCLUDE_TAG_IDS, excluded))
    if declared[MAX_DAYS] is not None:
        scope.append((MAX_DAYS, declared[MAX_DAYS]))
    try:
        complete_read_interval = timedelta(hours=data["complete_read_interval_hours"])
    except OverflowError:
        # The schema sets no maximum (no limit without the owner's say, Q91); a value past what a duration can hold
        # is refused here with the rest of the settings instead of failing the run (PR# 159 - qualys-tap review).
        raise SettingsError("complete_read_interval_hours is larger than a duration can hold") from None
    both = sorted(set(data["retire_on"]) & set(data["suspend_on"]))
    if both:
        raise SettingsError(f"{', '.join(both)} is in both retire_on and suspend_on; a lifecycle word may be in one list only")
    networks = data["networks"]
    return Subscription(
        instance_name=instance_name,
        key=subscription_key(instance_name),
        _scope=tuple(scope),
        _sources=sources,
        _integrations=tuple((name, bool(data["integrations"][name])) for name in INTEGRATIONS),
        _networks=(networks["default"], tuple(sorted((networks.get("vpcs") or {}).items()))) if networks["mode"] == "declared" else None,
        account_source=data["account"]["source"],
        aws_network_owner=data["integrations"]["aws_network_owner"],
        complete_read_interval=complete_read_interval,
        absence_retires=data["absence_retires"],
        ignored_leaves_open_set=data["ignored_leaves_open_set"],
        retire_on=frozenset(data["retire_on"]),
        suspend_on=frozenset(data["suspend_on"]),
        provider_nodes=data["provider_nodes"],
    )


def discover(root: Path) -> tuple[list[Credential], list[CredentialError]]:
    """Every usable envelope in scope ``qualys`` under ``root``, and every one that is not (host tools only).

    A malformed envelope fails only itself. Example templates (``*.secret.example.json``) are never read. A run
    never discovers: it reads the one envelope its run configuration names.
    """
    usable: list[Credential] = []
    errors: list[CredentialError] = []
    if not root.is_dir():
        return usable, [CredentialError(SCOPE, f"secrets root {root} is not a directory")]
    for path in sorted(root.rglob(f"*{SECRET_SUFFIX}")):
        if path.name.endswith(SECRET_EXAMPLE_SUFFIX):
            continue
        try:
            envelope = load_secret_envelope(path)
        except RuntimeSecretError:
            # A file that is not a readable envelope may or may not be ours; it cannot say its scope, so it is
            # reported by name only, never by content, and never read as "no credential configured".
            errors.append(CredentialError(f"{SCOPE}:{path.name[: -len(SECRET_SUFFIX)]}", "file is not a readable secret envelope"))
            continue
        if envelope.scope != SCOPE:
            continue
        try:
            usable.append(credential_from_envelope(envelope))
        except CredentialError as exc:
            errors.append(exc)
    return usable, errors
