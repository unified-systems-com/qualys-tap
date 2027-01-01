"""The Qualys collector: one run configuration's subscription, read live, decomposed and written.

A run reads the one run configuration it was started with (req-qualys-run-configuration): its settings name the
scope, the sources, the integrations and the networks, and its ``secret_ref`` names the one
``qualys_api_credential`` envelope that names the subscription (``instance_name``) and logs in to it
(req-qualys-connection). Plan the read from what the grid holds,
read it through the read-only transport (:mod:`tap_plugin.qualys.live`), then, holding the subscription,
decompose and submit. The network read takes no database lock; the lock covers only the grid reads decompose
makes and the import, and is the same one ``qualys_load`` takes, so a file load and a live run never interleave.
The import is several batches, each its own transaction, with the seal last (req-qualys-chunked-write).

The settings switch the detections, the knowledge base, the tags and the host assets on or off, each declared
(req-qualys-sources); a source switched off is recorded on the run as not read.

Which account the credential reached (req-qualys-account-token): no Qualys response body names it. The settings
declare where the run learns it: ``gateway_token``, the customer a gateway login's token names; ``powered_by``, the
subscription the optional ``X-Powered-By`` response header names, which Qualys Support enables per subscription; or
``none``. The identity is prefixed by its source, so the two never compare as one. It is the id Qualys reports for
the install the envelope's ``instance_name`` names, so the run confirms it with core's ``confirm_instance`` before
any batch: any other id than the instance's recorded one, from this configuration or any other naming the
instance, ends the run misconfigured (owner ruling ID6), and ``manage.py acknowledge_instance_id`` is the one
recovery. The plugin keeps no comparison of its own. When the source yields nothing the run says so
(ACCOUNT_UNCONFIRMED) and reads on.

Identity drift (owner rulings IR4, ID3, ID5; req-qualys-identity-drift): when the API host or gateway host differs
from the hosts the subscription was last reached at, the run writes everything it read but resolves nothing by
absence: no withdrawal, every claim partial, the watermark and standing scope held, and the scope ends partial
with reason ``identity_drift``.
"""

from datetime import UTC, datetime
from typing import Any, ClassVar

from tap_cares.collectors import (
    CeilingExceeded,
    CollectorBase,
    CollectorConfig,
    run_with_ceiling,
)
from tap_cares.collectors.readiness import (
    CollectorReadinessStatus,
    CollectorSelfTestResult,
    check_fail,
    check_pass,
)
from tap_cares.instance_identity import InstanceIdMismatchError
from tap_cares.run_context import CollectionContext
from tap_cares.run_record import AccountMismatchError
from tap_cares.run_report import Scope
from tap_cares.secrets.models import SecretRef
from tap_cares.secrets.registry import resolve_secret

from tap_plugin.qualys import live
from tap_plugin.qualys.client import (
    ReadFailed,
    ReadOnlyClient,
    Response,
    TransportRefused,
    account_identity,
    gateway_token_claims,
)
from tap_plugin.qualys.credential import (
    KIND,
    Credential,
    CredentialError,
    SettingsError,
    Subscription,
    credential_from_secret,
    credential_schema,
    settings_1_to_2,
    settings_2_to_3,
    settings_3_to_4,
    settings_4_to_5,
    settings_5_to_6,
    settings_schema,
    subscription_from_settings,
)
from tap_plugin.qualys.decompose import Run, decompose, documents
from tap_plugin.qualys.read_kind import NARROWER
from tap_plugin.qualys.store import (
    GridStore,
    hold_subscription,
    legacy_subscriptions,
    newest_read_time,
)

_SITE_RUN_STARTED = "7e3c"
_SITE_CREDENTIAL_REFUSED = "283e"
_SITE_NO_CREDENTIAL = "ea25"
_SITE_PROBE_FAILED = "e4b3"
_SITE_SUBSCRIPTION_WRITTEN = "b191"
_SITE_NEWER_READ = "858b"
_SITE_NOTHING_WRITTEN = "49c6"
_SITE_RUN_FINISHED = "1107"
_SITE_WALK_INCOMPLETE = "6a6b"
_SITE_SUBSCRIPTION_FAILED = "6a7a"
_SITE_TAGS_INCOMPLETE = "c0d1"
_SITE_ACCOUNT_CONFIRMED = "9d42"
_SITE_ACCOUNT_UNCONFIRMED = "5be1"
_SITE_ACCOUNT_NOT_CHECKED = "a6f0"
_SITE_IDENTITY_DRIFT = "d71f"
_SITE_LEGACY_KEYS = "3a9c"
_SITE_RECONCILE_OFF = "f05e"

#: Tests replace this to serve recorded responses; the default is the real transport.
client_factory = ReadOnlyClient
#: Tests replace this to answer the gateway login; the default is the real one (req-qualys-account-token).
gateway_factory = gateway_token_claims


def _resolve(config: CollectorConfig) -> tuple[Credential, Subscription]:
    """The configuration's credential and settings, validated; raises CredentialError or SettingsError."""
    qualified = config.secret_ref
    if not qualified:
        raise CredentialError("qualys", "the run configuration names no secret_ref")
    scope, _, key = qualified.partition(":")
    try:
        secret = resolve_secret(SecretRef(scope=scope, key=key))
    except Exception:  # noqa: BLE001 — any failure to resolve is "not loaded"; its text is not checked for values
        raise CredentialError(qualified, "the envelope is not loaded") from None
    credential = credential_from_secret(qualified, secret.kind, secret.data)
    return credential, subscription_from_settings(config.settings, credential.instance_name)


class QualysCollectorError(Exception):
    """The run could write nothing. The message names subscriptions by ``qualys:<key>``, never a value."""


def _bounded(call: Any, what: str) -> Response:
    try:
        return run_with_ceiling(call, live.READ_CEILING_SECONDS, name=f"qualys-{what}")
    except CeilingExceeded as exc:
        raise TimeoutError(f"{what} did not finish within its ceiling") from exc


def _surface_filter(scope: dict[str, Any], window_start: datetime | None) -> str | None:
    """The detection listing's source-side filter, verbatim as Qualys's parameters, or None when it had none."""
    params = live.scope_params(scope)
    if window_start is not None:
        params["vm_processed_after"] = window_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    return "&".join(f"{k}={v}" for k, v in sorted(params.items())) or None


def _not_whole(got: Any, result: Any) -> str:
    """Why a written read is not the whole of what was switched on, as a reason code, or "" when it is.

    A source switched off, a narrower or windowed read, and an unconfirmed account are what the configuration asked
    for or a fact about the account, not missing reads, so none of them makes the scope partial. Identity drift
    does (owner ruling ID3): the run resolved nothing by absence."""
    if result.identity_drift:
        return "identity_drift"
    if "detections" not in got.switched_off:
        if not got.walk_complete:
            return "walk_incomplete"
        if got.detection_pages_not_read or result.partly_read_pages:
            return "detection_pages_not_read"
    if got.tags is not None and not got.tags.complete:
        return "tags_incomplete"
    if got.host_assets is not None and got.host_assets.not_read:
        return "host_assets_not_read"
    return ""


class QualysCollector(CollectorBase):
    """Read host detections and their knowledge-base records from one configured Qualys subscription."""

    # The run configuration (req-qualys-run-configuration, req-tap-cares-runconfig-schema-1).
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = settings_schema()
    # Version 2 added the scope filters (req-qualys-scope-filters), version 3 the AWS network owner (req-qualys-aws-4),
    # version 4 moved the subscription label into the envelope as instance_name (owner ruling IR1), version 5 made the
    # complete-read interval a declared setting (George, Q48e), version 6 the host lifecycle settings (George, Q207, Q208);
    # each step refuses rather than fill a setting in.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 6
    CONFIG_MIGRATIONS: ClassVar[dict[int, Any]] = {2: settings_1_to_2, 3: settings_2_to_3, 4: settings_3_to_4, 5: settings_4_to_5, 6: settings_5_to_6}
    # Two runs of one configuration read the same subscription: they serialize on hold_subscription and the
    # later one writes nothing, so a second concurrent run only spends reads.
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    # Different configurations read independently; two whose envelopes name the same instance serialize on its hold.
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = True
    SECRET_KINDS: ClassVar[dict[str, Any]] = {KIND: credential_schema()}

    @classmethod
    def self_test(cls, config: CollectorConfig) -> CollectorSelfTestResult:
        """Whether this configuration's credential is loaded and valid and its settings usable. Reads nothing remote."""
        context = {"credential": config.secret_ref}
        try:
            credential, subscription = _resolve(config)
        except (CredentialError, SettingsError) as exc:
            return CollectorSelfTestResult.from_checks(
                [check_fail("NOT_CONFIGURED", str(exc), readiness_status=CollectorReadinessStatus.UNCONFIGURED, context=context)],
                summary="The configuration cannot be used.",
            )
        return CollectorSelfTestResult.from_checks(
            [check_pass("CONFIGURED", f"{credential.qualified} is valid for subscription {subscription.instance_name}.", context=context)],
            summary="The configuration is usable.",
        )

    def _record_detection_surface(self, ctx: CollectionContext, subscription: Subscription, got: Any, result: Any, started: datetime, written: list[str]) -> None:
        """The run's completeness statement for the detection listing (req-qualys-reconcile, ruled Q59).

        Core applies the run's edge-authority claims, such as a finding's changed carriers, only in the reconcile
        phase, which runs only after a completeness statement, and only under the run's reconcile authority: the
        Collector's switch (``manage.py arm_reconcile``) and its run configuration's ``reconcile_authority``, both on. The surface names no containment edge (``edge_type`` null), and no qualys type
        declares ``CONTAINMENT_EDGES``, so core derives no retirement candidate from it: host withdrawal stays
        qualys's own (req-qualys-states-5). Every value is the run's own verdict.
        """
        reasons = {"source_consistent": "no_snapshot: Qualys promises no snapshot across detection pages",
                   "edge_type": "not_containment: qualys withdraws hosts itself; no retirement is delegated to core"}
        if not got.walk_complete:
            reasons["enumeration_complete"] = "walk_incomplete: the detection walk stopped before its last page"
        admitted = not result.partly_read_pages and not got.detection_pages_not_read
        if not admitted:
            reasons["admitted"] = "partly_read: a detection page was not read whole"
        ctx.record_surface(
            relation="subscription.host_detections",
            subject=subscription.key,
            edge_type=None,
            filter=_surface_filter(subscription.standing_scope, got.window_start),
            interval={"first": started.isoformat(), "last": datetime.now(UTC).isoformat()},
            scope_authorized=True,
            enumeration_complete=got.walk_complete,
            source_consistent="unknown",
            source_promise=None,
            filter_control=None,
            count_observed=result.counters.get("hosts", 0),
            admitted=admitted,
            applied_batches=written,
            reasons=reasons,
        )

    def _warn_if_unarmed(self, ctx: CollectionContext, qualified: str, claims: list[dict[str, Any]]) -> None:
        """Say so when this run's complete claims will be held unapplied: reconcile authority is off (qualys-tap#151).

        A complete claim is how a finding's changed carrier or host, a host's changed shared host or instance, and a
        QID's changed CVEs retire the edge they superseded. Core applies one only when the run has reconcile
        authority: the Collector an operator armed with ``manage.py arm_reconcile`` (a manual operator act; George,
        Q47a) and, from tap 0.10, the run configuration's ``reconcile_authority``, both on. The run's context states
        the effective value, the one core's reconcile reads, so it is read from there and never from a node.
        """
        complete = sum(1 for c in claims if c.get("read") == "complete")
        if not complete or ctx.reconcile_authority:
            return
        ctx.report.warn(
            _SITE_RECONCILE_OFF,
            "RECONCILE_AUTHORITY_OFF",
            f"{qualified}: {complete} complete edge-authority claim(s) will be held unapplied, because this run has no reconcile "
            "authority, so edges a later read superseded stay. It needs both switches on: an operator arms the collector "
            "(manage.py arm_reconcile <collector_registry> --on --as <operator>), and the run configuration states "
            "reconcile_authority true.",
            message_data={"credential": qualified, "complete_claims": complete, "collector": str(self.config.collector_entity_id)},
        )

    def run(self, ctx: CollectionContext) -> None:
        """One scope, the configured subscription; it ends complete only when everything switched on was read whole."""
        ctx.report.info(_SITE_RUN_STARTED, "RUN_STARTED", "Qualys collection started.")
        ctx.declare_no_surfaces()
        try:
            credential, subscription = _resolve(self.config)
        except (CredentialError, SettingsError) as exc:
            ctx.report.declare_no_scopes()  # no subscription is known to declare
            ctx.report.error(_SITE_NO_CREDENTIAL, "NOT_CONFIGURED", f"{exc}; nothing was read or written.", message_data={"credential": self.config.secret_ref})
            raise QualysCollectorError(str(exc)) from None
        scope = Scope("subscription", subscription.key)
        ctx.report.declare_scopes([scope])
        try:
            line, partial = self._collect(ctx, credential, subscription)
        except (AccountMismatchError, InstanceIdMismatchError):
            raise  # core ends the run misconfigured (req-tap-cares-runconfig-credential-6; owner ruling ID6)
        except Exception as exc:
            # The type only: an exception's text may carry what a response said, and nothing it carries is checked.
            ctx.report.error(_SITE_SUBSCRIPTION_FAILED, "SUBSCRIPTION_FAILED", f"{credential.qualified}: the read failed ({type(exc).__name__}); nothing more was written.", message_data={"credential": credential.qualified})
            ctx.report.scope_done(scope, "failed", reason="read_failed")
            raise QualysCollectorError(f"{credential.qualified}: the read failed ({type(exc).__name__})") from None
        if not line:
            ctx.report.set_summary("The subscription could not be written.")
            ctx.report.error(_SITE_NOTHING_WRITTEN, "NOTHING_WRITTEN", ctx.report.summary)
            ctx.report.scope_done(scope, "failed", reason=partial)  # every None return names its reason; a missing one fails loudly
            raise QualysCollectorError(ctx.report.summary)
        if partial:
            ctx.report.scope_done(scope, "partial", reason=partial)
        else:
            ctx.report.scope_done(scope, "complete")
        ctx.report.set_summary(line)
        ctx.report.info(_SITE_RUN_FINISHED, "RUN_FINISHED", line)

    def _confirm_account(self, ctx: CollectionContext, credential: Credential, subscription: Subscription, client: Any) -> str | None:
        """Confirm with core which install the credential reached, from the declared source, before any batch.

        The id is the instance's install id (owner ruling ID6), so it goes to ``confirm_instance``, which compares it
        across every configuration naming the instance and whose refusal ``acknowledge_instance_id`` clears. It is
        returned for the subscription's record (``last_account``); None when the source yields none."""
        source = subscription.account_source
        data: dict[str, Any] = {"credential": credential.qualified, "source": source}
        if source == "none":
            ctx.report.info(_SITE_ACCOUNT_NOT_CHECKED, "ACCOUNT_NOT_CHECKED", f"{credential.qualified}: the configuration declares no account check.", message_data=data)
            return None
        if source == "powered_by":
            value = account_identity(getattr(client, "powered_by", None))
            why = "Qualys sent no X-Powered-By header of the documented shape; Qualys Support enables the header per subscription"
        else:
            value, why = self._gateway_customer(credential, data)
        if value is None:
            ctx.report.warn(
                _SITE_ACCOUNT_UNCONFIRMED,
                "ACCOUNT_UNCONFIRMED",
                f"{credential.qualified}: {why}, so which account this credential reached is not confirmed.",
                message_data=data,
            )
            return None
        identity = f"{source}:{value}"
        ctx.confirm_instance(identity)
        ctx.report.info(_SITE_ACCOUNT_CONFIRMED, "ACCOUNT_CONFIRMED", f"{credential.qualified}: Qualys reported account {identity} for instance {credential.instance_name}.", message_data={**data, "account": identity, "instance": credential.instance_name})
        return identity

    def _gateway_customer(self, credential: Credential, data: dict[str, Any]) -> tuple[str | None, str]:
        """The customerUuid the gateway login's token names, or None and why not; the token never leaves the client."""
        username, password = credential.basic
        try:
            claims = run_with_ceiling(
                lambda: gateway_factory(credential.gateway_host, username, password, ca_bundle=credential.ca_bundle),
                live.READ_CEILING_SECONDS,
                name="qualys-gateway-login",
            )
        except (ReadFailed, TransportRefused, CeilingExceeded) as exc:
            # The message is the transport's own, which names a status or an error type and never a value.
            reason = str(exc) if not isinstance(exc, CeilingExceeded) else "the gateway login did not finish within its ceiling"
            data["gateway"] = reason
            return None, f"the gateway login gave no token ({reason})"
        data["claims"] = list(claims.names)
        if claims.withheld:
            data["claims_withheld"] = claims.withheld
        if claims.customer_uuid is None:
            return None, "the gateway token carries no customerUuid claim of the expected shape"
        return claims.customer_uuid, ""

    def _collect(self, ctx: CollectionContext, credential: Credential, subscription: Subscription) -> tuple[str | None, str]:
        """The run's summary line, or None when nothing was written; and the reason code the scope is not whole, or ""."""
        started = datetime.now(UTC)
        legacy = legacy_subscriptions()
        if legacy:
            ctx.report.error(
                _SITE_LEGACY_KEYS,
                "LEGACY_KEYS",
                f"{credential.qualified}: the grid still holds subscription(s) {', '.join(legacy)} keyed by API host and label, "
                "as before v0.19.0; reload this plugin's data (README, Upgrading to v0.19.0). Nothing was read or written.",
                message_data={"credential": credential.qualified, "legacy": legacy},
            )
            return None, "legacy_keys"
        grid = GridStore()
        the_plan = live.plan(grid.subscription(subscription.key), subscription.standing_scope, started, subscription.complete_read_interval)
        username, password = credential.basic
        client = client_factory(credential.api_host, username, password, ca_bundle=credential.ca_bundle)
        try:
            got = live.read(client, subscription.standing_scope, the_plan, bounded=_bounded, sources=subscription.sources)
        except live.ProbeFailed as exc:
            ctx.report.error(_SITE_PROBE_FAILED, "PROBE_FAILED", f"{credential.qualified}: {exc}; nothing was written for it.", message_data={"credential": credential.qualified})
            return None, "probe_failed"
        account = self._confirm_account(ctx, credential, subscription, client)
        detections_on = "detections" not in got.switched_off
        if detections_on and not got.walk_complete:
            ctx.report.warn(_SITE_WALK_INCOMPLETE, "WALK_INCOMPLETE", f"{credential.qualified}: the detection walk did not reach its end; what was read is written and the watermark stays.", message_data={"credential": credential.qualified})
        if got.tags is not None and not got.tags.complete:
            ctx.report.warn(_SITE_TAGS_INCOMPLETE, "TAGS_INCOMPLETE", f"{credential.qualified}: the tag list did not reach its end; the tags read are written and none is withdrawn.", message_data={"credential": credential.qualified})
        run = Run(
            # The collection job's id is the run's id, the value core stamps as the scan run's tap_run_id
            # (req-tap-cares-run-id-11). The same id marks what this run withdraws.
            run_id=str(self.config.collection_job_entity_id),
            api_host=credential.api_host,
            instance_name=subscription.instance_name,
            gateway_host=credential.gateway_host,
            account=account,
            source="api",
            # With detections switched off nothing of the standing scope was read: never complete, never a window.
            read_kind=got.read_kind if detections_on else NARROWER,
            absence_retires=subscription.absence_retires,
            ignored_leaves_open_set=subscription.ignored_leaves_open_set,
            retire_on=subscription.retire_on,
            suspend_on=subscription.suspend_on,
            provider_nodes=subscription.provider_nodes,
            started_at=started,
            read_at=started,
            applied_filter=got.applied_filter,
            standing_scope=subscription.standing_scope,
            knowledgebase_asked=got.knowledgebase_asked,
            knowledgebase_complete=got.knowledgebase_complete,
            probe={**got.probe, "requests": got.requests},
            window_start=got.window_start,
            window_end=started if got.window_start is not None else None,
            walk_complete=got.walk_complete,
            extra_warnings=got.warnings,
            detection_pages_not_read=got.detection_pages_not_read,
            tags=got.tags.tags if got.tags is not None else None,
            tags_complete=got.tags.complete if got.tags is not None else False,
            tags_not_read=got.tags.not_read if got.tags is not None else [],
            switched_off=got.switched_off,
            aws=subscription.integrations["aws"],
            aws_network_owner=subscription.aws_network_owner,
            networks=subscription.networks,
            host_assets=got.host_assets.assets if got.host_assets is not None else None,
            host_assets_not_read=got.host_assets.not_read if got.host_assets is not None else [],
        )
        if got.host_assets is not None:
            run.extra_warnings = run.extra_warnings + got.host_assets.warnings
        if got.tags is not None:
            run.extra_warnings = run.extra_warnings + got.tags.warnings
        with hold_subscription(subscription.key):
            newest = newest_read_time(subscription.key)
            if newest is not None and newest > started:
                # A file load or another run recorded a newer read while this one was reading: writing this older
                # read now could reopen what that read showed fixed.
                ctx.report.warn(_SITE_NEWER_READ, "NEWER_READ_HELD", f"{credential.qualified}: a newer read landed during this run; nothing was written for it.", message_data={"credential": credential.qualified})
                return None, "newer_read_held"
            result = decompose(run, got.pages, got.kb_pages, GridStore())
            if result.identity_drift:
                moved = "; ".join(f"{d['field']} was {d['was']}, now {d['now']}" for d in result.identity_drift)
                ctx.report.warn(
                    _SITE_IDENTITY_DRIFT,
                    "IDENTITY_DRIFT",
                    f"{credential.qualified}: instance {subscription.instance_name} was reached somewhere new ({moved}); "
                    "everything read is written, but nothing is withdrawn, no claim proposes a removal, and the watermark "
                    "and standing scope are held for this run.",
                    message_data={"credential": credential.qualified, "instance": subscription.instance_name, "drift": result.identity_drift},
                )
            run_node = next(n for n in result.nodes if n["entity"]["ref"] == "run")
            run_node["node"]["finished_at"] = datetime.now(UTC).isoformat()
            # A rejected batch raises (the abort default), so a later batch, and the seal above all, is never sent.
            written: list[str] = []
            for doc in documents(result, run):
                imported = ctx.submit_grift(doc)
                written.extend(str(b.batch_entity_id) for b in imported.imported_batches)
            if subscription.sources["detections"]:
                self._record_detection_surface(ctx, subscription, got, result, started, written)
            self._warn_if_unarmed(ctx, credential.qualified, result.authority)
        line = (f"{credential.qualified}: {result.read_kind} read, {len(got.pages)} page(s), {result.counters.get('hosts', 0)} host(s), "
                f"{result.counters.get('detections', 0)} detection(s), {result.counters.get('neutral_findings', 0)} neutral finding(s), "
                f"{result.counters.get('tags', 0)} tag(s); "
                + (f"switched off: {', '.join(got.switched_off)}; " if got.switched_off else "")
                + f"watermark {'advanced' if result.watermark_advanced else 'held'}")
        ctx.report.info(_SITE_SUBSCRIPTION_WRITTEN, "SUBSCRIPTION_WRITTEN", line, message_data={"credential": credential.qualified, "counters": result.counters})
        for name, n in sorted(result.counters.items()):
            ctx.report.count(name, n)
        return line, _not_whole(got, result)
