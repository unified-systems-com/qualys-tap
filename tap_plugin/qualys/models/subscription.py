"""Qualys subscription — one Qualys subscription the collector reads, named by its envelope's ``instance_name``."""

from typing import Any, ClassVar

from django.core.exceptions import ValidationError
from django.db import models

from tap_grid.event_time import NO_EVENT_TIME, NoEventTime
from tap_grid.models import BaseModel
from tap_plugin.qualys.identity import InvalidApiHost, canonical_api_host, subscription_key

_STR_OR_NULL = {"type": ["string", "null"]}


class QualysSubscription(BaseModel):
    """One Qualys subscription, named by the ``instance_name`` its envelope declares.

    The name is the whole of its identity (owner ruling IR1): the ``subscription_key`` column is the compact JSON
    array ``[instance_name]``, which every other Qualys type keys on. The hosts it was reached at and the account
    Qualys reported are recorded as last seen, never keyed (IR2, IR6), and each run compares its hosts with them:
    a change is identity drift, which resolves nothing by absence for that run (IR4, ID5; req-qualys-identity-drift).
    The watermark and standing scope live here because the next run needs them (req-qualys-detection-read,
    req-qualys-states).

    Spec: specs/spec-qualys-v0.md (req-qualys-subscription-run).
    """

    ENTITY_TYPE: ClassVar[str] = "qualys__qualys_subscription"
    ENTITY_NAME: ClassVar[str] = "Qualys Subscription"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One Qualys subscription the collector reads: its instance name, the hosts and account it was last "
        "reached at, the standing scope and the watermark of the last clean read."
    )
    ENTITY_ICON: ClassVar[str] = "qualys-subscription"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"qualys.area": "run"}
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("instance_name",)
    # Event time (req-grid-entity-event-time): none. A subscription is configuration; its watermark and
    # last complete read are times this plugin's reads set, not times Qualys states.
    EVENT_TIME: ClassVar[NoEventTime] = NO_EVENT_TIME

    # Nothing goes out from a subscription in v0; runs point at it.
    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "qualys__qualys_scan_run"}], "edges": [{"type": "RUN_OF_SUBSCRIPTION__qualys"}]},
        {"nodes": [{"type": "qualys__qualys_tag"}], "edges": [{"type": "TAG_OF_SUBSCRIPTION__qualys"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "instance_name": {"type": "string", "minLength": 1},
        "last_reached_api_host": {"type": "string", "minLength": 1, "pattern": "^https://[a-z0-9.-]+(:[0-9]+)?$"},
        "last_reached_gateway_host": {"type": ["string", "null"], "minLength": 1, "pattern": "^https://[a-z0-9.-]+(:[0-9]+)?$"},
        "last_account": _STR_OR_NULL,
        "subscription_key": {"type": "string", "minLength": 1},
        "standing_scope": {"type": ["object", "null"]},
        "watermark": _STR_OR_NULL,
        "last_complete_read_at": _STR_OR_NULL,
        "complete_read_due": {"type": ["boolean", "null"]},
        "detection_api_version": _STR_OR_NULL,
        "knowledgebase_api_version": _STR_OR_NULL,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["instance_name", "last_reached_api_host", "subscription_key"]

    instance_name = models.CharField(
        max_length=128,
        db_index=True,
        help_text="The subscription's name, from its envelope's instance_name; the whole of its identity (IR1).",
    )
    last_reached_api_host = models.CharField(
        max_length=255,
        help_text="The platform API root the last run reached it at, canonical (https, lower-cased host, no path); never identity (IR2).",
    )
    last_reached_gateway_host = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        default=None,
        help_text="The gateway root the last live run's envelope named, canonical; null until a live run records one.",
    )
    last_account = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        default=None,
        help_text="The account Qualys last reported, as <source>:<id>; a record only: core refuses a change (ID6). Null when none was confirmed.",
    )
    subscription_key = models.CharField(
        max_length=512,
        db_index=True,
        help_text="The compact JSON array [instance_name]; the key every other Qualys type carries.",
    )
    standing_scope = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The envelope's scope filter (asset group or tag ids) every read is made with; {} when none, null when unobserved.",
    )
    watermark = models.DateTimeField(
        null=True,
        blank=True,
        default=None,
        help_text="Start time of the last run whose every page was read and validated; the next window read starts here.",
    )
    last_complete_read_at = models.DateTimeField(
        null=True, blank=True, default=None, help_text="When the last complete read of the standing scope ran; null before one."
    )
    complete_read_due = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="True when a host the grid held withdrawn came back in a read that was not complete, so the next run "
        "reads the whole standing scope (George, Q48c); cleared by a complete read.",
    )
    detection_api_version = models.CharField(
        max_length=8, null=True, blank=True, default=None, help_text="The host detection API version last read."
    )
    knowledgebase_api_version = models.CharField(
        max_length=8, null=True, blank=True, default=None, help_text="The knowledge base API version last read."
    )

    class Meta(BaseModel.Meta):
        db_table = "qualys_subscription"

    def validate(self) -> None:
        """The stored key must be the one derived from the name, and the hosts must be canonical.

        Every other Qualys type keys on ``subscription_key``, so a subscription whose stored key named another
        name would strand them: the key must equal ``identity.subscription_key(instance_name)``. A host stored in
        another spelling would read as drift on the next run, so each recorded host must already be canonical.
        """
        for name in ("last_reached_api_host", "last_reached_gateway_host"):
            value = getattr(self, name)
            if value is None and name == "last_reached_gateway_host":
                continue
            try:
                canonical = canonical_api_host(value or "")
            except InvalidApiHost as exc:
                raise ValidationError({name: [str(exc)]}) from exc
            if canonical != value:
                raise ValidationError({name: [f"{name} must be canonical: {canonical}"]})
        expected = subscription_key(self.instance_name)
        if self.subscription_key != expected:
            raise ValidationError({"subscription_key": [f"subscription_key must be {expected}"]})

    def get_name(self) -> str:
        return self.instance_name or ""

    def __str__(self) -> str:
        return self.get_name()
