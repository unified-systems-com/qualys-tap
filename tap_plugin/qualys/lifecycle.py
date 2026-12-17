"""A host's lifecycle, as its cloud provider states it (req-qualys-lifecycle; George, Q207 and Q208, 2026-12-17).

One documented, open table maps ``(cloud_provider, cloud_service, provider state)`` to a lifecycle word. A row is added
only for a spelling a live subscription has confirmed: EC2's states are AWS's documented instance states, read from the
``instanceState`` metadata attribute Qualys returns. Any state not in the table, and any host with no cloud provider,
reads as ``unknown``, which never suspends or retires anything.
"""

from typing import Any

RUNNING, STOPPED, TERMINATED, UNKNOWN = "running", "stopped", "terminated", "unknown"
#: The words a run configuration may list in ``retire_on`` or ``suspend_on``; ``unknown`` is never one of them.
ACTIONABLE = (RUNNING, STOPPED, TERMINATED)

#: Where each provider and service's state is read from on a Qualys host: the ``ec2_metadata`` attribute name.
STATE_ATTRIBUTE: dict[tuple[str, str], str] = {("AWS", "EC2"): "instanceState"}

#: (provider, service, provider state as lower case) -> lifecycle word. Open: add a row when a live read confirms it.
TABLE: dict[tuple[str, str, str], str] = {
    # An instance launching; EC2 runs it next.
    ("AWS", "EC2", "pending"): RUNNING,
    ("AWS", "EC2", "running"): RUNNING,
    ("AWS", "EC2", "stopping"): STOPPED,
    ("AWS", "EC2", "stopped"): STOPPED,
    ("AWS", "EC2", "shutting-down"): TERMINATED,
    ("AWS", "EC2", "terminated"): TERMINATED,
}


def provider_state(host: dict[str, Any]) -> str | None:
    """The state the host's provider reports, as Qualys returned it; None when there is none to read."""
    attribute = STATE_ATTRIBUTE.get((host.get("cloud_provider"), host.get("cloud_service")))  # type: ignore[arg-type]
    if attribute is None:
        return None
    value = (host.get("ec2_metadata") or {}).get(attribute)
    return value.strip() if isinstance(value, str) and value.strip() else None


def lifecycle(host: dict[str, Any]) -> str:
    """The host's lifecycle word; ``unknown`` for any state the table does not hold."""
    state = provider_state(host)
    if state is None:
        return UNKNOWN
    return TABLE.get((host.get("cloud_provider"), host.get("cloud_service"), state.lower()), UNKNOWN)  # type: ignore[arg-type]
