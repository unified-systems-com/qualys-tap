"""The operating system a host's ``OS`` names, as computing_core keys one (req-qualys-host-os).

computing_core keys an ``operating_system`` by ``(os_id, version_id, build_id)``: the ``/etc/os-release`` ``ID`` and
``VERSION_ID`` and a build identifier, exactly as its SBOM parser writes them from Syft's ``syft:distro:id`` and
``syft:distro:versionID`` (req-computing-core-operating-system). A consumer joins on that pair: fedramp_20x_vdr maps
``("amzn", "2023")`` to the stream ``amzn2023`` and nothing else to it (QLY-12, qualys-tap#176).

``os_id`` is the distribution :func:`platform_of` names, the same rule that keys the host's packages, so a package's
distro and its host's operating system never disagree. ``version_id`` is read from the ``OS`` text by one rule per
distribution below, spelled as that distribution's os-release writes ``VERSION_ID``. Qualys reports no build, and
these are point releases, not rolling distributions, so ``build_id`` is ``""``.

Three outcomes, never a guess: a full key; an ``os_id`` whose version the text does not give in the os-release
spelling (``Red Hat Enterprise Linux 9`` names no minor, ``openSUSE Tumbleweed`` is rolling), keyed with computing_core's
reserved ``OPERATING_SYSTEM_VERSION_UNKNOWN`` and never with an invented version or ``""``, which says the OS reports
none (George, Q243 a, Q245 a); or no ``os_id`` at all (Windows, which has no os-release ``ID``, or a text
:func:`platform_of` cannot place), which has no key.
"""

import re
from dataclasses import dataclass
from typing import Any

from tap_plugin.computing_core.operating_system_identity import (
    OPERATING_SYSTEM_VERSION_UNKNOWN,
)

from tap_plugin.qualys.parsers.package_table import platform_of

#: computing_core's ``version_id`` column width; a longer value is not a version this module read.
_VERSION_WIDTH = 64
#: The characters os-release allows in ``VERSION_ID``: lower-case letters, digits, ``.``, ``_``, ``-`` and ``~``.
_OS_RELEASE_VERSION = re.compile(r"[a-z0-9._~-]+")
_REST = r"\b[^\d]*?"

#: Per os-release ``ID``: how the ``OS`` text gives ``VERSION_ID``, tried in order. The comment beside each names the
#: distribution's own ``VERSION_ID`` spelling, the evidence the rule is held to. A distribution absent here, or a text
#: no pattern matches, gives no version.
_VERSIONS: dict[str, tuple[tuple[re.Pattern[str], str], ...]] = {
    "amzn": (
        # Amazon Linux AMI 2018.03: VERSION_ID="2018.03".
        (re.compile(r"\bamazon linux ami (\d{4}\.\d{2})\b", re.IGNORECASE), r"\1"),
        # Amazon Linux 2023: VERSION_ID="2023", however the point release is printed after it (2023.6.20241111).
        (re.compile(r"\bamazon linux (?:release )?(2023)(?!\d)", re.IGNORECASE), r"\1"),
        # Amazon Linux 2: VERSION_ID="2".
        (re.compile(r"\bamazon linux (?:release )?(2)(?![\d.])", re.IGNORECASE), r"\1"),
    ),
    # Ubuntu: VERSION_ID="22.04", the point release (22.04.4) not part of it.
    "ubuntu": ((re.compile(r"\bubuntu" + _REST + r"(\d{2}\.\d{2})(?!\d)", re.IGNORECASE), r"\1"),),
    # Debian: VERSION_ID="12", the point release (12.5) not part of it.
    "debian": ((re.compile(r"\bdebian" + _REST + r"(\d+)(?!\d)", re.IGNORECASE), r"\1"),),
    # Fedora: VERSION_ID="40".
    "fedora": ((re.compile(r"\bfedora" + _REST + r"(\d+)(?!\d)", re.IGNORECASE), r"\1"),),
    # CentOS and CentOS Stream: VERSION_ID="7", "9".
    "centos": ((re.compile(r"\bcentos" + _REST + r"(\d+)(?!\d)", re.IGNORECASE), r"\1"),),
    # Red Hat Enterprise Linux: VERSION_ID="8.6"; a major alone names no VERSION_ID.
    "rhel": ((re.compile(r"\b(?:red ?hat|rhel)" + _REST + r"(\d+\.\d+)(?![\d.])", re.IGNORECASE), r"\1"),),
    # Rocky Linux: VERSION_ID="9.3".
    "rocky": ((re.compile(r"\brocky" + _REST + r"(\d+\.\d+)(?![\d.])", re.IGNORECASE), r"\1"),),
    # AlmaLinux: VERSION_ID="9.3".
    "almalinux": ((re.compile(r"\balma ?linux" + _REST + r"(\d+\.\d+)(?![\d.])", re.IGNORECASE), r"\1"),),
    # Oracle Linux: VERSION_ID="8.9".
    "ol": ((re.compile(r"\boracle linux" + _REST + r"(\d+\.\d+)(?![\d.])", re.IGNORECASE), r"\1"),),
    # SUSE Linux Enterprise Server: VERSION_ID="15.5", printed 15.5 or 15 SP5; 15 alone is the GA or an unread SP.
    "sles": (
        (re.compile(r"\b(?:suse linux enterprise|sles)" + _REST + r"(\d+) ?sp(\d+)\b", re.IGNORECASE), r"\1.\2"),
        (re.compile(r"\b(?:suse linux enterprise|sles)" + _REST + r"(\d+\.\d+)(?![\d.])", re.IGNORECASE), r"\1"),
    ),
    # openSUSE Leap: VERSION_ID="15.5".
    "opensuse-leap": ((re.compile(r"\bopensuse leap" + _REST + r"(\d+\.\d+)(?![\d.])", re.IGNORECASE), r"\1"),),
}


@dataclass(frozen=True)
class Reading:
    """What one ``OS`` text gives: the os-release ``ID`` and ``VERSION_ID``, each None where it gives none for sure."""

    os_id: str | None
    version_id: str | None

    @property
    def key(self) -> tuple[str, str, str] | None:
        """computing_core's ``(os_id, version_id, build_id)``, the version unknown where it was not read; None with no
        ``os_id``."""
        return (self.os_id, self.version_id or OPERATING_SYSTEM_VERSION_UNKNOWN, "") if self.os_id else None


def read(os_name: Any) -> Reading:
    """The operating system an ``OS`` text names, by :func:`platform_of` and the version rules above."""
    _, os_id = platform_of(os_name)
    if os_id is None or not isinstance(os_name, str):
        return Reading(None, None)
    for pattern, template in _VERSIONS.get(os_id, ()):
        found = pattern.search(os_name)
        if found:
            version = found.expand(template)
            if len(version) <= _VERSION_WIDTH and _OS_RELEASE_VERSION.fullmatch(version):
                return Reading(os_id, version)
            break
    return Reading(os_id, None)
