"""The observation command: record what one Qualys subscription returns, and settle the ledger (req-qualys-observe).

For whoever first tests the plugin against a real subscription. It reads through the same read-only client as
the collector, so nothing but an allowlisted read, and the one guarded gateway login, can leave, in a fixed order:

1. the probe (one host);
2. one full detection page;
3. the knowledge-base records for that page's QIDs;
4. two comparison reads the ledger needs: one host without ``host_metadata``, and, when the page holds an
   ignored or disabled detection, the same page without ``include_ignored`` and ``include_disabled``;
5. the two output DTDs, first with no credential, then with one if that was refused;
6. the gateway login (req-qualys-account-token): one POST to the envelope's gateway host, whose token is decoded
   for its claim names and dropped. It is the one exchange not saved: its body is a live token.

Every response is saved as one file under a private directory (owner-only, outside any repository): a JSON
header line with the URL, status, response headers minus ``Set-Cookie`` and the names of the request headers,
then a blank line, then the body exactly as received. Nothing is written to the grid.

The report prints statuses, counts and element names, and each ledger entry as settled, contradicted or not
reached. It never prints a body, a credential, a host name, an address or an account id, and every piece of
text that came from Qualys is stripped of control characters and bounded first.

    python -m tap_plugin.qualys.observe --list
    python -m tap_plugin.qualys.observe --key <key> [--dry-run] [--out DIR]
"""

import argparse
import functools
import json
import os
import re
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import parse_qs, urlsplit
from xml.etree.ElementTree import Element

import defusedxml.ElementTree as SafeET
import jsonschema
from defusedxml import DefusedXmlException
from requests.adapters import HTTPAdapter
from tap import secrets_root
from tap_cares.collectors.timeout import CeilingExceeded, run_with_ceiling

from tap_plugin.qualys import live
from tap_plugin.qualys.client import (
    DETECTION_DTD_PATH,
    DETECTION_PATH,
    GATEWAY_AUTH_PATH,
    KNOWLEDGEBASE_DTD_PATH,
    KNOWLEDGEBASE_PATH,
    THROTTLE_CODES,
    Exchange,
    ReadFailed,
    ReadOnlyClient,
    Response,
    TokenClaims,
    TransportRefused,
    _return_code,
    gateway_token_claims,
)
from tap_plugin.qualys.credential import SCOPE, Credential, discover
from tap_plugin.qualys.parse import DetectionPage, KnowledgeBasePage, PageRefused, parse_detection_page, parse_knowledgebase_page
from tap_plugin.qualys.parsers import package_table

LEDGER_PATH = Path(__file__).resolve().parent / "observe_assumptions.json"
LEDGER_SCHEMA_PATH = Path(__file__).resolve().parent / "observe_assumptions.schema.json"
#: Where recordings go unless ``--out`` names another private directory.
DEFAULT_BASE = Path.home() / ".local" / "state" / "qualys-observe"
#: Knowledge-base requests at most; the command samples, it does not collect.
MAX_KB_REQUESTS = 10
_TEXT_LIMIT = 80
_LIST_LIMIT = 6
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]*")
_IDENTITY = re.compile(r"SUBSCRIPTION|CUSTOMER", re.I)

SETTLED = "settled"
CONTRADICTED = "contradicted"
NOT_REACHED = "not reached"


class ObserveError(Exception):
    """The command cannot run as asked; the message carries no value from a credential or a response."""


def ledger() -> list[dict[str, str]]:
    """The ledger's entries, validated against its schema."""
    data = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(data, json.loads(LEDGER_SCHEMA_PATH.read_text(encoding="utf-8")))
    return list(data["entries"])


def safe(text: Any, limit: int = _TEXT_LIMIT) -> str:
    """Text from Qualys made printable: control and format characters dropped, whitespace collapsed, bounded."""
    cleaned = "".join(" " if ch.isspace() else ch for ch in str(text) if unicodedata.category(ch)[0] != "C" or ch.isspace())
    cleaned = " ".join(cleaned.split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _names(values: Any) -> str:
    items = sorted({safe(v, _TEXT_LIMIT) for v in values})
    shown = ", ".join(items[:_LIST_LIMIT])
    return shown + (f" and {len(items) - _LIST_LIMIT} more" if len(items) > _LIST_LIMIT else "")


# ---------------------------------------------------------------------------------------------------------------
# Recording.


def _inside_repository(path: Path) -> bool:
    return any((p / ".git").exists() for p in (path, *path.parents))


#: A directory is opened, never followed: a link or a non-directory where one is expected fails the open.
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)


@dataclass
class RunDirectory:
    """One observation's directory: its path, for the report, and a handle on it, which every write goes through."""

    path: Path
    fd: int

    def close(self) -> None:
        os.close(self.fd)


def _checked(fd: int, *, own: bool) -> None:
    info = os.fstat(fd)
    if info.st_mode & 0o022:
        raise ObserveError("a recording directory is writable by others; recordings are written only where checked")
    if own and info.st_uid != os.getuid():
        raise ObserveError("the key directory belongs to another user; recordings are written only where checked")


def _open_child(parent: int, name: str, *, create: bool) -> int:
    """``name`` below the held ``parent``, created owner-only if absent, opened without following a link."""
    created = False
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            pass
    try:
        fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
    except OSError:  # ELOOP for a link, ENOTDIR for anything else
        raise ObserveError("a recording directory is a symbolic link; recordings are written only where checked") from None
    try:
        if created:  # an existing directory keeps its mode; the run directory below is what is owner-only
            os.fchmod(fd, 0o700)
        _checked(fd, own=True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def private_directory(base: Path, key: str, now: datetime) -> RunDirectory:
    """A fresh owner-only directory for one observation, refused inside any repository (req-qualys-observe-2).

    Each level is opened relative to the one above it and held, and the run directory's handle is what the recorder
    writes through, so renaming or replacing any directory on the path after its check cannot redirect a recording.
    """
    if not _KEY.fullmatch(key):
        raise ObserveError("the envelope key is not a plain name")
    base = base.expanduser().resolve()
    if _inside_repository(base):
        raise ObserveError("the recording directory is inside a repository; recordings are never committed")
    created = not base.exists()
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        base_fd = os.open(base, _DIRECTORY_FLAGS)
    except OSError:
        raise ObserveError("a recording directory is a symbolic link; recordings are written only where checked") from None
    try:
        if created:
            os.fchmod(base_fd, 0o700)
        _checked(base_fd, own=False)
        key_fd = _open_child(base_fd, key, create=True)
    finally:
        os.close(base_fd)
    try:
        # Two observations of one key in the same second get distinct directories, never a shared one.
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        for name in (stamp, *(f"{stamp}-{n}" for n in range(2, 10))):
            try:
                os.mkdir(name, 0o700, dir_fd=key_fd)
                break
            except FileExistsError:
                continue
        else:
            raise ObserveError("ten observations of this key started in the same second; try again")
        run = _open_child(key_fd, name, create=False)
    finally:
        os.close(key_fd)
    os.fchmod(run, 0o700)
    return RunDirectory(base / key / name, run)


class Recorder:
    """The client's observer: writes every response to its own owner-only file, and keeps it for the checks."""

    def __init__(self, directory: RunDirectory) -> None:
        self.directory = directory
        self.exchanges: list[tuple[str, Exchange]] = []
        self.step = "unlabelled"

    def __call__(self, exchange: Exchange) -> None:
        self.exchanges.append((self.step, exchange))
        header = {
            "step": self.step,
            "url": exchange.url,
            "status": exchange.status,
            "response_headers": exchange.response_headers,
            "request_header_names": exchange.request_header_names,
            "body_not_read": exchange.body_not_read,
        }
        name = f"{len(self.exchanges):02d}-{self.step}.rec"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(name, flags, 0o600, dir_fd=self.directory.fd)
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(header, sort_keys=True).encode("utf-8") + b"\n\n" + exchange.body)


# ---------------------------------------------------------------------------------------------------------------
# The reads.


@dataclass
class Step:
    name: str
    outcome: str
    note: str = ""


@dataclass
class Observation:
    """What the reads returned, parsed, beside the recorder's raw responses."""

    steps: list[Step] = field(default_factory=list)
    probe: DetectionPage | None = None
    page: DetectionPage | None = None
    kb_pages: list[KnowledgeBasePage] = field(default_factory=list)
    kb_asked: int = 0
    no_metadata: DetectionPage | None = None
    without_flags: DetectionPage | None = None
    flagged: set[tuple[str, str]] = field(default_factory=set)
    dtd_anonymous: dict[str, int | None] = field(default_factory=dict)
    dtd_served: dict[str, bool] = field(default_factory=dict)
    #: The gateway token's claims (names and customerUuid only); None when the login was not made or failed.
    token: TokenClaims | None = None
    #: Per scope filter sent (by its Qualys parameter), the detection page read with that one filter left out.
    without_filter: dict[str, DetectionPage | None] = field(default_factory=dict)


Get = Callable[[str, str], Response]


def _ceiling(name: str, attempt: Callable[[], Any]) -> Any:
    return run_with_ceiling(attempt, live.READ_CEILING_SECONDS, name=name)


def _bounded(client: ReadOnlyClient, recorder: Recorder) -> Get:
    def get(url: str, step: str) -> Response:
        recorder.step = step
        try:
            return client.get(url, bound=functools.partial(_ceiling, f"qualys-observe-{step}"))
        except CeilingExceeded as exc:
            raise TimeoutError(f"{step} did not finish within its ceiling") from exc

    return get


def _failure(exc: Exception) -> str:
    if isinstance(exc, ReadFailed) and exc.status is not None:
        return f"HTTP {exc.status}"
    return f"not read: {type(exc).__name__}"


def _read_detection(obs: Observation, get: Get, url: str, step: str) -> DetectionPage | None:
    try:
        page = parse_detection_page(get(url, step).body)
    except (ReadFailed, TransportRefused, TimeoutError, PageRefused) as exc:
        obs.steps.append(Step(step, _failure(exc)))
        return None
    detections = sum(len(h["detections"]) for h in page.hosts)
    obs.steps.append(Step(step, "HTTP 200", f"{len(page.hosts)} host(s), {detections} detection(s), next page: {'yes' if page.next_url else 'no'}"))
    return page


def _flagged(page: DetectionPage) -> set[tuple[str, str]]:
    return {
        (str(h["host_id"]), str(d["unique_vuln_id"] or d["qid"]))
        for h in page.hosts
        for d in h["detections"]
        if d.get("is_ignored") == "1" or d.get("is_disabled") == "1"
    }


def plan(credential: Credential, standing_scope: dict[str, Any] | None = None) -> list[str]:
    """The reads in order, as operation paths and parameter names; printed by ``--dry-run``, never a host."""
    scope = ", ".join(sorted(standing_scope or {})) or "none"
    filters = ", ".join(name for key, name in _SCOPE_FILTERS.items() if key in (standing_scope or {}))
    return [
        f"probe: GET {DETECTION_PATH} with every detection-read parameter, truncation_limit=1, standing scope: {scope}",
        f"detections: GET {DETECTION_PATH}, one page of up to {live.TRUNCATION_LIMIT} hosts, same parameters",
        f"knowledge base: GET {KNOWLEDGEBASE_PATH} for that page's QIDs, {live.KB_CHUNK} per request, at most {MAX_KB_REQUESTS} requests",
        f"no-metadata: GET {DETECTION_PATH}, one host, without host_metadata",
        f"without-flags: GET {DETECTION_PATH}, the same page without include_ignored and include_disabled (only when the page holds one)",
        *([f"without-filter: GET {DETECTION_PATH}, the same page without each scope filter given, one read per filter: {filters}"] if filters else []),
        f"DTDs: GET {DETECTION_DTD_PATH} and {KNOWLEDGEBASE_DTD_PATH}, with no credential, then with one if refused",
        f"gateway login: POST {GATEWAY_AUTH_PATH} on the envelope's gateway host, once; the token's claim names are kept, the token is not",
    ]


def run_reads(
    credential: Credential,
    client: ReadOnlyClient,
    anonymous: ReadOnlyClient,
    recorder: Recorder,
    standing_scope: dict[str, Any] | None = None,
    gateway_login: Callable[[], TokenClaims] | None = None,
) -> Observation:
    """Every read, in the documented order. A failed read is a step outcome, never an exception.

    The standing scope is the command's own (``--asset-group-ids`` / ``--tag-ids``): an envelope holds only the
    login, and a run configuration's scope is a grid setting a host tool does not read.
    """
    obs = Observation()
    get = _bounded(client, recorder)
    root, scope = client.root, dict(standing_scope or {})

    obs.probe = _read_detection(obs, get, live.detection_url(root, scope, None, limit=1), "probe")
    if obs.probe is not None:
        obs.page = _read_detection(obs, get, live.detection_url(root, scope, None), "detections")
    else:
        obs.steps.append(Step("detections", "skipped", "the probe failed"))

    if obs.page is not None:
        qids = sorted({d["qid"] for h in obs.page.hosts for d in h["detections"] if isinstance(d.get("qid"), str) and d["qid"].isdigit()}, key=int)
        chunks = [qids[i : i + live.KB_CHUNK] for i in range(0, len(qids), live.KB_CHUNK)][:MAX_KB_REQUESTS]
        obs.kb_asked = sum(len(c) for c in chunks)
        for number, chunk in enumerate(chunks, 1):
            step = f"knowledgebase-{number}"
            try:
                kb = parse_knowledgebase_page(get(live.knowledgebase_url(root, chunk), step).body)
            except (ReadFailed, TransportRefused, TimeoutError, PageRefused) as exc:
                obs.steps.append(Step(step, _failure(exc)))
                continue
            obs.kb_pages.append(kb)
            obs.steps.append(Step(step, "HTTP 200", f"{len(kb.vulns)} of {len(chunk)} QID(s) returned"))

    # Each scope filter sent, left out of the same page read again, so the ledger can see what it removed.
    if obs.page is not None:
        for key, name in _SCOPE_FILTERS.items():
            if key in scope:
                url = live.detection_url(root, {k: v for k, v in scope.items() if k != key}, None)
                obs.without_filter[name] = _read_detection(obs, get, url, f"without-{name}")

    # The same host as the probe, pinned by its id, so the comparison is never between two hosts.
    probe_host = str(obs.probe.hosts[0]["host_id"]) if obs.probe is not None and obs.probe.hosts else ""
    if probe_host.isdigit():
        url = live.detection_url(root, scope, None, limit=1, id_min=probe_host, omit=frozenset({"host_metadata"}))
        obs.no_metadata = _read_detection(obs, get, url, "no-metadata")
    if obs.page is not None and obs.page.hosts and (flagged := _flagged(obs.page)):
        obs.flagged = flagged
        first = str(obs.page.hosts[0]["host_id"])
        if first.isdigit():
            url = live.detection_url(root, scope, None, id_min=first, omit=frozenset({"include_ignored", "include_disabled"}))
            obs.without_flags = _read_detection(obs, get, url, "without-flags")

    anonymous_get = _bounded(anonymous, recorder)
    for name, path in (("detection", DETECTION_DTD_PATH), ("knowledgebase", KNOWLEDGEBASE_DTD_PATH)):
        for who, getter in (("anonymous", anonymous_get), ("authenticated", get)):
            step = f"dtd-{name}-{who}"
            try:
                body = getter(f"{root}{path}", step).body
            except (ReadFailed, TransportRefused, TimeoutError) as exc:
                obs.steps.append(Step(step, _failure(exc)))
                if who == "anonymous":
                    obs.dtd_anonymous[name] = exc.status if isinstance(exc, ReadFailed) else None
                    # Only a refusal is answered with the credential; any other failure leaves the DTD unread.
                    if not (isinstance(exc, ReadFailed) and exc.status in (401, 403)):
                        break
                continue
            served = b"<!ELEMENT" in body[:1 << 20]
            obs.steps.append(Step(step, "HTTP 200", f"{len(body)} bytes, {'a DTD' if served else 'not a DTD'}"))
            if who == "anonymous":
                obs.dtd_anonymous[name] = 200
            obs.dtd_served[name] = obs.dtd_served.get(name, False) or served
            break  # a 200 ends this DTD's reads, a DTD or not: the credential follows only a 401 or 403

    if gateway_login is None:
        obs.steps.append(Step("gateway-login", "skipped", "no gateway login was given"))
        return obs
    try:
        obs.token = _ceiling("qualys-observe-gateway-login", gateway_login)
    except (ReadFailed, TransportRefused, CeilingExceeded) as exc:
        # The transport's messages name a status or an error type, never a value.
        obs.steps.append(Step("gateway-login", _failure(exc), safe(str(exc))))
        return obs
    obs.steps.append(Step("gateway-login", "a token", f"{len(obs.token.names) + obs.token.withheld} claim(s)"))
    return obs


# ---------------------------------------------------------------------------------------------------------------
# The ledger checks. Each returns (outcome, detail); a detail holds counts and element names, never a value.

Check = Callable[[Observation, Recorder], tuple[str, str]]


def _xml_roots(recorder: Recorder, paths: tuple[str, ...] = (DETECTION_PATH, KNOWLEDGEBASE_PATH)) -> list[Element]:
    roots = []
    for _, ex in recorder.exchanges:
        if ex.status == 200 and urlsplit(ex.url).path in paths:
            try:
                roots.append(SafeET.fromstring(ex.body))
            except (DefusedXmlException, SafeET.ParseError):
                continue
    return roots


def _detection_pages(obs: Observation) -> list[DetectionPage]:
    return [p for p in (obs.probe, obs.page, obs.no_metadata, obs.without_flags) if p is not None]


def check_subscription_identity(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    # The ledger names both kinds of response as the evidence, so one kind alone settles nothing.
    for path, kind in ((DETECTION_PATH, "detection"), (KNOWLEDGEBASE_PATH, "knowledge-base")):
        if not _xml_roots(recorder, (path,)):
            return NOT_REACHED, f"no {kind} response was read"
    roots = _xml_roots(recorder)
    named = {el.tag for root in roots for el in root.iter() if _IDENTITY.search(el.tag)}
    if named:
        return CONTRADICTED, f"element(s) {_names(named)} in the responses"
    return SETTLED, f"no element names a subscription or customer, across {len(roots)} response(s)"


def check_ec2_account_attribute(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    names = {n for p in _detection_pages(obs) for h in p.hosts if h.get("ec2_metadata") for n in h["ec2_metadata"]}
    if not names:
        return NOT_REACHED, "no host carried METADATA/EC2"
    account = {n for n in names if "account" in n.lower()}
    if account:
        return SETTLED, f"attribute name(s) {_names(account)}"
    return CONTRADICTED, f"{len(names)} attribute name(s), none naming an account"


def check_cloud_resource_id_without_metadata(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    if not (obs.probe and obs.probe.hosts and obs.no_metadata and obs.no_metadata.hosts):
        return NOT_REACHED, "the probe or the no-metadata read returned no host"
    if obs.probe.hosts[0].get("host_id") != obs.no_metadata.hosts[0].get("host_id"):
        return NOT_REACHED, "the no-metadata read returned a different host from the probe"
    with_meta = obs.probe.hosts[0].get("cloud_resource_id") is not None
    without = obs.no_metadata.hosts[0].get("cloud_resource_id") is not None
    if without:
        return CONTRADICTED, "CLOUD_RESOURCE_ID was returned without host_metadata"
    if with_meta:
        return SETTLED, "CLOUD_RESOURCE_ID was returned with host_metadata and not without it"
    return NOT_REACHED, "the first host carries no CLOUD_RESOURCE_ID either way"


def check_ignored_disabled_default(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    if not obs.flagged:
        return NOT_REACHED, "the detection page holds no ignored or disabled detection"
    if obs.without_flags is None:
        return NOT_REACHED, "the read without the two parameters was not made or failed"
    seen_hosts = {str(h["host_id"]) for h in obs.without_flags.hosts}
    comparable = {f for f in obs.flagged if f[0] in seen_hosts}
    if not comparable:
        return NOT_REACHED, f"none of the {len(obs.flagged)} flagged detection(s) is on a host the second read returned"
    returned = _present(obs.without_flags) & comparable
    if returned:
        return CONTRADICTED, f"{len(returned)} of {len(comparable)} ignored or disabled detection(s) still returned"
    return SETTLED, f"{len(comparable)} ignored or disabled detection(s) left out"


def _present(page: DetectionPage) -> set[tuple[str, str]]:
    return {(str(h["host_id"]), str(d["unique_vuln_id"] or d["qid"])) for h in page.hosts for d in h["detections"]}


def check_unique_vuln_id_collision(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    qids: dict[str, set[str]] = {}
    for page in _detection_pages(obs):
        for host in page.hosts:
            for d in host["detections"]:
                if d.get("unique_vuln_id"):
                    qids.setdefault(d["unique_vuln_id"], set()).add(str(d.get("qid")))
    if not qids:
        return NOT_REACHED, "no detection carried a UNIQUE_VULN_ID"
    colliding = sum(1 for v in qids.values() if len(v) > 1)
    if colliding:
        return CONTRADICTED, f"{colliding} id(s) seen under two or more QIDs"
    return SETTLED, f"{len(qids)} id(s), each under one QID"


def check_kb_409_meaning(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    codes = [_return_code(ex.body) for _, ex in recorder.exchanges if ex.status == 409 and urlsplit(ex.url).path == KNOWLEDGEBASE_PATH]
    other = sorted({c for c in codes if c not in THROTTLE_CODES}, key=lambda c: c or "")
    if other:
        return SETTLED, f"knowledge-base 409 with code(s) {', '.join(c or 'none' for c in other)}"
    if codes:
        return NOT_REACHED, "only throttling 409s from the knowledge base"
    return NOT_REACHED, "no knowledge-base 409"


def check_concurrency_header_spelling(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    api = [ex for _, ex in recorder.exchanges if urlsplit(ex.url).path in (DETECTION_PATH, KNOWLEDGEBASE_PATH)]
    if not api:
        return NOT_REACHED, "no detection or knowledge-base response"
    names = {k.lower() for ex in api for k in ex.response_headers}
    spellings = [s for s, prefix in (("X-Concurrency-Limit-*", "x-concurrency-limit-"), ("X-ConcurrencyLimit-*", "x-concurrencylimit-")) if any(n.startswith(prefix) for n in names)]
    if spellings:
        return SETTLED, " and ".join(spellings)
    return CONTRADICTED, f"neither spelling on {len(api)} response(s)"


#: The scope filters whose effect on this API version only the v2.0 text documents (req-qualys-scope-filters):
#: the standing-scope key -> the Qualys parameter it is sent as.
_SCOPE_FILTERS = {"max_days_since_last_vm_scan": "max_days_since_last_vm_scan", "exclude_tag_ids": "tag_set_exclude"}


def _host_ids(page: DetectionPage) -> set[int]:
    return {int(h["host_id"]) for h in page.hosts if str(h.get("host_id") or "").isdigit()}


def _filter_outcome(obs: Observation, name: str, statuses: list[int]) -> tuple[str, str]:
    # A 400 is Qualys refusing the request's parameters; any other failure says nothing about them.
    if 400 in statuses:
        return CONTRADICTED, f"{name}: HTTP 400"
    filtered, unfiltered = obs.page, obs.without_filter.get(name)
    if filtered is None or unfiltered is None:
        return NOT_REACHED, f"{name}: the read with it or the read without it did not complete"
    # An HTTP 200 alone would also be what an endpoint ignoring the parameter returns, so the filter is shown to
    # apply only by a host it leaves out: compared over the host-id range both pages cover.
    with_ids, without_ids = _host_ids(filtered), _host_ids(unfiltered)
    if not without_ids:
        return NOT_REACHED, f"{name}: the read without it returned no host"
    bound = min(max(with_ids, default=max(without_ids)), max(without_ids))
    left_out = {i for i in without_ids - with_ids if i <= bound}
    added = {i for i in with_ids - without_ids if i <= bound}
    if added:
        return CONTRADICTED, f"{name}: {len(added)} host(s) returned with it and not without it"
    if left_out:
        return SETTLED, f"{name}: {len(left_out)} host(s) left out"
    return NOT_REACHED, f"{name}: accepted, but it left no host out, so it is not shown to apply"


def check_scope_filters_accepted(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    sent: dict[str, list[int]] = {}
    for _, ex in recorder.exchanges:
        if urlsplit(ex.url).path == DETECTION_PATH:
            asked = parse_qs(urlsplit(ex.url).query)
            for name in _SCOPE_FILTERS.values():
                if name in asked:
                    sent.setdefault(name, []).append(ex.status)
    if not sent:
        return NOT_REACHED, "no detection read carried a scope filter (give --max-days-since-last-vm-scan or --exclude-tag-ids)"
    outcomes = [_filter_outcome(obs, name, statuses) for name, statuses in sorted(sent.items())]
    detail = "; ".join(d for _, d in outcomes) + "".join(f"; {n}: not sent" for n in sorted(_SCOPE_FILTERS.values()) if n not in sent)
    states = {o for o, _ in outcomes}
    return (CONTRADICTED if CONTRADICTED in states else SETTLED if states == {SETTLED} else NOT_REACHED), detail


def check_dtd_unauthenticated(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    if not obs.dtd_anonymous:
        return NOT_REACHED, "no DTD was asked for"
    served = [n for n, status in obs.dtd_anonymous.items() if status == 200 and _anonymous_dtd(recorder, n)]
    refused = [n for n, status in obs.dtd_anonymous.items() if status in (401, 403)]
    # qualysapi.qualys.com served both on 2026-11-21; a refusal on this subscription's platform says it differs.
    if refused:
        return CONTRADICTED, f"refused without a credential: {', '.join(sorted(refused))}"
    if served and len(served) == len(obs.dtd_anonymous):
        return SETTLED, "both served without a credential"
    statuses = ", ".join(f"{n} {'HTTP ' + str(s) if s else 'not read'}" for n, s in sorted(obs.dtd_anonymous.items()))
    return NOT_REACHED, f"anonymous reads: {statuses}"


def _anonymous_dtd(recorder: Recorder, name: str) -> bool:
    return any(step == f"dtd-{name}-anonymous" and ex.status == 200 and b"<!ELEMENT" in ex.body[:1 << 20] for step, ex in recorder.exchanges)


def check_eos_warning_shape(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    pages: list[Any] = [*_detection_pages(obs), *obs.kb_pages]
    warnings = [p.warning for p in pages if p.warning and not p.warning.get("url")]
    eos = [w for w in warnings if live._EOS_TEXT.search(w.get("text") or "")]
    headers = any(k.lower() in ("deprecation", "sunset") for _, ex in recorder.exchanges for k in ex.response_headers)
    codes = _names(re.sub(r"\D", "", w.get("code") or "") or "none" for w in (eos or warnings))
    if eos:
        return SETTLED, f"{len(eos)} end-of-support WARNING(s), code(s) {codes}"
    if headers:
        return CONTRADICTED, "a Deprecation or Sunset header with no end-of-support WARNING"
    if warnings:
        return NOT_REACHED, f"{len(warnings)} other WARNING(s), code(s) {codes}"
    return NOT_REACHED, "no WARNING other than next-page links"


def _table_form(results: str) -> str | None:
    """The header form of a package-like table, "unread" when the parser would not read it, None when not one."""
    lines = results.replace("\r\n", "\n").split("\n")
    marked = bool(lines) and lines[0].strip().lower().startswith("#table")
    header = lines[1] if marked and len(lines) > 1 else lines[0]
    cells = [c.strip().lower() for c in header.split("\t")]
    if not (any("package" in c for c in cells) and any("version" in c for c in cells)):
        return None
    if not package_table.matches(results):
        return "unread"
    return ("#table + " if marked else "") + ("underscored" if "_" in header else "plain")


def check_package_table_variants(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    forms: Counter[str] = Counter()
    unread_headers: set[str] = set()
    for page in _detection_pages(obs):
        for host in page.hosts:
            for d in host["detections"]:
                if isinstance(d.get("results"), str) and (form := _table_form(d["results"])):
                    forms[form] += 1
                    if form == "unread":
                        unread_headers.add(d["results"].replace("\r\n", "\n").split("\n")[0])
    if not forms:
        return NOT_REACHED, "no package-like table in any result text"
    summary = ", ".join(f"{form} ×{n}" for form, n in sorted(forms.items()))
    if forms["unread"]:
        return CONTRADICTED, f"{summary}; a header the parser does not read: {_names(unread_headers)}"
    return SETTLED, summary


def check_cloud_provider_tags_shape(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    paths: set[str] = set()
    found = 0
    for root in _xml_roots(recorder):
        for tags in root.iter("CLOUD_PROVIDER_TAGS"):
            found += 1
            paths.update(_paths(tags, "CLOUD_PROVIDER_TAGS"))
    if not found:
        return NOT_REACHED, "no CLOUD_PROVIDER_TAGS in any response"
    return SETTLED, f"{found} element(s); path(s) {_names(paths) if paths else '(empty)'}"


def _paths(node: Element, prefix: str) -> set[str]:
    out = set()
    for child in node:
        path = f"{prefix}/{child.tag}"
        out.add(path)
        out.update(_paths(child, path))
    return out


def check_gateway_token_identity(obs: Observation, recorder: Recorder) -> tuple[str, str]:
    if obs.token is None:
        return NOT_REACHED, "the gateway login gave no token"
    if obs.token.customer_uuid is not None:
        return SETTLED, f"customerUuid present; claim name(s) {_claim_names(obs.token)}"
    return CONTRADICTED, f"no customerUuid of the expected shape; claim name(s) {_claim_names(obs.token)}"


def _claim_names(token: TokenClaims) -> str:
    shown = _names(token.names) if token.names else "(none)"
    return shown + (f"; {token.withheld} of another shape withheld" if token.withheld else "")


CHECKS: dict[str, Check] = {
    "subscription-identity": check_subscription_identity,
    "ec2-account-attribute": check_ec2_account_attribute,
    "cloud-resource-id-without-metadata": check_cloud_resource_id_without_metadata,
    "ignored-disabled-default": check_ignored_disabled_default,
    "unique-vuln-id-collision": check_unique_vuln_id_collision,
    "kb-409-meaning": check_kb_409_meaning,
    "concurrency-header-spelling": check_concurrency_header_spelling,
    "dtd-unauthenticated": check_dtd_unauthenticated,
    "eos-warning-shape": check_eos_warning_shape,
    "package-table-variants": check_package_table_variants,
    "cloud-provider-tags-shape": check_cloud_provider_tags_shape,
    "gateway-token-identity": check_gateway_token_identity,
    "scope-filters-accepted": check_scope_filters_accepted,
}


def settle(obs: Observation, recorder: Recorder) -> list[tuple[str, str, str]]:
    """Every ledger entry with its outcome (req-qualys-observe-4). A check that fails is reported, not raised."""
    results = []
    for entry in ledger():
        try:
            outcome, detail = CHECKS[entry["id"]](obs, recorder)
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others' outcomes
            outcome, detail = NOT_REACHED, f"the check failed ({type(exc).__name__})"
        results.append((entry["id"], outcome, detail))
    return results


# ---------------------------------------------------------------------------------------------------------------
# The command.


def report(credential: Credential, directory: Path, obs: Observation, recorder: Recorder, out: TextIO) -> None:
    statuses = Counter(ex.status for _, ex in recorder.exchanges)
    print(f"qualys observe · {credential.qualified}", file=out)
    print(f"recordings: {directory} ({len(recorder.exchanges)} file(s), owner-only; never commit them)", file=out)
    print(f"responses: {len(recorder.exchanges)} ({', '.join(f'HTTP {s} ×{n}' for s, n in sorted(statuses.items())) or 'none'})", file=out)
    print("", file=out)
    print("reads:", file=out)
    for step in obs.steps:
        print(f"  {step.name:<30} {step.outcome:<18} {step.note}".rstrip(), file=out)
    print("", file=out)
    print("ledger:", file=out)
    for entry_id, outcome, detail in settle(obs, recorder):
        print(f"  {entry_id:<36} {outcome:<13} {safe(detail, 160)}", file=out)


def _ids(text: str) -> list[int]:
    """A comma-separated list of positive ids, for argparse."""
    try:
        ids = sorted({int(part) for part in text.split(",") if part.strip()})
    except ValueError:
        raise argparse.ArgumentTypeError("ids must be positive integers, comma-separated") from None
    if not ids or ids[0] < 1:
        raise argparse.ArgumentTypeError("ids must be positive integers, comma-separated")
    return ids


def _days(text: str) -> int:
    """A whole number of days, at least one, for argparse."""
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("days must be a whole number, at least 1")
    return int(text)


def main(argv: list[str] | None = None, *, out: TextIO = sys.stdout, adapter: HTTPAdapter | None = None, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tap_plugin.qualys.observe", description="Record what one Qualys subscription returns (read-only).")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--list", action="store_true", help="list the envelopes in scope qualys; sends nothing")
    which.add_argument("--key", help="the envelope key of the subscription to observe")
    parser.add_argument("--dry-run", action="store_true", help="print the reads in order; sends nothing")
    parser.add_argument("--out", type=Path, default=DEFAULT_BASE, help="private directory for recordings (outside any repository)")
    parser.add_argument("--secrets-root", type=Path, default=None, help="the secrets root; defaults as for any host tool")
    # The scope is declared every time: an envelope no longer carries one, and reading unscoped because no flag was
    # given would record everything the Reader user sees.
    narrow = parser.add_mutually_exclusive_group()
    narrow.add_argument("--asset-group-ids", type=_ids, default=None, help="comma-separated asset group ids to scope the reads to")
    narrow.add_argument("--tag-ids", type=_ids, default=None, help="comma-separated tag ids to scope the reads to")
    narrow.add_argument("--unscoped", action="store_true", help="read everything the Reader user sees, with no asset-group or tag filter")
    parser.add_argument("--exclude-tag-ids", type=_ids, default=None, help="comma-separated tag ids whose hosts are left out; needs --tag-ids")
    parser.add_argument("--max-days-since-last-vm-scan", type=_days, default=None, help="read only hosts scanned and processed in the past this many days")
    args = parser.parse_args(argv)
    if args.key and not (args.asset_group_ids or args.tag_ids or args.unscoped):
        parser.error("--key needs its scope declared: --asset-group-ids, --tag-ids or --unscoped")
    if args.exclude_tag_ids and not args.tag_ids:
        parser.error("--exclude-tag-ids needs --tag-ids: Qualys excludes a tag only alongside an include tag")
    if args.exclude_tag_ids and set(args.exclude_tag_ids) & set(args.tag_ids):
        parser.error("--exclude-tag-ids names a tag that --tag-ids also includes")
    standing_scope: dict[str, Any] = {"asset_group_ids": args.asset_group_ids} if args.asset_group_ids else {"tag_ids": args.tag_ids} if args.tag_ids else {}
    if args.exclude_tag_ids:
        standing_scope["exclude_tag_ids"] = args.exclude_tag_ids
    if args.max_days_since_last_vm_scan is not None:
        standing_scope["max_days_since_last_vm_scan"] = args.max_days_since_last_vm_scan

    usable, refused = discover(secrets_root.for_host_tool(args.secrets_root))
    if args.list:
        for credential in usable:
            print(f"{credential.qualified}  usable", file=out)
        for error in refused:
            print(f"{error.qualified}  refused: {error.reason}", file=out)
        if not usable and not refused:
            print(f"no envelope in scope {SCOPE}", file=out)
        return 0

    wanted = f"{SCOPE}:{args.key}"
    match = [c for c in usable if c.qualified == wanted]
    if not match:
        reasons = [e.reason for e in refused if e.qualified == wanted]
        print(f"{wanted}: {'refused: ' + reasons[0] if reasons else 'no usable envelope with that key'}", file=out)
        return 2
    credential = match[0]

    if args.dry_run:
        print(f"qualys observe · {credential.qualified} · dry run, nothing sent", file=out)
        for number, line in enumerate(plan(credential, standing_scope), 1):
            print(f"  {number}. {line}", file=out)
        return 0

    try:
        directory = private_directory(args.out, args.key, now or datetime.now(UTC))
    except ObserveError as exc:
        print(f"{wanted}: {exc}", file=out)
        return 2
    recorder = Recorder(directory)
    try:
        username, password = credential.basic
        # No transient retries: the command records what Qualys answered, and a retry would hide the first answer.
        client = ReadOnlyClient(credential.api_host, username, password, ca_bundle=credential.ca_bundle, adapter=adapter, observer=recorder, retry_transient=False)
        anonymous = ReadOnlyClient.anonymous(credential.api_host, ca_bundle=credential.ca_bundle, adapter=adapter, observer=recorder, retry_transient=False)
        gateway_login = functools.partial(gateway_token_claims, credential.gateway_host, username, password, ca_bundle=credential.ca_bundle, adapter=adapter)
        obs = run_reads(credential, client, anonymous, recorder, standing_scope, gateway_login)
    finally:
        directory.close()
    report(credential, directory.path, obs, recorder, out)
    return 0 if obs.probe is not None else 1


if __name__ == "__main__":
    sys.exit(main())
