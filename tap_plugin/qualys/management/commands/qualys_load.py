"""``manage.py qualys_load <archive.tgz> --instance-name <name>`` (req-qualys-file-import).

Loads an export archive from ``tools/qualys-export`` onto the grid as the collector program actor. Prints what
was written, or why nothing was. An archive is accepted or refused whole.
"""

from pathlib import Path
from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser

from tap_auth.actors import COLLECTOR, acting_as, get_builtin_actor
from tap_grid.grift.importer import grift_import
from tap_plugin.qualys.load import LoadRefused, load_archive
from tap_plugin.qualys.models import QualysScanRun
from tap_plugin.qualys.store import GridStore, hold_subscription, legacy_subscriptions, newest_read_time


def _already_loaded(key: str, sha256: str) -> bool:
    return QualysScanRun.objects.filter(subscription_key=key, archive_sha256=sha256).exists()


class Command(BaseCommand):
    help = "Load a Qualys export archive (from tools/qualys-export) onto the grid."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("archive", type=Path, help="The qualys-export-<time>.tgz file.")
        parser.add_argument(
            "--instance-name",
            required=True,
            help="The instance_name of the Qualys subscription the archive came from: the same name its envelope carries, "
            "so a file load and a live run land on one subscription (owner ruling IR1).",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        path: Path = options["archive"]
        if not path.is_file():
            raise CommandError(f"{path} is not a file")
        instance_name = options["instance_name"].strip()
        if not instance_name:
            raise CommandError("--instance-name must not be empty")
        with acting_as(get_builtin_actor(COLLECTOR)):
            legacy = legacy_subscriptions()
            if legacy:
                # Written beside them, this load would mint the subscription again (req-qualys-identity-drift-5).
                raise CommandError(
                    f"refused, nothing written: the grid still holds subscription(s) {', '.join(legacy)} keyed by API host and "
                    "label, as before v0.19.0; reload this plugin's data (README, Upgrading to v0.19.0)"
                )
            try:
                loaded = load_archive(
                    path,
                    instance_name,
                    grid=GridStore(),
                    already_loaded=_already_loaded,
                    newest_read_time=newest_read_time,
                    importer=grift_import,
                    serialize=hold_subscription,
                )
            except LoadRefused as exc:
                raise CommandError(f"refused, nothing written: {exc}") from exc
        counters = ", ".join(f"{k} {v}" for k, v in sorted(loaded.counters.items()))
        self.stdout.write(self.style.SUCCESS(f"loaded run {loaded.run_id} into {loaded.subscription_key}: {counters}"))
        for warning in loaded.warnings:
            self.stdout.write(self.style.WARNING(f"{warning['code']}: {warning.get('detail', '')}"))
