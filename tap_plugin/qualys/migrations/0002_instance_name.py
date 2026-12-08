# The subscription is keyed on its envelope's instance_name alone (owner rulings IR1, IR2; req-qualys-connection).
# The API host becomes where it was last reached, beside the gateway host and the account Qualys last reported.
# Rows written before this release carry the old [api_host, label] key in every type: reload them, do not rekey
# (README, "Upgrading to v0.19.0"). The one-column key needs no separate index: instance_name is indexed itself.
# Depends only on this plugin's own baseline, so it applies on any core the
# manifest admits (requires_tap >= 0.7.1).

from django.db import migrations, models

_NAME_HELP = "The subscription's name, from its envelope's instance_name; the whole of its identity (IR1)."
_API_HELP = "The platform API root the last run reached it at, canonical (https, lower-cased host, no path); never identity (IR2)."
_GATEWAY_HELP = "The gateway root the last live run's envelope named, canonical; null until a live run records one."
_ACCOUNT_HELP = "The account Qualys last reported, as <source>:<id>; a record only: core refuses a change (ID6). Null when none was confirmed."
_KEY_HELP = "The compact JSON array [instance_name]; the key every other Qualys type carries."


def _fields(model: str) -> list:
    return [
        migrations.RenameField(model_name=model, old_name="subscription_label", new_name="instance_name"),
        migrations.RenameField(model_name=model, old_name="api_host", new_name="last_reached_api_host"),
        migrations.AlterField(model_name=model, name="instance_name", field=models.CharField(db_index=True, help_text=_NAME_HELP, max_length=128)),
        migrations.AlterField(model_name=model, name="last_reached_api_host", field=models.CharField(help_text=_API_HELP, max_length=255)),
        migrations.AddField(
            model_name=model,
            name="last_reached_gateway_host",
            field=models.CharField(blank=True, default=None, help_text=_GATEWAY_HELP, max_length=255, null=True),
        ),
        migrations.AddField(
            model_name=model,
            name="last_account",
            field=models.CharField(blank=True, default=None, help_text=_ACCOUNT_HELP, max_length=255, null=True),
        ),
        migrations.AlterField(model_name=model, name="subscription_key", field=models.CharField(db_index=True, help_text=_KEY_HELP, max_length=512)),
    ]


class Migration(migrations.Migration):

    dependencies = [
        ("qualys", "0001_baseline"),
    ]

    operations = [
        migrations.RemoveIndex(model_name="qualyssubscription", name="nk_qualys_subscription"),
        *_fields("qualyssubscription"),
        *_fields("historicalqualyssubscription"),
    ]
