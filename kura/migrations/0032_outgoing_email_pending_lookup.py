"""Django migration 0032: outgoing email pending lookup.

Applies PostgreSQL migration operations (AlterField) for the kura app.
"""
from django.db import migrations, models


class Migration(migrations.Migration):

    """Apply migration operations for 0032_outgoing_email_pending_lookup.py.

    Executes AlterField against PostgreSQL.
    """
    dependencies = [
        ("kura", "0031_receipt_signatures"),
    ]

    operations = [
        migrations.AlterField(
            model_name="outgoingemail",
            name="status",
            field=models.CharField(
                choices=[
                    ("pending", "Pending"),
                    ("pending_lookup", "Pending lookup"),
                    ("sent", "Sent"),
                    ("failed", "Failed"),
                ],
                default="pending",
                max_length=20,
            ),
        ),
    ]
