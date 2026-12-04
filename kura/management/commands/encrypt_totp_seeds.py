"""Management command to migrate confirmed TOTP seeds into Vault Transit.

For every confirmed django-otp TOTPDevice whose User.mfa_secret is empty,
encrypts the seed through kura.views.encrypt_mfa_secret() into User.mfa_secret
and replaces TOTPDevice.key with a random placeholder inside a single database
transaction.
"""

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django_otp.plugins.otp_totp.models import TOTPDevice
from django_otp.util import random_hex

from kura.views import encrypt_mfa_secret


class Command(BaseCommand):
    """Encrypt confirmed TOTPDevice seeds into User.mfa_secret using Vault Transit.

    Skips users who already have User.mfa_secret populated so repeated runs are
    idempotent.
    """

    help = "Encrypts existing authenticator seeds with Vault and removes them from TOTPDevice.key."

    def handle(self, *args, **options):
        """Migrate confirmed plaintext TOTP seeds into Vault-encrypted User.mfa_secret.

        Args:
            *args: Unused positional CLI arguments.
            **options: Parsed CLI options.

        Raises:
            CommandError: If Vault cannot encrypt a seed during migration.
        """
        moved_count = 0

        # Only confirmed authenticators matter: unconfirmed ones get a fresh seed the next time the user opens the MFA setup page.
        devices = TOTPDevice.objects.filter(confirmed=True).select_related("user")
        for device in devices:
            user = device.user

            # Skip users whose seed is already in Vault (safe to run twice).
            if user.mfa_secret:
                continue

            # Encrypt the old seed and swap in a placeholder in one transaction, so a user can never end up with neither (or both) copies saved.
            try:
                with transaction.atomic():
                    user.mfa_secret = encrypt_mfa_secret(device.key)
                    user.save(update_fields=["mfa_secret"])
                    device.key = random_hex(20)
                    device.save(update_fields=["key"])
            except ValidationError as error:
                # Vault is down or sealed.
                # Stop: nothing for this user was changed.
                raise CommandError(
                    f"Vault could not encrypt the seeds. {moved_count} moved before the error."
                ) from error

            moved_count += 1

        # Print only a count: never print seeds or e-mail addresses.
        self.stdout.write(self.style.SUCCESS(f"Moved {moved_count} authenticator seed(s) into Vault."))
