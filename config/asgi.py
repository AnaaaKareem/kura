"""ASGI entry point for the Kura Django project.

Loads the config.settings module into the process environment and exposes the
ASGI application callable to an ASGI server.
"""

import os

from django.core.asgi import get_asgi_application

# Point Django at config.settings when DJANGO_SETTINGS_MODULE is not already set in the environment.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

# Build the ASGI callable that an ASGI server imports as config.asgi:application.
application = get_asgi_application()
