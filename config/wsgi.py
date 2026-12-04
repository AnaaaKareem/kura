"""WSGI entry point for the Kura Django project.

Loads the config.settings module into the process environment and exposes the
WSGI application callable to Gunicorn in the web container.
"""

import os

from django.core.wsgi import get_wsgi_application

# Point Django at config.settings when DJANGO_SETTINGS_MODULE is not already set in the environment.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

# Build the WSGI callable that Gunicorn imports as config.wsgi:application.
application = get_wsgi_application()
