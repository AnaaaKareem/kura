#!/usr/bin/env python
"""Django command-line entry point for Kura administrative tasks.

Sets DJANGO_SETTINGS_MODULE to config.settings and dispatches CLI arguments to
django.core.management.execute_from_command_line.
"""
import os
import sys


def main():
    """Configure Django settings and execute the requested management command.

    Reads sys.argv and delegates execution to Django's management command
    runner (migrations, tests, collectstatic, and custom kura commands).

    Raises:
        ImportError: If Django is not installed in the active Python environment.
    """
    # Default Django to config.settings when DJANGO_SETTINGS_MODULE is unset.
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Are you sure it's installed and "
            "available on your PYTHONPATH environment variable? Did you "
            "forget to activate a virtual environment?"
        ) from exc
    execute_from_command_line(sys.argv)


if __name__ == '__main__':
    main()
