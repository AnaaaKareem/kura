# Stage 1: compile Python wheels from SHA-256-pinned requirements.lock.txt on a digest-pinned Python 3.14 slim base.
FROM python:3.14-slim@sha256:930e1abba7c4e8f96ed93e8012c35d174d7732752731bbd5e8e757d7ec6f3966 AS builder

# Prevent Python from writing .pyc files and buffer output
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

# Install compiler and headers needed for compiling packages (argon2)
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libpq-dev python3-dev && \
    rm -rf /var/lib/apt/lists/*

# Install pinned Python dependencies with SHA-256 hash verification (CFG-04)
COPY requirements.lock.txt /build/
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.lock.txt


# Stage 2: Collect static files (needs the full Django app + settings)
FROM python:3.14-slim@sha256:930e1abba7c4e8f96ed93e8012c35d174d7732752731bbd5e8e757d7ec6f3966 AS static

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Cache-busting arg: bump this value to force re-copy of the application source
# (e.g. after editing test fixtures or source code).
ARG CACHEBUST=0
ENV CACHEBUST=${CACHEBUST}

WORKDIR /app

COPY --from=builder /install /usr/local
COPY . /app

# Collect static files at build time. The key below is random, used only for this
# command and never stored: collectstatic only needs settings to load, and the real
# key arrives at run time from the Docker secret. DEBUG=False keeps the production
# guards (no django-insecure- key, SECRET_KEY must be 50+ characters).
RUN SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')" \
    DEBUG=False VAULT_ENABLED=False \
    python manage.py collectstatic --noinput --clear \
        --ignore=admin --ignore=django_otp --ignore=otp_totp


# Stage 3: final runtime container. python:3.14-slim with apt, bash,
# util-linux, ncurses, perl-base, tar purged to minimize the attack surface.
# Runs as kura (UID 10001) with no entrypoint: gunicorn starts directly,
# migrations run in the separate kura-migrate service.
FROM python:3.14-slim@sha256:930e1abba7c4e8f96ed93e8012c35d174d7732752731bbd5e8e757d7ec6f3966 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Remove unnecessary base utilities from the runtime image to minimize the
# attack surface (util-linux, ncurses-base, perl-base are essential packages
# and require --allow-remove-essential). Only libpq5 and libmagic1 remain as
# shared libraries. apt, bash, and tar are retained because dpkg depends on
# tar for package extraction.
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends libpq5 libmagic1 && \
    apt-get purge -y --allow-remove-essential --auto-remove util-linux ncurses-base perl-base && \
    rm -rf /var/lib/apt/lists/*

# Copy pre-compiled Python packages from the builder stage
COPY --from=builder /install /usr/local

# Remove packaging tools and bundled ensurepip wheels that the read-only runtime
# container never needs at runtime (eliminates setuptools CVE-2025-47273 and
# vendored pip/urllib3/msgpack findings in Trivy).
RUN python -m pip uninstall -y pip setuptools wheel 2>/dev/null || true && \
    rm -rf /usr/local/lib/python3.14/site-packages/pip* \
           /usr/local/lib/python3.14/site-packages/setuptools* \
           /usr/local/lib/python3.14/site-packages/wheel* \
           /usr/local/lib/python3.14/ensurepip \
           /usr/local/bin/pip*

# Copy collected static files from the static stage
COPY --from=static /app/staticfiles /app/staticfiles

# Copy application source code needed at runtime (gunicorn imports config.wsgi)
COPY --from=static /app/kura /app/kura
COPY --from=static /app/config /app/config
COPY --from=static /app/templates /app/templates
COPY --from=static /app/manage.py /app/manage.py
COPY --from=static /app/gunicorn.conf.py /app/gunicorn.conf.py

# Create non-root user and group (kura) for least privilege
RUN groupadd -g 10001 kura && \
    useradd -u 10001 -g kura -s /bin/sh -d /app -m kura

WORKDIR /app

# Switch to unprivileged user
USER kura

# Document listening port
EXPOSE 8000

# Run production WSGI application with Gunicorn (loads mTLS settings from gunicorn.conf.py)
CMD ["gunicorn", "-c", "gunicorn.conf.py", "config.wsgi:application"]

# Stage 4: nginx with the collected static files baked in (served read-only from /app/staticfiles).
FROM nginx:1.31.10-alpine@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae AS nginx
RUN apk update && apk upgrade --no-cache
COPY --from=static /app/staticfiles /app/staticfiles
