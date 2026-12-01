#!/usr/bin/env bash
# Seeded backup and restore drill with per-table row counts and MD5 checksums.
# Uses a throwaway PostgreSQL 17 container (never touches persistent kura_* volumes).
#
# Usage:
#   ./scripts/restore-drill.sh             # normal drill (exits 0 when all counts and checksums match)
#   ./scripts/restore-drill.sh --self-test # tampers one restored row and verifies non-zero exit
set -euo pipefail

cd "$(dirname "$0")/.."

SELF_TEST=0
if [ "${1:-}" = "--self-test" ]; then
    SELF_TEST=1
fi

PY="${PYTHON:-.venv/bin/python}"
[ -x "$PY" ] || PY=python3
PORT="${RESTORE_DRILL_PORT:-55433}"
CONTAINER="kura-restore-drill-db-$$"
DUMP_FILE="$(mktemp)"
TABLES="users courses enrollments assessments grades outgoing_emails"

cleanup() {
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    rm -f "$DUMP_FILE"
}
trap cleanup EXIT

COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

docker run -d --name "$CONTAINER" \
    -e POSTGRES_PASSWORD=testpass \
    -e POSTGRES_USER=kura-admin \
    -e POSTGRES_DB=kura \
    -p "127.0.0.1:${PORT}:5432" \
    postgres:17-alpine >/dev/null

for _ in $(seq 1 30); do
    docker exec "$CONTAINER" pg_isready -U kura-admin -d kura >/dev/null 2>&1 && break
    sleep 0.5
done

export DEBUG=True VAULT_ENABLED=False VAULT_DATABASE_CREDENTIALS=False CLAMAV_REQUIRED=False
export DATABASE_HOST=127.0.0.1 DATABASE_PORT="$PORT" DATABASE_NAME=kura
export DATABASE_USER=kura-admin DATABASE_PASSWORD=testpass DB_SSL_MODE=
export SECRET_KEY=local-test-secret-key-not-for-production-min-50-chars-long

"$PY" manage.py migrate --noinput >/dev/null
"$PY" -c '
import os, django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()
from decimal import Decimal
from django.utils import timezone
from kura.models import (
    Assessment, AssessmentAttempt, AttemptStatus, Course, CourseStaff,
    Department, Enrollment, EnrollmentStatus, Grade, GradeStatus,
    OutgoingEmail, Role, User, UserRole,
)
now = timezone.now()
inst = User.objects.create_user(email="drill.instructor@kura.edu", password=None, first_name="Drill", last_name="Instructor")
stu = User.objects.create_user(email="drill.student@kura.edu", password=None, first_name="Drill", last_name="Student")
for u, rname in ((inst, "Instructor"), (stu, "Student")):
    role, _ = Role.objects.get_or_create(name=rname)
    UserRole.objects.get_or_create(user=u, role=role)
dept = Department.objects.create(name="Drill Dept", code="DRL")
course = Course.objects.create(
    department=dept, code="DRL101", title="Restore Drill Course",
    semester="1", academic_year=2026, is_published=True, published_by=inst, published_at=now,
)
CourseStaff.objects.create(course=course, user=inst, staff_role="lead_instructor", can_release_grades=True)
Enrollment.objects.create(course=course, student=stu, status=EnrollmentStatus.ACTIVE)
assessment = Assessment.objects.create(
    course=course, title="Drill CW", max_score=Decimal("100.00"),
    opens_at=now - timezone.timedelta(days=2), due_date=now - timezone.timedelta(days=1), created_by=inst,
)
attempt = AssessmentAttempt.objects.create(
    assessment=assessment, student=stu, attempt_no=1,
    status=AttemptStatus.REQUIRES_MANUAL_GRADING, submitted_at=now - timezone.timedelta(days=1), ip_address="127.0.0.1",
)
Grade.objects.create(assessment=assessment, student=stu, attempt=attempt, score=Decimal("88.50"), status=GradeStatus.RELEASED)
OutgoingEmail.objects.create(event_key="drill-receipt:1", to_email=stu.email, subject="Drill", body="Seeded drill email")
'

psql_query() {
    local db="$1" sql="$2"
    docker exec "$CONTAINER" env PGPASSWORD=testpass psql -U kura-admin -d "$db" -X -q -t -A -c "$sql"
}

declare -A SRC_COUNTS SRC_MD5
for tbl in $TABLES; do
    SRC_COUNTS[$tbl]="$(psql_query kura "SELECT count(*) FROM ${tbl};")"
    SRC_MD5[$tbl]="$(psql_query kura "SELECT md5(COALESCE(string_agg(t::text, ',' ORDER BY t::text), '')) FROM ${tbl} t;")"
done

docker exec "$CONTAINER" env PGPASSWORD=testpass pg_dump -U kura-admin -Fc kura > "$DUMP_FILE"
docker exec "$CONTAINER" env PGPASSWORD=testpass createdb -U kura-admin kura_restore_scratch
docker exec -i "$CONTAINER" env PGPASSWORD=testpass pg_restore -U kura-admin -d kura_restore_scratch --no-owner < "$DUMP_FILE"

if [ "$SELF_TEST" = "1" ]; then
    psql_query kura_restore_scratch "UPDATE grades SET score = score + 1 WHERE id = (SELECT id FROM grades LIMIT 1);" >/dev/null
fi

echo "Kura Seeded Restore Drill"
echo "Date:   $STAMP"
echo "Commit: $COMMIT"
echo "Mode:   $([ "$SELF_TEST" = "1" ] && echo "self-test (tampered row)" || echo "standard")"
echo ""
printf '%-18s %8s %8s  %-32s  %-32s  %s\n' "TABLE" "BEFORE" "AFTER" "BEFORE_MD5" "AFTER_MD5" "STATUS"

MISMATCH=0
for tbl in $TABLES; do
    dst_count="$(psql_query kura_restore_scratch "SELECT count(*) FROM ${tbl};")"
    dst_md5="$(psql_query kura_restore_scratch "SELECT md5(COALESCE(string_agg(t::text, ',' ORDER BY t::text), '')) FROM ${tbl} t;")"
    if [ "${SRC_COUNTS[$tbl]}" = "$dst_count" ] && [ "${SRC_MD5[$tbl]}" = "$dst_md5" ]; then
        status="MATCH"
    else
        status="MISMATCH"
        MISMATCH=1
    fi
    printf '%-18s %8s %8s  %-32s  %-32s  %s\n' "$tbl" "${SRC_COUNTS[$tbl]}" "$dst_count" "${SRC_MD5[$tbl]}" "$dst_md5" "$status"
done

echo ""
if [ "$MISMATCH" -ne 0 ]; then
    echo "RESULT: FAIL (count or checksum mismatch detected)"
    exit 1
fi
echo "RESULT: PASS (all table row counts and MD5 checksums match)"
