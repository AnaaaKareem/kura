"""Role, course-assignment, RLS context, and step-up MFA authorization helpers.

Queries UserRole, RolePermission, CourseStaff, and Enrollment in PostgreSQL to
enforce object-level permissions and separation of duties across views and
management commands.
"""
from contextlib import contextmanager

from django.db import connection
from django.utils import timezone

from .models import CourseStaff, Enrollment, EnrollmentStatus, RolePermission, UserRole


@contextmanager
def service_rls_context():
    """Set kura.service_role on the PostgreSQL connection for background commands.

    Saves any existing kura.service_role value so nested calls restore the
    prior value cleanly, and resets the session variable on exit.

    Who can use it:
        Authorized management commands in kura/management/commands/.
    Security:
        Activates PostgreSQL Row-Level Security service policies for
        maintenance jobs without leaving elevated context on pooled connections.
    """
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('kura.service_role', true);")
        previous_role = cursor.fetchone()[0]
        cursor.execute("SET kura.service_role = 'management_command';")
    try:
        yield
    finally:
        with connection.cursor() as cursor:
            if previous_role:
                # Restore the previous service role using a bound parameter.
                cursor.execute("SELECT set_config('kura.service_role', %s, false);", [previous_role])
            else:
                cursor.execute("RESET kura.service_role;")


def has_role(user, role_name):
    """Check whether an active user holds a named system role in UserRole.

    Queries the UserRole table in PostgreSQL and returns False for anonymous
    or inactive accounts.

    Who can use it:
        Views and permission helpers across kura.
    Security:
        Role-based access control check against kura.UserRole.

    Args:
        user: kura.User or AnonymousUser instance.
        role_name: Exact Role.name string to check.

    Returns:
        True when the user is active and holds the named role, else False.
    """
    # Deny anonymous or inactive accounts before querying UserRole.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    return UserRole.objects.filter(user=user, role__name=role_name).exists()


def is_admin_course_manager(user):
    """Check whether the user holds the Admin system role for course management.

    Delegates to has_role(user, "Admin") rather than Django's is_staff flag.

    Who can use it:
        Course administration views in kura.views.
    Security:
        Role-based access control using the Admin system role.

    Args:
        user: kura.User or AnonymousUser instance.

    Returns:
        True if the user is an active Admin, else False.
    """
    # Check the Admin system role rather than Django's is_staff flag.
    return has_role(user, "Admin")


def can_manage_quarantine(user):
    """Check whether the user can view and delete ClamAV-quarantined uploads.

    Delegates to has_role(user, "Admin") because quarantine management is
    restricted to administrators.

    Who can use it:
        Quarantine list and delete views in kura.views.
    Security:
        Restricts infected upload review and deletion to the Admin role.

    Args:
        user: kura.User or AnonymousUser instance.

    Returns:
        True if the user is an active Admin, else False.
    """
    # Restrict quarantine management to the Admin role.
    return has_role(user, "Admin")


def can_access_learning_records(user):
    """Check whether the user is allowed to access instructional content and grades.

    Returns False whenever the user holds the Admin or Registrar role, even if
    the account also holds another role.

    Who can use it:
        Permission checks and grading or course-content views in kura.views.
    Security:
        Separation of duties blocking Admins and Registrars from grades and
        instructional records.

    Args:
        user: kura.User or AnonymousUser instance.

    Returns:
        False for Admin or Registrar accounts, otherwise True.
    """
    # Enforce separation of duties even when a user holds multiple roles.
    if has_role(user, "Admin"):
        return False

    if has_role(user, "Registrar"):
        return False

    return True


def has_permission(user, action, resource, scope):
    """Check whether any of the user's roles grant a specific permission tuple.

    Queries UserRole and RolePermission in PostgreSQL and denies restricted
    learning resources to Admins and Registrars.

    Who can use it:
        Views in kura.views checking fine-grained RBAC grants.
    Security:
        Role-based permission check combined with Admin/Registrar separation of
        duties on learning resources.

    Args:
        user: kura.User or AnonymousUser instance.
        action: Permission action string (for example "read" or "write").
        resource: Permission resource name.
        scope: Permission scope name.

    Returns:
        True if an active role grants the permission and separation of duties
        allows it, else False.
    """
    # Deny anonymous or inactive accounts before querying permissions.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Block Admin and Registrar accounts from learning and grading resources regardless of extra roles.
    restricted_resources = (
        "grades",
        "course_grades",
        "draft_grades",
        "grade_modifications",
        "assessments",
        "assessment_attempts",
        "attempts",
        "scores",
        "course_materials",
    )
    if resource in restricted_resources and not can_access_learning_records(user):
        return False

    # Query RolePermission for any role assigned to the user in UserRole.
    user_roles = UserRole.objects.filter(user=user).values_list("role_id", flat=True)
    return RolePermission.objects.filter(
        role_id__in=user_roles,
        permission__action=action,
        permission__resource=resource,
        permission__scope=scope,
    ).exists()


def is_department_head(user, department):
    """Check whether the user is the active Department Head for department.

    Verifies both department.head_user_id and the Department head role in
    UserRole.

    Who can use it:
        Department report and grade change request review views in kura.views.
    Security:
        Object-level permission binding the user to the specific department and
        verifying the active Department head role.

    Args:
        user: kura.User or AnonymousUser instance.
        department: kura.Department instance or None.

    Returns:
        True if the user heads the given department and holds the role, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Confirm the user is assigned as head_user on this specific Department row.
    if not department or department.head_user_id != user.id:
        return False

    return has_role(user, "Department head")


def is_course_staff(user, course):
    """Check whether the user is assigned as an instructor or TA on course.

    Queries CourseStaff in PostgreSQL and requires the user's current system
    role in UserRole to match their CourseStaff assignment.

    Who can use it:
        Course, attendance, assessment, and grading views in kura.views.
    Security:
        Object-level course permission requiring both an active system role and
        a matching CourseStaff row.

    Args:
        user: kura.User or AnonymousUser instance.
        course: kura.Course instance.

    Returns:
        True if the user is active course staff on course, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Require the current system role to match the CourseStaff row so revoked roles lose access immediately.
    if (
        has_role(user, "Instructor")
        and CourseStaff.objects.filter(
            course=course, user=user, staff_role__in=["lead_instructor", "co_instructor"]
        ).exists()
    ):
        return True
    if (
        has_role(user, "Teaching assistant")
        and CourseStaff.objects.filter(course=course, user=user, staff_role="teaching_assistant").exists()
    ):
        return True
    return False


def is_course_instructor(user, course):
    """Check whether the user is a lead or co-instructor on course.

    Queries CourseStaff and UserRole in PostgreSQL. Teaching assistants return
    False so they cannot finalize grades or change course settings.

    Who can use it:
        Instructor-only course, assessment, and grade finalization views.
    Security:
        Object-level permission separating instructors from teaching assistants.

    Args:
        user: kura.User or AnonymousUser instance.
        course: kura.Course instance.

    Returns:
        True if the user holds the Instructor role and a lead or co-instructor
        assignment on course, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Require both the Instructor role and a lead or co-instructor CourseStaff row.
    return (
        has_role(user, "Instructor")
        and CourseStaff.objects.filter(
            course=course,
            user=user,
            staff_role__in=["lead_instructor", "co_instructor"],
        ).exists()
    )


def is_lead_instructor(user, course):
    """Check whether the user is the Lead Instructor for course.

    Queries CourseStaff and UserRole in PostgreSQL for a lead_instructor
    assignment paired with the active Instructor role.

    Who can use it:
        Views restricted to the course lead instructor (such as TA assignment).
    Security:
        Object-level permission requiring both the Instructor role and
        lead_instructor assignment.

    Args:
        user: kura.User or AnonymousUser instance.
        course: kura.Course instance.

    Returns:
        True if the user is the active lead instructor on course, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Require both the Instructor role and a lead_instructor CourseStaff row.
    return (
        has_role(user, "Instructor")
        and CourseStaff.objects.filter(
            course=course,
            user=user,
            staff_role="lead_instructor",
        ).exists()
    )


def can_release_grades(user, course):
    """Check whether the user can release finalized grades for course.

    Checks separation of duties, the Instructor system role, and a CourseStaff
    row with can_release_grades set to True.

    Who can use it:
        Grade release and course result release views in kura.views.
    Security:
        Object-level permission requiring Instructor role, separation of
        duties, and explicit can_release_grades delegation.

    Args:
        user: kura.User or AnonymousUser instance.
        course: kura.Course instance.

    Returns:
        True if the user may release grades for course, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Enforce separation of duties and require the Instructor system role.
    if not can_access_learning_records(user) or not has_role(user, "Instructor"):
        return False

    # Require an explicit can_release_grades=True CourseStaff assignment on this course.
    return CourseStaff.objects.filter(
        course=course,
        user=user,
        staff_role__in=["lead_instructor", "co_instructor"],
        can_release_grades=True,
    ).exists()


def is_enrolled(user, course):
    """Check whether the user has an ACTIVE student enrollment in course.

    Queries the Enrollment table in PostgreSQL for status ACTIVE.

    Who can use it:
        Student course, attendance, assessment, and grade views in kura.views.
    Security:
        Object-level permission restricting course access to actively enrolled
        students.

    Args:
        user: kura.User or AnonymousUser instance.
        course: kura.Course instance.

    Returns:
        True if the user has an ACTIVE Enrollment row for course, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Query PostgreSQL for an ACTIVE Enrollment row matching student and course.
    return Enrollment.objects.filter(
        course=course,
        student=user,
        status=EnrollmentStatus.ACTIVE,
    ).exists()


def student_can_see_course(user, course):
    """Check whether an active student may view course materials and assessments.

    Returns course.is_published so unpublished draft courses remain hidden from
    students.

    Who can use it:
        Course detail, file download, and assessment views in kura.views.
    Security:
        Prevents students from accessing unpublished draft courses.

    Args:
        user: kura.User or AnonymousUser instance.
        course: kura.Course instance.

    Returns:
        True if the user is active and course.is_published is True, else False.
    """
    # Deny anonymous or inactive accounts.
    if not user or not user.is_authenticated or not user.is_active:
        return False

    # Hide unpublished draft courses from students.
    return course.is_published


# Validity window in seconds (5 minutes) for a recent step-up MFA confirmation.
FRESH_SECOND_FACTOR_SECONDS = 300


def has_fresh_second_factor(request):
    """Check whether the current session completed step-up MFA within 5 minutes.

    Reads the mfa_reauth_at timestamp stored in request.session by
    mfa_reauth_view and compares its age against FRESH_SECOND_FACTOR_SECONDS.
    Users with mfa_enabled set to False return True.

    Who can use it:
        High-risk views in kura.views (passkey changes, role updates, account
        deactivation, and grade result release).
    Security:
        Step-up MFA verification so a stolen session cookie alone cannot
        authorize sensitive administrative or grading actions.

    Args:
        request: Current Django HttpRequest.

    Returns:
        True if MFA is disabled or mfa_reauth_at is newer than 300 seconds,
        else False.
    """
    if not request.user.mfa_enabled:
        return True

    # Read the epoch timestamp recorded by mfa_reauth_view in the Django session.
    confirmed_at = request.session.get("mfa_reauth_at")
    if not confirmed_at:
        return False
    try:
        age = timezone.now().timestamp() - float(confirmed_at)
    except (ValueError, TypeError):
        return False
    return age < FRESH_SECOND_FACTOR_SECONDS
