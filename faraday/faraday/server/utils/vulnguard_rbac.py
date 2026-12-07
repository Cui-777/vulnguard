"""
VulnGuard P0 RBAC & workspace boundary helpers.
"""
from http.client import FORBIDDEN as HTTP_FORBIDDEN
from flask import abort
from flask_login import current_user

from faraday.server.models import User, Workspace, WorkspaceMember, db


WORKSPACE_ROLE_ADMIN = 'admin'
WORKSPACE_ROLE_REMEDIATOR = 'remediator'
WORKSPACE_ROLE_REVIEWER = 'reviewer'
WORKSPACE_ROLES = (
    WORKSPACE_ROLE_ADMIN,
    WORKSPACE_ROLE_REMEDIATOR,
    WORKSPACE_ROLE_REVIEWER,
)


def is_global_admin(user=None) -> bool:
    u = user or current_user
    if not u or getattr(u, 'is_anonymous', True):
        return False
    return User.ADMIN_ROLE in u.roles_list


def get_workspace_member_role(workspace: Workspace, user=None):
    u = user or current_user
    if not u or getattr(u, 'is_anonymous', True):
        return None
    if is_global_admin(u):
        return WORKSPACE_ROLE_ADMIN
    member = (
        db.session.query(WorkspaceMember)
        .filter_by(workspace_id=workspace.id, user_id=u.id)
        .first()
    )
    return member.role if member else None


def get_accessible_workspace_ids(user=None):
    u = user or current_user
    if not u or getattr(u, 'is_anonymous', True):
        return []
    if is_global_admin(u):
        return None  # Unrestricted for global admin
    rows = (
        db.session.query(WorkspaceMember.workspace_id)
        .filter(WorkspaceMember.user_id == u.id)
        .all()
    )
    return [row[0] for row in rows]


def require_workspace_access(workspace: Workspace, user=None) -> str:
    role = get_workspace_member_role(workspace, user=user)
    if role is None:
        abort(HTTP_FORBIDDEN, "You do not have access to this workspace")
    return role


def require_workspace_writable(workspace: Workspace):
    if workspace.readonly:
        abort(HTTP_FORBIDDEN, "Altering a readonly workspace is not allowed")


def require_workspace_admin(workspace: Workspace, user=None):
    role = require_workspace_access(workspace, user=user)
    if role != WORKSPACE_ROLE_ADMIN:
        abort(HTTP_FORBIDDEN, "Workspace administrator role is required")
    return role


def require_global_admin(user=None):
    if not is_global_admin(user=user):
        abort(HTTP_FORBIDDEN, "Administrator role is required")


def can_user_hold_ticket_role(workspace: Workspace, user: User, expected_role: str) -> bool:
    """Global admins and workspace admins can act in any ticket role;
    otherwise the user must hold the matching workspace member role."""
    if not user or not user.active:
        return False
    if is_global_admin(user):
        return True
    member = (
        db.session.query(WorkspaceMember)
        .filter_by(workspace_id=workspace.id, user_id=user.id)
        .first()
    )
    if member is None:
        return False
    return member.role in (WORKSPACE_ROLE_ADMIN, expected_role)
