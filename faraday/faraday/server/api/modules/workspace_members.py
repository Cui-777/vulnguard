"""
Workspace membership and role management endpoints for VulnGuard P0.
"""
from http.client import (
    BAD_REQUEST as HTTP_BAD_REQUEST,
    CREATED as HTTP_CREATED,
    NOT_FOUND as HTTP_NOT_FOUND,
    NO_CONTENT as HTTP_NO_CONTENT,
    OK as HTTP_OK,
)

from flask import Blueprint, abort, jsonify, make_response, request
from flask_login import current_user
from sqlalchemy.orm import joinedload

from faraday.server.api.base import get_workspace
from faraday.server.models import User, WorkspaceMember, db
from faraday.server.utils.vulnguard_rbac import (
    WORKSPACE_ROLES,
    is_global_admin,
    require_workspace_access,
    require_workspace_admin,
    require_workspace_writable,
)

workspace_members_api = Blueprint('workspace_members_api', __name__)


def _serialize_member(member: WorkspaceMember) -> dict:
    return {
        'id': member.id,
        'workspace_id': member.workspace_id,
        'user_id': member.user_id,
        'username': member.user.username if member.user else '',
        'email': member.user.email if member.user else None,
        'name': (member.user.name or member.user.username) if member.user else '',
        'role': member.role,
        'create_date': member.create_date.isoformat() if member.create_date else None,
        'update_date': member.update_date.isoformat() if member.update_date else None,
    }


@workspace_members_api.route('/v3/ws/<workspace_name>/members', methods=['GET'])
def list_workspace_members(workspace_name):
    workspace = get_workspace(workspace_name)
    my_role = require_workspace_access(workspace)

    members = (
        db.session.query(WorkspaceMember)
        .options(joinedload(WorkspaceMember.user))
        .filter(WorkspaceMember.workspace_id == workspace.id)
        .order_by(WorkspaceMember.id.asc())
        .all()
    )
    rows = [_serialize_member(m) for m in members]
    return make_response(
        jsonify({
            'rows': rows,
            'count': len(rows),
            'my_role': my_role,
            'is_global_admin': is_global_admin(current_user),
        }),
        HTTP_OK,
    )


@workspace_members_api.route('/v3/ws/<workspace_name>/members', methods=['POST'])
def upsert_workspace_member(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_admin(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    user_id = payload.get('user_id')
    role = (payload.get('role') or '').strip()

    if not isinstance(user_id, int):
        abort(HTTP_BAD_REQUEST, "user_id must be an integer")
    if role not in WORKSPACE_ROLES:
        abort(HTTP_BAD_REQUEST, f"Invalid workspace role: {role}")

    user = db.session.query(User).filter_by(id=user_id, active=True).first()
    if user is None:
        abort(HTTP_NOT_FOUND, "Active user not found")

    member = (
        db.session.query(WorkspaceMember)
        .filter_by(workspace_id=workspace.id, user_id=user.id)
        .first()
    )
    created = False
    if member is None:
        member = WorkspaceMember(
            workspace_id=workspace.id,
            user_id=user.id,
            role=role,
            creator=current_user,
            update_user=current_user,
        )
        db.session.add(member)
        created = True
    else:
        member.role = role
        member.update_user = current_user

    db.session.commit()
    db.session.refresh(member)
    return make_response(jsonify(_serialize_member(member)), HTTP_CREATED if created else HTTP_OK)


@workspace_members_api.route('/v3/ws/<workspace_name>/members/<int:user_id>', methods=['PUT'])
def update_workspace_member(workspace_name, user_id):
    workspace = get_workspace(workspace_name)
    require_workspace_admin(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    role = (payload.get('role') or '').strip()
    if role not in WORKSPACE_ROLES:
        abort(HTTP_BAD_REQUEST, f"Invalid workspace role: {role}")

    member = (
        db.session.query(WorkspaceMember)
        .options(joinedload(WorkspaceMember.user))
        .filter_by(workspace_id=workspace.id, user_id=user_id)
        .first()
    )
    if member is None:
        abort(HTTP_NOT_FOUND, "Workspace member not found")

    member.role = role
    member.update_user = current_user
    db.session.commit()
    return make_response(jsonify(_serialize_member(member)), HTTP_OK)


@workspace_members_api.route('/v3/ws/<workspace_name>/members/<int:user_id>', methods=['DELETE'])
def delete_workspace_member(workspace_name, user_id):
    workspace = get_workspace(workspace_name)
    require_workspace_admin(workspace)
    require_workspace_writable(workspace)

    member = (
        db.session.query(WorkspaceMember)
        .filter_by(workspace_id=workspace.id, user_id=user_id)
        .first()
    )
    if member is None:
        abort(HTTP_NOT_FOUND, "Workspace member not found")

    db.session.delete(member)
    db.session.commit()
    return make_response('', HTTP_NO_CONTENT)
