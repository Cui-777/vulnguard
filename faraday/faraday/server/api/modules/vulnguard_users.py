"""
Admin-controlled user provisioning and listing for VulnGuard.
Reuses Faraday's existing User/Role models and Flask-Security password hashing.
"""
import uuid
from http.client import (
    BAD_REQUEST as HTTP_BAD_REQUEST,
    CONFLICT as HTTP_CONFLICT,
    CREATED as HTTP_CREATED,
    FORBIDDEN as HTTP_FORBIDDEN,
    OK as HTTP_OK,
)

from flask import Blueprint, abort, current_app, jsonify, make_response, request
from flask_login import current_user
from flask_security.utils import hash_password

from faraday.server.app import PASSWORD_REGEX
from faraday.server.models import Role, User, WorkspaceMember, db
from faraday.server.utils.vulnguard_rbac import (
    WORKSPACE_ROLE_ADMIN,
    is_global_admin,
    require_global_admin,
)

vulnguard_users_api = Blueprint('vulnguard_users_api', __name__)


def _serialize_user(user: User) -> dict:
    return {
        'id': user.id,
        'username': user.username,
        'email': user.email,
        'name': user.name or user.username,
        'active': bool(user.active),
        'roles': user.roles_list,
    }


def _can_list_users(user: User) -> bool:
    if is_global_admin(user):
        return True
    return (
        db.session.query(WorkspaceMember.id)
        .filter_by(user_id=user.id, role=WORKSPACE_ROLE_ADMIN)
        .first()
        is not None
    )


@vulnguard_users_api.route('/v3/vulnguard/users', methods=['GET'])
def list_vulnguard_users():
    if not _can_list_users(current_user):
        abort(HTTP_FORBIDDEN, "Administrator role is required")
    users = db.session.query(User).filter(User.active.is_(True)).order_by(User.username.asc()).all()
    rows = [_serialize_user(u) for u in users]
    return make_response(jsonify({'rows': rows, 'count': len(rows)}), HTTP_OK)


@vulnguard_users_api.route('/v3/vulnguard/users', methods=['POST'])
def create_vulnguard_user():
    require_global_admin()
    payload = request.get_json(silent=True) or {}

    username = (payload.get('username') or '').strip()
    password = payload.get('password') or ''
    email = (payload.get('email') or '').strip() or None
    name = (payload.get('name') or '').strip() or username
    role_name = (payload.get('role') or User.CLIENT_ROLE).strip()

    if not username:
        abort(HTTP_BAD_REQUEST, "Username is required")
    if len(username) > 255:
        abort(HTTP_BAD_REQUEST, "Username is too long")
    if not PASSWORD_REGEX.match(password):
        abort(
            HTTP_BAD_REQUEST,
            "Password must be at least 8 characters long and contain at least one uppercase letter, "
            "one lowercase letter, one number, and one special character.",
        )
    if role_name not in User.ROLES:
        abort(HTTP_BAD_REQUEST, f"Invalid role: {role_name}")

    if db.session.query(User.id).filter_by(username=username).first() is not None:
        abort(HTTP_CONFLICT, "Username already exists")
    if email and db.session.query(User.id).filter_by(email=email).first() is not None:
        abort(HTTP_CONFLICT, "Email already exists")

    role_obj = db.session.query(Role).filter_by(name=role_name).first()
    if role_obj is None:
        abort(HTTP_BAD_REQUEST, f"Role not found: {role_name}")

    user = current_app.user_datastore.create_user(
        username=username,
        email=email,
        name=name,
        password=hash_password(password),
        active=True,
        roles=[role_obj],
        fs_uniquifier=uuid.uuid4().hex,
    )
    db.session.commit()
    return make_response(jsonify(_serialize_user(user)), HTTP_CREATED)
