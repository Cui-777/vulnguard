"""
Vulnerability exception (whitelist / false-positive / unfixable) management for VulnGuard P1.
Strictly workspace-scoped, explicit-scope matching, with approval audit and automatic expiry.
"""
from datetime import datetime, timezone
from http.client import (
    BAD_REQUEST as HTTP_BAD_REQUEST,
    CONFLICT as HTTP_CONFLICT,
    CREATED as HTTP_CREATED,
    FORBIDDEN as HTTP_FORBIDDEN,
    NOT_FOUND as HTTP_NOT_FOUND,
    OK as HTTP_OK,
)

from flask import Blueprint, abort, jsonify, make_response, request
from flask_login import current_user
from sqlalchemy.orm import joinedload

from faraday.server.api.base import get_workspace
from faraday.server.models import (
    Host,
    VulnerabilityException,
    VulnerabilityExceptionEvent,
    VulnerabilityGeneric,
    db,
)
from faraday.server.utils.vulnguard_rbac import (
    WORKSPACE_ROLE_ADMIN,
    WORKSPACE_ROLE_REMEDIATOR,
    WORKSPACE_ROLE_REVIEWER,
    require_workspace_access,
    require_workspace_writable,
)

vuln_exceptions_api = Blueprint('vuln_exceptions_api', __name__)


def _iso_utc(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value is not None else None


def _parse_iso_utc(raw_value, field_name: str) -> datetime:
    if not raw_value or not isinstance(raw_value, str):
        abort(HTTP_BAD_REQUEST, f"{field_name} is required")
    text = raw_value.strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        abort(HTTP_BAD_REQUEST, f"Invalid {field_name} format, expected ISO-8601 datetime")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _serialize_event(ev: VulnerabilityExceptionEvent) -> dict:
    return {
        'id': ev.id,
        'exception_id': ev.exception_id,
        'actor_id': ev.actor_id,
        'actor_username': ev.actor_username,
        'action': ev.action,
        'from_status': ev.from_status,
        'to_status': ev.to_status,
        'note': ev.note or '',
        'created_at': _iso_utc(ev.created_at),
    }


def _serialize_exception(exc: VulnerabilityException, include_events: bool = False) -> dict:
    data = {
        'id': exc.id,
        'workspace_id': exc.workspace_id,
        'exception_type': exc.exception_type,
        'scope_type': exc.scope_type,
        'vulnerability_id': exc.vulnerability_id,
        'vulnerability_name': exc.vulnerability.name if exc.vulnerability else '',
        'host_id': exc.host_id,
        'host_ip': exc.host.ip if exc.host else '',
        'business_unit': exc.business_unit or '',
        'match_vuln_name': exc.match_vuln_name or '',
        'reason': exc.reason,
        'status': exc.status,
        'effective_status': exc.effective_status,
        'is_effective': exc.is_effective,
        'expires_at': _iso_utc(exc.expires_at),
        'requested_by_id': exc.requested_by_id,
        'requested_by_username': exc.requested_by_username,
        'reviewed_by_id': exc.reviewed_by_id,
        'reviewed_by_username': exc.reviewed_by_username or '',
        'reviewed_at': _iso_utc(exc.reviewed_at),
        'review_note': exc.review_note or '',
        'version': exc.version,
        'create_date': _iso_utc(exc.create_date),
        'update_date': _iso_utc(exc.update_date),
    }
    if include_events:
        data['events'] = [_serialize_event(ev) for ev in (exc.events or [])]
    return data


def exception_matches_vuln(exc: VulnerabilityException, vuln: VulnerabilityGeneric, host: Host = None) -> bool:
    """Strictly check whether an effective exception matches a vulnerability within the same workspace."""
    if exc.workspace_id != vuln.workspace_id:
        return False
    if not exc.is_effective:
        return False
    if exc.scope_type == VulnerabilityException.SCOPE_VULNERABILITY:
        return exc.vulnerability_id is not None and exc.vulnerability_id == vuln.id
    resolved_host = host or vuln.host or (vuln.service.host if getattr(vuln, 'service', None) else None)
    vuln_name = (vuln.name or '').strip().lower()
    target_name = (exc.match_vuln_name or '').strip().lower()
    if not target_name or vuln_name != target_name:
        return False
    if exc.scope_type == VulnerabilityException.SCOPE_HOST_VULN:
        return resolved_host is not None and exc.host_id == resolved_host.id
    if exc.scope_type == VulnerabilityException.SCOPE_BUSINESS_UNIT_VULN:
        host_bu = (resolved_host.business_unit or '').strip() if resolved_host else ''
        return bool(exc.business_unit) and host_bu == exc.business_unit.strip()
    return False


def get_effective_exceptions_for_workspace(workspace_id: int, now: datetime = None) -> list:
    ts = now or datetime.utcnow()
    return (
        db.session.query(VulnerabilityException)
        .filter(
            VulnerabilityException.workspace_id == workspace_id,
            VulnerabilityException.status == VulnerabilityException.STATUS_APPROVED,
            VulnerabilityException.expires_at > ts,
        )
        .all()
    )


def _lock_exception(workspace_id: int, exception_id: int) -> VulnerabilityException:
    exc = (
        db.session.query(VulnerabilityException)
        .filter(
            VulnerabilityException.id == exception_id,
            VulnerabilityException.workspace_id == workspace_id,
        )
        .with_for_update()
        .first()
    )
    if exc is None:
        abort(HTTP_NOT_FOUND, "Vulnerability exception not found")
    return exc


def _check_version(exc: VulnerabilityException, payload: dict):
    expected = payload.get('version')
    if expected is None:
        return
    if not isinstance(expected, int) or isinstance(expected, bool):
        abort(HTTP_BAD_REQUEST, "version must be an integer")
    if exc.version != expected:
        abort(HTTP_CONFLICT, "Exception has been modified concurrently, please refresh and retry")


@vuln_exceptions_api.route('/v3/ws/<workspace_name>/exceptions', methods=['GET'])
def list_exceptions(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    query = (
        db.session.query(VulnerabilityException)
        .options(
            joinedload(VulnerabilityException.vulnerability),
            joinedload(VulnerabilityException.host),
        )
        .filter(VulnerabilityException.workspace_id == workspace.id)
    )

    status_filter = request.args.get('status')
    if status_filter:
        if status_filter == 'expired':
            query = query.filter(
                VulnerabilityException.status == VulnerabilityException.STATUS_APPROVED,
                VulnerabilityException.expires_at <= datetime.utcnow(),
            )
        elif status_filter in VulnerabilityException.STATUSES:
            query = query.filter(VulnerabilityException.status == status_filter)
        else:
            abort(HTTP_BAD_REQUEST, f"Invalid status filter: {status_filter}")

    effective_only = request.args.get('effective_only', '').lower() == 'true'
    if effective_only:
        query = query.filter(
            VulnerabilityException.status == VulnerabilityException.STATUS_APPROVED,
            VulnerabilityException.expires_at > datetime.utcnow(),
        )

    vuln_id_raw = request.args.get('vulnerability_id')
    if vuln_id_raw:
        try:
            vuln_id = int(vuln_id_raw)
        except ValueError:
            abort(HTTP_BAD_REQUEST, "vulnerability_id must be an integer")
        query = query.filter(VulnerabilityException.vulnerability_id == vuln_id)

    rows = [_serialize_exception(item) for item in query.order_by(VulnerabilityException.id.desc()).all()]
    return make_response(jsonify({'rows': rows, 'count': len(rows)}), HTTP_OK)


@vuln_exceptions_api.route('/v3/ws/<workspace_name>/exceptions', methods=['POST'])
def create_exception(workspace_name):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)
    if role not in (WORKSPACE_ROLE_ADMIN, WORKSPACE_ROLE_REMEDIATOR):
        abort(HTTP_FORBIDDEN, "Only workspace administrators or remediators can submit exception requests")

    payload = request.get_json(silent=True) or {}
    exception_type = (payload.get('exception_type') or '').strip()
    scope_type = (payload.get('scope_type') or '').strip()
    reason = (payload.get('reason') or '').strip()
    expires_at = _parse_iso_utc(payload.get('expires_at'), 'expires_at')

    if exception_type not in VulnerabilityException.TYPES:
        abort(HTTP_BAD_REQUEST, f"Invalid exception_type: {exception_type}")
    if scope_type not in VulnerabilityException.SCOPES:
        abort(HTTP_BAD_REQUEST, f"Invalid scope_type: {scope_type}")
    if not reason:
        abort(HTTP_BAD_REQUEST, "reason is required")
    if expires_at <= datetime.utcnow():
        abort(HTTP_BAD_REQUEST, "expires_at must be in the future")

    vuln_id = None
    host_id = None
    business_unit = ''
    match_vuln_name = (payload.get('match_vuln_name') or '').strip()

    if scope_type == VulnerabilityException.SCOPE_VULNERABILITY:
        raw_vid = payload.get('vulnerability_id')
        if not isinstance(raw_vid, int) or isinstance(raw_vid, bool):
            abort(HTTP_BAD_REQUEST, "vulnerability_id is required for vulnerability scope")
        vuln = (
            db.session.query(VulnerabilityGeneric)
            .filter_by(id=raw_vid, workspace_id=workspace.id)
            .first()
        )
        if vuln is None:
            abort(HTTP_NOT_FOUND, "Vulnerability not found in this workspace")
        vuln_id = vuln.id
        match_vuln_name = vuln.name or ''
    elif scope_type == VulnerabilityException.SCOPE_HOST_VULN:
        raw_hid = payload.get('host_id')
        if not isinstance(raw_hid, int) or isinstance(raw_hid, bool):
            abort(HTTP_BAD_REQUEST, "host_id is required for host_vuln scope")
        host = db.session.query(Host).filter_by(id=raw_hid, workspace_id=workspace.id).first()
        if host is None:
            abort(HTTP_NOT_FOUND, "Host not found in this workspace")
        if not match_vuln_name:
            abort(HTTP_BAD_REQUEST, "match_vuln_name is required for host_vuln scope")
        host_id = host.id
    elif scope_type == VulnerabilityException.SCOPE_BUSINESS_UNIT_VULN:
        business_unit = (payload.get('business_unit') or '').strip()
        if not business_unit:
            abort(HTTP_BAD_REQUEST, "business_unit is required for business_unit_vuln scope")
        if not match_vuln_name:
            abort(HTTP_BAD_REQUEST, "match_vuln_name is required for business_unit_vuln scope")

    now = datetime.utcnow()
    exc = VulnerabilityException(
        workspace_id=workspace.id,
        exception_type=exception_type,
        scope_type=scope_type,
        vulnerability_id=vuln_id,
        host_id=host_id,
        business_unit=business_unit,
        match_vuln_name=match_vuln_name,
        reason=reason,
        status=VulnerabilityException.STATUS_PENDING,
        expires_at=expires_at,
        requested_by_id=current_user.id,
        requested_by_username=current_user.username,
        version=1,
        creator=current_user,
        update_user=current_user,
    )
    db.session.add(exc)
    db.session.flush()

    db.session.add(
        VulnerabilityExceptionEvent(
            exception_id=exc.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=VulnerabilityExceptionEvent.ACTION_CREATE,
            from_status=None,
            to_status=VulnerabilityException.STATUS_PENDING,
            note=reason,
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(exc)
    return make_response(jsonify(_serialize_exception(exc, include_events=True)), HTTP_CREATED)


@vuln_exceptions_api.route('/v3/ws/<workspace_name>/exceptions/<int:exception_id>', methods=['GET'])
def get_exception(workspace_name, exception_id):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    exc = (
        db.session.query(VulnerabilityException)
        .options(
            joinedload(VulnerabilityException.vulnerability),
            joinedload(VulnerabilityException.host),
            joinedload(VulnerabilityException.events),
        )
        .filter_by(id=exception_id, workspace_id=workspace.id)
        .first()
    )
    if exc is None:
        abort(HTTP_NOT_FOUND, "Vulnerability exception not found")
    return make_response(jsonify(_serialize_exception(exc, include_events=True)), HTTP_OK)


@vuln_exceptions_api.route('/v3/ws/<workspace_name>/exceptions/<int:exception_id>/approve', methods=['POST'])
def approve_exception(workspace_name, exception_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)
    if role not in (WORKSPACE_ROLE_ADMIN, WORKSPACE_ROLE_REVIEWER):
        abort(HTTP_FORBIDDEN, "Only workspace administrators or reviewers can approve exceptions")

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()

    exc = _lock_exception(workspace.id, exception_id)
    if exc.requested_by_id == current_user.id and role != WORKSPACE_ROLE_ADMIN:
        abort(HTTP_FORBIDDEN, "Requester cannot approve their own exception request")
    _check_version(exc, payload)

    if exc.status != VulnerabilityException.STATUS_PENDING:
        abort(HTTP_CONFLICT, f"Cannot approve exception from status '{exc.status}'")
    now = datetime.utcnow()
    if exc.expires_at <= now:
        abort(HTTP_CONFLICT, "Cannot approve an already expired exception request")

    prev_status = exc.status
    exc.status = VulnerabilityException.STATUS_APPROVED
    exc.reviewed_by_id = current_user.id
    exc.reviewed_by_username = current_user.username
    exc.reviewed_at = now
    exc.review_note = note
    exc.version += 1
    exc.update_user = current_user

    db.session.add(
        VulnerabilityExceptionEvent(
            exception_id=exc.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=VulnerabilityExceptionEvent.ACTION_APPROVE,
            from_status=prev_status,
            to_status=VulnerabilityException.STATUS_APPROVED,
            note=note or "审批通过",
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(exc)
    return make_response(jsonify(_serialize_exception(exc, include_events=True)), HTTP_OK)


@vuln_exceptions_api.route('/v3/ws/<workspace_name>/exceptions/<int:exception_id>/reject', methods=['POST'])
def reject_exception(workspace_name, exception_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)
    if role not in (WORKSPACE_ROLE_ADMIN, WORKSPACE_ROLE_REVIEWER):
        abort(HTTP_FORBIDDEN, "Only workspace administrators or reviewers can reject exceptions")

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()
    if not note:
        abort(HTTP_BAD_REQUEST, "Rejection reason is required")

    exc = _lock_exception(workspace.id, exception_id)
    if exc.requested_by_id == current_user.id and role != WORKSPACE_ROLE_ADMIN:
        abort(HTTP_FORBIDDEN, "Requester cannot reject their own exception request")
    _check_version(exc, payload)

    if exc.status != VulnerabilityException.STATUS_PENDING:
        abort(HTTP_CONFLICT, f"Cannot reject exception from status '{exc.status}'")

    prev_status = exc.status
    now = datetime.utcnow()
    exc.status = VulnerabilityException.STATUS_REJECTED
    exc.reviewed_by_id = current_user.id
    exc.reviewed_by_username = current_user.username
    exc.reviewed_at = now
    exc.review_note = note
    exc.version += 1
    exc.update_user = current_user

    db.session.add(
        VulnerabilityExceptionEvent(
            exception_id=exc.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=VulnerabilityExceptionEvent.ACTION_REJECT,
            from_status=prev_status,
            to_status=VulnerabilityException.STATUS_REJECTED,
            note=note,
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(exc)
    return make_response(jsonify(_serialize_exception(exc, include_events=True)), HTTP_OK)


@vuln_exceptions_api.route('/v3/ws/<workspace_name>/exceptions/<int:exception_id>/revoke', methods=['POST'])
def revoke_exception(workspace_name, exception_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)
    if role not in (WORKSPACE_ROLE_ADMIN, WORKSPACE_ROLE_REVIEWER):
        abort(HTTP_FORBIDDEN, "Only workspace administrators or reviewers can revoke exceptions")

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()
    if not note:
        abort(HTTP_BAD_REQUEST, "Revocation reason is required")

    exc = _lock_exception(workspace.id, exception_id)
    _check_version(exc, payload)

    if exc.status != VulnerabilityException.STATUS_APPROVED:
        abort(HTTP_CONFLICT, f"Cannot revoke exception from status '{exc.status}'")

    prev_status = exc.status
    now = datetime.utcnow()
    exc.status = VulnerabilityException.STATUS_REVOKED
    exc.reviewed_by_id = current_user.id
    exc.reviewed_by_username = current_user.username
    exc.reviewed_at = now
    exc.review_note = note
    exc.version += 1
    exc.update_user = current_user

    db.session.add(
        VulnerabilityExceptionEvent(
            exception_id=exc.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=VulnerabilityExceptionEvent.ACTION_REVOKE,
            from_status=prev_status,
            to_status=VulnerabilityException.STATUS_REVOKED,
            note=note,
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(exc)
    return make_response(jsonify(_serialize_exception(exc, include_events=True)), HTTP_OK)
