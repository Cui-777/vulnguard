"""
Remediation ticket closed-loop workflow endpoints for VulnGuard P0.
"""
from datetime import datetime, timedelta, timezone
from http.client import (
    BAD_REQUEST as HTTP_BAD_REQUEST,
    CONFLICT as HTTP_CONFLICT,
    CREATED as HTTP_CREATED,
    FORBIDDEN as HTTP_FORBIDDEN,
    NOT_FOUND as HTTP_NOT_FOUND,
    OK as HTTP_OK,
    REQUEST_ENTITY_TOO_LARGE as HTTP_REQUEST_ENTITY_TOO_LARGE,
)
from io import BytesIO

from flask import Blueprint, abort, jsonify, make_response, request, send_file
from flask_login import current_user
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from wtforms import ValidationError

from faraday.server.api.base import get_workspace
from faraday.server.models import (
    Command,
    File,
    RemediationTicket,
    RemediationTicketEvent,
    TicketExtensionRequest,
    TicketRetestLink,
    TicketRetestReport,
    User,
    VulnerabilityException,
    VulnerabilityGeneric,
    db,
)
from faraday.server.utils.csrf import validate_file
from faraday.server.utils.vulnguard_rbac import (
    WORKSPACE_ROLE_ADMIN,
    WORKSPACE_ROLE_REMEDIATOR,
    WORKSPACE_ROLE_REVIEWER,
    can_user_hold_ticket_role,
    require_workspace_access,
    require_workspace_admin,
    require_workspace_writable,
)

remediation_tickets_api = Blueprint('remediation_tickets_api', __name__)
MAX_RETEST_REPORT_BYTES = 20 * 1024 * 1024


def _parse_due_date(raw_value) -> datetime:
    if not raw_value or not isinstance(raw_value, str):
        abort(HTTP_BAD_REQUEST, "due_date is required")
    text = raw_value.strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        abort(HTTP_BAD_REQUEST, "Invalid due_date format, expected ISO-8601 datetime or date")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _load_vuln_attachments(vuln_id: int) -> list:
    files = (
        db.session.query(File)
        .filter_by(object_type='vulnerability', object_id=vuln_id)
        .order_by(File.id.asc())
        .all()
    )
    return [
        {
            'id': f.id,
            'filename': f.filename,
            'description': f.description or '',
        }
        for f in files
    ]


def _iso_utc(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value is not None else None


def _serialize_event(ev: RemediationTicketEvent) -> dict:
    return {
        'id': ev.id,
        'ticket_id': ev.ticket_id,
        'actor_id': ev.actor_id,
        'actor_username': ev.actor_username,
        'action': ev.action,
        'from_status': ev.from_status,
        'to_status': ev.to_status,
        'note': ev.note or '',
        'evidence_attachment_ids': list(ev.evidence_attachment_ids or []),
        'created_at': _iso_utc(ev.created_at),
    }


def _serialize_extension(ext: TicketExtensionRequest) -> dict:
    return {
        'id': ext.id,
        'ticket_id': ext.ticket_id,
        'requested_by_id': ext.requested_by_id,
        'requested_by_username': ext.requested_by_username,
        'old_due_date': _iso_utc(ext.old_due_date),
        'requested_due_date': _iso_utc(ext.requested_due_date),
        'reason': ext.reason,
        'status': ext.status,
        'reviewed_by_id': ext.reviewed_by_id,
        'reviewed_by_username': ext.reviewed_by_username or '',
        'reviewed_at': _iso_utc(ext.reviewed_at),
        'review_note': ext.review_note or '',
        'create_date': _iso_utc(ext.create_date),
    }


def _serialize_retest(link: TicketRetestLink, attachments_by_id: dict = None) -> dict:
    cmd = link.command
    att_map = attachments_by_id or {}
    ev_ids = list(link.evidence_attachment_ids or [])
    return {
        'id': link.id,
        'ticket_id': link.ticket_id,
        'command_id': link.command_id,
        'report_id': link.report_id,
        'report_filename': link.report.filename if link.report else None,
        'command_tool': cmd.tool if cmd else '',
        'command_name': cmd.command if cmd else '',
        'command_import_source': cmd.import_source if cmd else '',
        'command_start_date': _iso_utc(cmd.start_date) if cmd else None,
        'result': link.result,
        'note': link.note or '',
        'evidence_attachment_ids': ev_ids,
        'evidence_attachments': [att_map[aid] for aid in ev_ids if aid in att_map],
        'actor_id': link.actor_id,
        'actor_username': link.actor_username,
        'created_at': _iso_utc(link.created_at),
    }


def _serialize_ticket(ticket: RemediationTicket, include_detail: bool = False) -> dict:
    vuln = ticket.vulnerability
    data = {
        'id': ticket.id,
        'workspace_id': ticket.workspace_id,
        'workspace_name': ticket.workspace.name if ticket.workspace else '',
        'vulnerability_id': ticket.vulnerability_id,
        'vulnerability_name': vuln.name if vuln else '',
        'vulnerability_severity': vuln.severity if vuln else '',
        'vulnerability_status': vuln.status if vuln else '',
        'title': ticket.title,
        'description': ticket.description or '',
        'status': ticket.status,
        'assignee_id': ticket.assignee_id,
        'assignee_username': ticket.assignee.username if ticket.assignee else '',
        'reviewer_id': ticket.reviewer_id,
        'reviewer_username': ticket.reviewer.username if ticket.reviewer else '',
        'due_date': _iso_utc(ticket.due_date),
        'remediation_note': ticket.remediation_note or '',
        'evidence_attachment_ids': list(ticket.evidence_attachment_ids or []),
        'version': ticket.version,
        'submitted_at': _iso_utc(ticket.submitted_at),
        'closed_at': _iso_utc(ticket.closed_at),
        'create_date': _iso_utc(ticket.create_date),
        'update_date': _iso_utc(ticket.update_date),
        'creator_username': ticket.creator.username if ticket.creator else '',
    }
    if include_detail:
        available = _load_vuln_attachments(ticket.vulnerability_id)
        by_id = {item['id']: item for item in available}
        data['available_attachments'] = available
        data['evidence_attachments'] = [
            by_id[att_id]
            for att_id in (ticket.evidence_attachment_ids or [])
            if att_id in by_id
        ]
        data['events'] = [_serialize_event(ev) for ev in (ticket.events or [])]
        data['extension_requests'] = [_serialize_extension(ext) for ext in (ticket.extension_requests or [])]
        data['retest_links'] = [_serialize_retest(link, by_id) for link in (ticket.retest_links or [])]
        linked_report_ids = {link.report_id for link in ticket.retest_links}
        data['retest_reports'] = [
            {
                'id': report.id,
                'filename': report.filename,
                'submitted_by_username': report.submitted_by_username,
                'submitted_at': _iso_utc(report.created_at),
                'linked': report.id in linked_report_ids,
            }
            for report in ticket.retest_reports
        ]
    return data


def _validate_evidence_ids(vuln_id: int, raw_ids) -> list:
    if raw_ids is None:
        return []
    if not isinstance(raw_ids, list) or not all(isinstance(item, int) and not isinstance(item, bool) for item in raw_ids):
        abort(HTTP_BAD_REQUEST, "evidence_attachment_ids must be a list of integers")
    deduped = list(dict.fromkeys(raw_ids))
    if not deduped:
        return []
    existing_ids = {
        row[0]
        for row in db.session.query(File.id)
        .filter(
            File.object_type == 'vulnerability',
            File.object_id == vuln_id,
            File.id.in_(deduped),
        )
        .all()
    }
    missing = [att_id for att_id in deduped if att_id not in existing_ids]
    if missing:
        abort(HTTP_BAD_REQUEST, f"Invalid evidence attachments for this vulnerability: {missing}")
    return deduped


def _lock_ticket(workspace_id: int, ticket_id: int) -> RemediationTicket:
    ticket = (
        db.session.query(RemediationTicket)
        .filter(
            RemediationTicket.id == ticket_id,
            RemediationTicket.workspace_id == workspace_id,
        )
        .with_for_update()
        .first()
    )
    if ticket is None:
        abort(HTTP_NOT_FOUND, "Remediation ticket not found")
    return ticket


def _check_version(ticket: RemediationTicket, payload: dict):
    expected_version = payload.get('version')
    if expected_version is None:
        return
    if not isinstance(expected_version, int) or isinstance(expected_version, bool):
        abort(HTTP_BAD_REQUEST, "version must be an integer")
    if ticket.version != expected_version:
        abort(HTTP_CONFLICT, "Ticket has been modified concurrently, please refresh and retry")


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets', methods=['GET'])
def list_tickets(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    query = (
        db.session.query(RemediationTicket)
        .options(
            joinedload(RemediationTicket.workspace),
            joinedload(RemediationTicket.vulnerability),
            joinedload(RemediationTicket.assignee),
            joinedload(RemediationTicket.reviewer),
            joinedload(RemediationTicket.creator),
        )
        .filter(RemediationTicket.workspace_id == workspace.id)
    )

    status_filter = request.args.get('status')
    if status_filter:
        if status_filter not in RemediationTicket.STATUSES:
            abort(HTTP_BAD_REQUEST, f"Invalid status filter: {status_filter}")
        query = query.filter(RemediationTicket.status == status_filter)

    vuln_id_raw = request.args.get('vulnerability_id')
    if vuln_id_raw:
        try:
            query = query.filter(RemediationTicket.vulnerability_id == int(vuln_id_raw))
        except ValueError:
            abort(HTTP_BAD_REQUEST, "vulnerability_id must be an integer")

    assignee_id_raw = request.args.get('assignee_id')
    if assignee_id_raw:
        try:
            query = query.filter(RemediationTicket.assignee_id == int(assignee_id_raw))
        except ValueError:
            abort(HTTP_BAD_REQUEST, "assignee_id must be an integer")

    reviewer_id_raw = request.args.get('reviewer_id')
    if reviewer_id_raw:
        try:
            query = query.filter(RemediationTicket.reviewer_id == int(reviewer_id_raw))
        except ValueError:
            abort(HTTP_BAD_REQUEST, "reviewer_id must be an integer")

    tickets = query.order_by(RemediationTicket.id.desc()).all()
    rows = [_serialize_ticket(t, include_detail=False) for t in tickets]
    return make_response(jsonify({'rows': rows, 'count': len(rows)}), HTTP_OK)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets', methods=['POST'])
def create_ticket(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_admin(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    vuln_id = payload.get('vulnerability_id')
    assignee_id = payload.get('assignee_id')
    reviewer_id = payload.get('reviewer_id')
    due_date = _parse_due_date(payload.get('due_date'))

    if not isinstance(vuln_id, int) or isinstance(vuln_id, bool):
        abort(HTTP_BAD_REQUEST, "vulnerability_id must be an integer")
    if not isinstance(assignee_id, int) or isinstance(assignee_id, bool):
        abort(HTTP_BAD_REQUEST, "assignee_id must be an integer")
    if not isinstance(reviewer_id, int) or isinstance(reviewer_id, bool):
        abort(HTTP_BAD_REQUEST, "reviewer_id must be an integer")
    if assignee_id == reviewer_id:
        abort(HTTP_BAD_REQUEST, "Assignee and reviewer must be different users")

    vuln = (
        db.session.query(VulnerabilityGeneric)
        .filter(
            VulnerabilityGeneric.id == vuln_id,
            VulnerabilityGeneric.workspace_id == workspace.id,
        )
        .first()
    )
    if vuln is None:
        abort(HTTP_NOT_FOUND, "Vulnerability not found in this workspace")

    assignee = db.session.query(User).filter_by(id=assignee_id, active=True).first()
    reviewer = db.session.query(User).filter_by(id=reviewer_id, active=True).first()
    if assignee is None or not can_user_hold_ticket_role(workspace, assignee, WORKSPACE_ROLE_REMEDIATOR):
        abort(HTTP_BAD_REQUEST, "Assignee must be an active workspace remediator or admin")
    if reviewer is None or not can_user_hold_ticket_role(workspace, reviewer, WORKSPACE_ROLE_REVIEWER):
        abort(HTTP_BAD_REQUEST, "Reviewer must be an active workspace reviewer or admin")

    title = (payload.get('title') or '').strip() or vuln.name
    description = (payload.get('description') or '').strip()

    ticket = RemediationTicket(
        workspace_id=workspace.id,
        vulnerability_id=vuln.id,
        title=title,
        description=description,
        status=RemediationTicket.STATUS_OPEN,
        assignee_id=assignee.id,
        reviewer_id=reviewer.id,
        due_date=due_date,
        remediation_note='',
        evidence_attachment_ids=[],
        version=1,
        creator=current_user,
        update_user=current_user,
    )
    db.session.add(ticket)
    db.session.flush()

    event = RemediationTicketEvent(
        ticket_id=ticket.id,
        workspace_id=workspace.id,
        actor_id=current_user.id,
        actor_username=current_user.username,
        action=RemediationTicketEvent.ACTION_CREATE,
        from_status=None,
        to_status=RemediationTicket.STATUS_OPEN,
        note=description or f"创建整改工单，指派整改人 {assignee.username}、复核人 {reviewer.username}",
        evidence_attachment_ids=[],
        created_at=datetime.utcnow(),
    )
    db.session.add(event)
    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_CREATED)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>', methods=['GET'])
def get_ticket(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    ticket = (
        db.session.query(RemediationTicket)
        .options(
            joinedload(RemediationTicket.workspace),
            joinedload(RemediationTicket.vulnerability),
            joinedload(RemediationTicket.assignee),
            joinedload(RemediationTicket.reviewer),
            joinedload(RemediationTicket.creator),
            joinedload(RemediationTicket.events),
        )
        .filter(
            RemediationTicket.id == ticket_id,
            RemediationTicket.workspace_id == workspace.id,
        )
        .first()
    )
    if ticket is None:
        abort(HTTP_NOT_FOUND, "Remediation ticket not found")

    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_OK)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>/submit', methods=['POST'])
def submit_ticket(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()
    if not note:
        abort(HTTP_BAD_REQUEST, "Remediation note is required")

    ticket = _lock_ticket(workspace.id, ticket_id)
    if ticket.assignee_id != current_user.id or role not in (WORKSPACE_ROLE_REMEDIATOR, WORKSPACE_ROLE_ADMIN):
        abort(HTTP_FORBIDDEN, "Only the assigned remediator can submit this ticket")

    _check_version(ticket, payload)

    if ticket.status not in (RemediationTicket.STATUS_OPEN, RemediationTicket.STATUS_REJECTED):
        abort(HTTP_CONFLICT, f"Cannot submit ticket from status '{ticket.status}'")

    evidence_ids = _validate_evidence_ids(ticket.vulnerability_id, payload.get('evidence_attachment_ids', []))

    prev_status = ticket.status
    now = datetime.utcnow()
    ticket.status = RemediationTicket.STATUS_IN_REVIEW
    ticket.remediation_note = note
    ticket.evidence_attachment_ids = evidence_ids
    ticket.submitted_at = now
    ticket.version += 1
    ticket.update_user = current_user

    db.session.add(
        RemediationTicketEvent(
            ticket_id=ticket.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=RemediationTicketEvent.ACTION_SUBMIT,
            from_status=prev_status,
            to_status=RemediationTicket.STATUS_IN_REVIEW,
            note=note,
            evidence_attachment_ids=evidence_ids,
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_OK)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>/reject', methods=['POST'])
def reject_ticket(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()
    if not note:
        abort(HTTP_BAD_REQUEST, "Rejection reason is required")

    ticket = _lock_ticket(workspace.id, ticket_id)
    if ticket.reviewer_id != current_user.id or role not in (WORKSPACE_ROLE_REVIEWER, WORKSPACE_ROLE_ADMIN):
        abort(HTTP_FORBIDDEN, "Only the assigned reviewer can reject this ticket")

    _check_version(ticket, payload)

    if ticket.status != RemediationTicket.STATUS_IN_REVIEW:
        abort(HTTP_CONFLICT, f"Cannot reject ticket from status '{ticket.status}'")

    prev_status = ticket.status
    now = datetime.utcnow()
    ticket.status = RemediationTicket.STATUS_REJECTED
    ticket.version += 1
    ticket.update_user = current_user

    db.session.add(
        RemediationTicketEvent(
            ticket_id=ticket.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=RemediationTicketEvent.ACTION_REJECT,
            from_status=prev_status,
            to_status=RemediationTicket.STATUS_REJECTED,
            note=note,
            evidence_attachment_ids=[],
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_OK)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>/close', methods=['POST'])
def close_ticket(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()

    ticket = _lock_ticket(workspace.id, ticket_id)
    if ticket.reviewer_id != current_user.id or role not in (WORKSPACE_ROLE_REVIEWER, WORKSPACE_ROLE_ADMIN):
        abort(HTTP_FORBIDDEN, "Only the assigned reviewer can close this ticket")

    _check_version(ticket, payload)

    if ticket.status != RemediationTicket.STATUS_IN_REVIEW:
        abort(HTTP_CONFLICT, f"Cannot close ticket from status '{ticket.status}'")

    prev_status = ticket.status
    now = datetime.utcnow()
    ticket.status = RemediationTicket.STATUS_CLOSED
    ticket.closed_at = now
    ticket.version += 1
    ticket.update_user = current_user

    db.session.add(
        RemediationTicketEvent(
            ticket_id=ticket.id,
            workspace_id=workspace.id,
            actor_id=current_user.id,
            actor_username=current_user.username,
            action=RemediationTicketEvent.ACTION_CLOSE,
            from_status=prev_status,
            to_status=RemediationTicket.STATUS_CLOSED,
            note=note or "复核通过，关闭工单",
            evidence_attachment_ids=list(ticket.evidence_attachment_ids or []),
            created_at=now,
        )
    )
    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_OK)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>/extensions', methods=['POST'])
def create_ticket_extension(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    requested_due_date = _parse_due_date(payload.get('requested_due_date'))
    reason = (payload.get('reason') or '').strip()
    if not reason:
        abort(HTTP_BAD_REQUEST, "Extension reason is required")

    ticket = _lock_ticket(workspace.id, ticket_id)
    if ticket.assignee_id != current_user.id and role != WORKSPACE_ROLE_ADMIN:
        abort(HTTP_FORBIDDEN, "Only the assigned remediator or workspace administrator can request an extension")
    if ticket.status == RemediationTicket.STATUS_CLOSED:
        abort(HTTP_CONFLICT, "Cannot request an extension for a closed ticket")
    if requested_due_date <= ticket.due_date:
        abort(HTTP_BAD_REQUEST, "requested_due_date must be later than the current due_date")

    existing_pending = (
        db.session.query(TicketExtensionRequest.id)
        .filter_by(
            ticket_id=ticket.id,
            workspace_id=workspace.id,
            status=TicketExtensionRequest.STATUS_PENDING,
        )
        .first()
    )
    if existing_pending is not None:
        abort(HTTP_CONFLICT, "A pending extension request already exists for this ticket")

    ext = TicketExtensionRequest(
        ticket_id=ticket.id,
        workspace_id=workspace.id,
        requested_by_id=current_user.id,
        requested_by_username=current_user.username,
        old_due_date=ticket.due_date,
        requested_due_date=requested_due_date,
        reason=reason,
        status=TicketExtensionRequest.STATUS_PENDING,
        create_date=datetime.utcnow(),
    )
    db.session.add(ext)
    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_CREATED)


@remediation_tickets_api.route(
    '/v3/ws/<workspace_name>/tickets/<int:ticket_id>/extensions/<int:ext_id>/approve',
    methods=['POST'],
)
def approve_ticket_extension(workspace_name, ticket_id, ext_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()

    ticket = _lock_ticket(workspace.id, ticket_id)
    ext = (
        db.session.query(TicketExtensionRequest)
        .filter_by(id=ext_id, ticket_id=ticket.id, workspace_id=workspace.id)
        .with_for_update()
        .first()
    )
    if ext is None:
        abort(HTTP_NOT_FOUND, "Extension request not found")

    can_approve = (
        (ticket.reviewer_id == current_user.id and role in (WORKSPACE_ROLE_REVIEWER, WORKSPACE_ROLE_ADMIN))
        or role == WORKSPACE_ROLE_ADMIN
    )
    if not can_approve:
        abort(HTTP_FORBIDDEN, "Only the assigned reviewer or workspace administrator can approve extensions")
    if ext.requested_by_id == current_user.id:
        abort(HTTP_FORBIDDEN, "Requester cannot approve their own extension request")
    if ext.status != TicketExtensionRequest.STATUS_PENDING:
        abort(HTTP_CONFLICT, f"Cannot approve extension request from status '{ext.status}'")
    if ticket.status == RemediationTicket.STATUS_CLOSED:
        abort(HTTP_CONFLICT, "Cannot approve extension for a closed ticket")
    _check_version(ticket, payload)

    now = datetime.utcnow()
    ext.status = TicketExtensionRequest.STATUS_APPROVED
    ext.reviewed_by_id = current_user.id
    ext.reviewed_by_username = current_user.username
    ext.reviewed_at = now
    ext.review_note = note or "批准延期"
    ticket.due_date = ext.requested_due_date
    ticket.version += 1
    ticket.update_user = current_user

    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_OK)


@remediation_tickets_api.route(
    '/v3/ws/<workspace_name>/tickets/<int:ticket_id>/extensions/<int:ext_id>/reject',
    methods=['POST'],
)
def reject_ticket_extension(workspace_name, ticket_id, ext_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    note = (payload.get('note') or '').strip()
    if not note:
        abort(HTTP_BAD_REQUEST, "Rejection reason is required")

    ticket = _lock_ticket(workspace.id, ticket_id)
    ext = (
        db.session.query(TicketExtensionRequest)
        .filter_by(id=ext_id, ticket_id=ticket.id, workspace_id=workspace.id)
        .with_for_update()
        .first()
    )
    if ext is None:
        abort(HTTP_NOT_FOUND, "Extension request not found")

    can_reject = (
        (ticket.reviewer_id == current_user.id and role in (WORKSPACE_ROLE_REVIEWER, WORKSPACE_ROLE_ADMIN))
        or role == WORKSPACE_ROLE_ADMIN
    )
    if not can_reject:
        abort(HTTP_FORBIDDEN, "Only the assigned reviewer or workspace administrator can reject extensions")
    if ext.requested_by_id == current_user.id:
        abort(HTTP_FORBIDDEN, "Requester cannot reject their own extension request")
    if ext.status != TicketExtensionRequest.STATUS_PENDING:
        abort(HTTP_CONFLICT, f"Cannot reject extension request from status '{ext.status}'")

    now = datetime.utcnow()
    ext.status = TicketExtensionRequest.STATUS_REJECTED
    ext.reviewed_by_id = current_user.id
    ext.reviewed_by_username = current_user.username
    ext.reviewed_at = now
    ext.review_note = note

    db.session.commit()
    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_OK)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>/retest-reports', methods=['POST'])
def submit_ticket_retest_report(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)
    if role != WORKSPACE_ROLE_REMEDIATOR:
        abort(HTTP_FORBIDDEN, "Only the assigned remediator can submit a retest report")

    # Check ownership before reading the upload, then lock and recheck at write time.
    owner = RemediationTicket.query.filter_by(id=ticket_id, workspace_id=workspace.id).with_entities(
        RemediationTicket.assignee_id,
    ).first_or_404()
    if owner.assignee_id != current_user.id:
        abort(HTTP_FORBIDDEN, "Only the assigned remediator can submit a retest report")
    try:
        upload = validate_file(request)
    except FileNotFoundError:
        abort(HTTP_BAD_REQUEST, "Missing report file")
    except ValidationError:
        abort(HTTP_FORBIDDEN, "Invalid CSRF token.")
    filename = (upload.filename or '').replace('\\', '/').rsplit('/', 1)[-1].strip()
    if not filename or len(filename) > 255 or any(ord(char) < 32 or ord(char) == 127 for char in filename):
        abort(HTTP_BAD_REQUEST, "Invalid report filename")
    content = upload.stream.read(MAX_RETEST_REPORT_BYTES + 1)
    if not content:
        abort(HTTP_BAD_REQUEST, "Empty retest report")
    if len(content) > MAX_RETEST_REPORT_BYTES:
        abort(HTTP_REQUEST_ENTITY_TOO_LARGE, "Retest report must be at most 20 MiB")

    ticket = _lock_ticket(workspace.id, ticket_id)
    if ticket.assignee_id != current_user.id:
        abort(HTTP_FORBIDDEN, "Only the assigned remediator can submit a retest report")
    if ticket.status == RemediationTicket.STATUS_CLOSED:
        abort(HTTP_CONFLICT, "Cannot submit a retest report for a closed ticket")
    db.session.add(TicketRetestReport(
        ticket_id=ticket.id,
        filename=filename,
        content=content,
        submitted_by_id=current_user.id,
        submitted_by_username=current_user.username,
    ))
    db.session.commit()
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_CREATED)


@remediation_tickets_api.route(
    '/v3/ws/<workspace_name>/tickets/<int:ticket_id>/retest-reports/<int:report_id>',
    methods=['GET'],
)
def download_ticket_retest_report(workspace_name, ticket_id, report_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    ticket = RemediationTicket.query.filter_by(id=ticket_id, workspace_id=workspace.id).first_or_404()
    if role != WORKSPACE_ROLE_ADMIN and current_user.id not in (ticket.assignee_id, ticket.reviewer_id):
        abort(HTTP_FORBIDDEN, "Only ticket participants or an administrator can download retest reports")
    report = TicketRetestReport.query.filter_by(id=report_id, ticket_id=ticket.id).first_or_404()
    response = send_file(
        BytesIO(report.content), download_name=report.filename, as_attachment=True,
        mimetype='application/octet-stream', max_age=0,
    )
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@remediation_tickets_api.route('/v3/ws/<workspace_name>/tickets/<int:ticket_id>/retests', methods=['POST'])
def link_ticket_retest(workspace_name, ticket_id):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    command_id = payload.get('command_id')
    report_id = payload.get('report_id')
    result = (payload.get('result') or '').strip()
    note = (payload.get('note') or '').strip()

    source_id = report_id if report_id is not None else command_id
    if ((command_id is None) == (report_id is None)) or type(source_id) is not int:
        abort(HTTP_BAD_REQUEST, "Select exactly one imported command or ticket retest report")
    if result not in TicketRetestLink.RESULTS:
        abort(HTTP_BAD_REQUEST, f"Invalid retest result: {result}")

    ticket = _lock_ticket(workspace.id, ticket_id)
    can_link = (
        (ticket.reviewer_id == current_user.id and role in (WORKSPACE_ROLE_REVIEWER, WORKSPACE_ROLE_ADMIN))
        or role == WORKSPACE_ROLE_ADMIN
    )
    if not can_link:
        abort(HTTP_FORBIDDEN, "Only the assigned reviewer or workspace administrator can link retest results")

    if report_id is not None:
        if ticket.reviewer_id != current_user.id:
            abort(HTTP_FORBIDDEN, "Only the assigned reviewer can link submitted retest reports")
        TicketRetestReport.query.filter_by(id=report_id, ticket_id=ticket.id).first_or_404()
    else:
        cmd = Command.query.filter_by(id=command_id, workspace_id=workspace.id).first()
        if cmd is None:
            abort(HTTP_NOT_FOUND, "Imported command not found in this workspace")
        if cmd.import_source != 'report' or cmd.report_import_status is None:
            abort(HTTP_BAD_REQUEST, "Only verified completed report imports can be linked as retest results")
        if cmd.report_import_status == Command.REPORT_IMPORT_FAILED or (cmd.command or '').strip().lower() == 'error':
            abort(HTTP_BAD_REQUEST, "Cannot link a failed report import as a retest result")
        if cmd.report_import_status != Command.REPORT_IMPORT_SUCCEEDED or cmd.end_date is None:
            abort(HTTP_BAD_REQUEST, "Cannot link an in-progress report import as a retest result")

    evidence_ids = _validate_evidence_ids(ticket.vulnerability_id, payload.get('evidence_attachment_ids', []))

    link = TicketRetestLink(
        ticket_id=ticket.id,
        workspace_id=workspace.id,
        command_id=command_id,
        report_id=report_id,
        result=result,
        note=note,
        evidence_attachment_ids=evidence_ids,
        actor_id=current_user.id,
        actor_username=current_user.username,
        created_at=datetime.utcnow(),
    )
    db.session.add(link)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        abort(HTTP_CONFLICT, "This retest report is already linked to the ticket" if report_id is not None
              else "This imported command is already linked to the ticket")

    db.session.refresh(ticket)
    return make_response(jsonify(_serialize_ticket(ticket, include_detail=True)), HTTP_CREATED)


@remediation_tickets_api.route('/v3/ws/<workspace_name>/todos', methods=['GET'])
def list_workspace_todos(workspace_name):
    workspace = get_workspace(workspace_name)
    role = require_workspace_access(workspace)

    due_soon_hours = request.args.get('due_soon_hours', default=72, type=int)
    if due_soon_hours is None or due_soon_hours < 1 or due_soon_hours > 720:
        due_soon_hours = 72

    now = datetime.utcnow()
    soon_cutoff = now + timedelta(hours=due_soon_hours)

    ticket_query = (
        db.session.query(RemediationTicket)
        .options(
            joinedload(RemediationTicket.workspace),
            joinedload(RemediationTicket.vulnerability),
            joinedload(RemediationTicket.assignee),
            joinedload(RemediationTicket.reviewer),
            joinedload(RemediationTicket.creator),
        )
        .filter(
            RemediationTicket.workspace_id == workspace.id,
            RemediationTicket.status != RemediationTicket.STATUS_CLOSED,
        )
    )
    if role == WORKSPACE_ROLE_REMEDIATOR:
        ticket_query = ticket_query.filter(RemediationTicket.assignee_id == current_user.id)
    elif role == WORKSPACE_ROLE_REVIEWER:
        ticket_query = ticket_query.filter(RemediationTicket.reviewer_id == current_user.id)

    active_tickets = ticket_query.order_by(RemediationTicket.due_date.asc()).all()

    overdue = []
    due_soon = []
    pending_review = []
    for t in active_tickets:
        serialized = _serialize_ticket(t, include_detail=False)
        if t.due_date < now:
            overdue.append(serialized)
        elif t.due_date <= soon_cutoff:
            due_soon.append(serialized)
        if t.status == RemediationTicket.STATUS_IN_REVIEW:
            if role == WORKSPACE_ROLE_ADMIN or t.reviewer_id == current_user.id:
                pending_review.append(serialized)

    ext_query = (
        db.session.query(TicketExtensionRequest)
        .join(RemediationTicket, RemediationTicket.id == TicketExtensionRequest.ticket_id)
        .filter(
            TicketExtensionRequest.workspace_id == workspace.id,
            TicketExtensionRequest.status == TicketExtensionRequest.STATUS_PENDING,
        )
    )
    if role == WORKSPACE_ROLE_REMEDIATOR:
        ext_query = ext_query.filter(TicketExtensionRequest.requested_by_id == current_user.id)
    elif role == WORKSPACE_ROLE_REVIEWER:
        ext_query = ext_query.filter(RemediationTicket.reviewer_id == current_user.id)
    pending_extensions = [
        {
            **_serialize_extension(ext),
            'ticket_title': ext.ticket.title if ext.ticket else '',
        }
        for ext in ext_query.order_by(TicketExtensionRequest.id.desc()).all()
    ]

    exc_query = (
        db.session.query(VulnerabilityException)
        .options(joinedload(VulnerabilityException.vulnerability), joinedload(VulnerabilityException.host))
        .filter(
            VulnerabilityException.workspace_id == workspace.id,
            VulnerabilityException.status == VulnerabilityException.STATUS_PENDING,
        )
    )
    if role == WORKSPACE_ROLE_REMEDIATOR:
        exc_query = exc_query.filter(VulnerabilityException.requested_by_id == current_user.id)
    pending_exceptions = [
        {
            'id': exc.id,
            'exception_type': exc.exception_type,
            'scope_type': exc.scope_type,
            'vulnerability_id': exc.vulnerability_id,
            'vulnerability_name': exc.vulnerability.name if exc.vulnerability else '',
            'host_ip': exc.host.ip if exc.host else '',
            'business_unit': exc.business_unit or '',
            'match_vuln_name': exc.match_vuln_name or '',
            'reason': exc.reason,
            'expires_at': _iso_utc(exc.expires_at),
            'requested_by_username': exc.requested_by_username,
        }
        for exc in exc_query.order_by(VulnerabilityException.id.desc()).all()
    ]

    return make_response(
        jsonify({
            'role': role,
            'due_soon_hours': due_soon_hours,
            'summary': {
                'overdue': len(overdue),
                'due_soon': len(due_soon),
                'pending_review': len(pending_review),
                'pending_extensions': len(pending_extensions),
                'pending_exceptions': len(pending_exceptions),
                'total': (
                    len(overdue)
                    + len(due_soon)
                    + len(pending_review)
                    + len(pending_extensions)
                    + len(pending_exceptions)
                ),
            },
            'overdue': overdue,
            'due_soon': due_soon,
            'pending_review': pending_review,
            'pending_extensions': pending_extensions,
            'pending_exceptions': pending_exceptions,
        }),
        HTTP_OK,
    )
