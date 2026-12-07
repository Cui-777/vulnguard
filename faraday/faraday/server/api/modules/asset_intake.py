"""
Asset & service idempotent intake/import and unassigned asset claiming endpoints for VulnGuard P1.
"""
from http.client import (
    BAD_REQUEST as HTTP_BAD_REQUEST,
    NOT_FOUND as HTTP_NOT_FOUND,
    OK as HTTP_OK,
)

from flask import Blueprint, abort, jsonify, make_response, request
from flask_login import current_user
from sqlalchemy.exc import IntegrityError

from faraday.server.api.base import get_workspace
from faraday.server.debouncer import (
    debounce_workspace_host_count,
    debounce_workspace_service_count,
    debounce_workspace_update,
)
from faraday.server.models import Host, Hostname, Service, User, db
from faraday.server.utils.database import get_or_create
from faraday.server.utils.vulnguard_rbac import (
    get_workspace_member_role,
    require_workspace_admin,
    require_workspace_writable,
)

asset_intake_api = Blueprint('asset_intake_api', __name__)


def _validate_owner_id(workspace, owner_id):
    if owner_id is None:
        return None
    if not isinstance(owner_id, int) or isinstance(owner_id, bool):
        raise ValueError("asset_owner_id must be an integer")
    owner = db.session.query(User).filter_by(id=owner_id, active=True).first()
    if owner is None or get_workspace_member_role(workspace, user=owner) is None:
        raise ValueError("Asset owner must be an active member of this workspace")
    return owner.id


def _upsert_host_and_services(workspace, item: dict):
    ip = (item.get('ip') or '').strip()
    if not ip:
        raise ValueError("ip is required")
    if len(ip) > 255:
        raise ValueError("ip is too long")

    os_name = (item.get('os') or '').strip()
    description = (item.get('description') or '').strip()
    business_unit = (item.get('business_unit') or '').strip()
    owner_id = _validate_owner_id(workspace, item.get('asset_owner_id'))

    raw_hostnames = item.get('hostnames') or []
    if isinstance(raw_hostnames, str):
        hostnames = [h.strip() for h in raw_hostnames.replace(';', ',').split(',') if h.strip()]
    elif isinstance(raw_hostnames, list):
        hostnames = [str(h).strip() for h in raw_hostnames if str(h).strip()]
    else:
        raise ValueError("hostnames must be a list or comma-separated string")

    raw_services = item.get('services') or []
    if not isinstance(raw_services, list):
        raise ValueError("services must be a list")

    created_host = False
    updated_host = False
    host = (
        db.session.query(Host)
        .filter_by(workspace_id=workspace.id, ip=ip)
        .with_for_update()
        .first()
    )
    if host is None:
        host = Host(
            ip=ip,
            os=os_name or 'unknown',
            description=description,
            business_unit=business_unit,
            asset_owner_id=owner_id,
            workspace=workspace,
            creator=current_user,
            update_user=current_user,
        )
        db.session.add(host)
        db.session.flush()
        created_host = True
    else:
        changed = False
        if os_name and host.os != os_name:
            host.os = os_name
            changed = True
        if description and host.description != description:
            host.description = description
            changed = True
        if 'business_unit' in item and business_unit != (host.business_unit or ''):
            host.business_unit = business_unit
            changed = True
        if 'asset_owner_id' in item and owner_id != host.asset_owner_id:
            host.asset_owner_id = owner_id
            changed = True
        if changed:
            host.update_user = current_user
            updated_host = True

    for name in dict.fromkeys(hostnames):
        get_or_create(db.session, Hostname, name=name, host=host, workspace=workspace)

    created_services = 0
    updated_services = 0
    for svc_item in raw_services:
        if not isinstance(svc_item, dict):
            raise ValueError("Each service entry must be an object")
        raw_port = svc_item.get('port')
        try:
            port = int(raw_port)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid service port: {raw_port}") from exc
        if port < 1 or port > 65535:
            raise ValueError(f"Service port out of range (1-65535): {port}")
        protocol = (svc_item.get('protocol') or 'tcp').strip().lower()
        svc_name = (svc_item.get('name') or f'port-{port}').strip()
        version = (svc_item.get('version') or '').strip()
        svc_desc = (svc_item.get('description') or '').strip()
        svc_status = (svc_item.get('status') or 'open').strip().lower()
        if svc_status not in Service.STATUSES:
            raise ValueError(f"Invalid service status: {svc_status}")

        svc = (
            db.session.query(Service)
            .filter_by(
                workspace_id=workspace.id,
                host_id=host.id,
                port=port,
                protocol=protocol,
            )
            .with_for_update()
            .first()
        )
        if svc is None:
            svc = Service(
                name=svc_name,
                port=port,
                protocol=protocol,
                version=version,
                description=svc_desc,
                status=svc_status,
                host=host,
                workspace=workspace,
                creator=current_user,
                update_user=current_user,
            )
            db.session.add(svc)
            db.session.flush()
            created_services += 1
        else:
            svc_changed = False
            if svc_name and svc.name != svc_name:
                svc.name = svc_name
                svc_changed = True
            if version and svc.version != version:
                svc.version = version
                svc_changed = True
            if svc_desc and svc.description != svc_desc:
                svc.description = svc_desc
                svc_changed = True
            if svc.status != svc_status:
                svc.status = svc_status
                svc_changed = True
            if svc_changed:
                svc.update_user = current_user
                updated_services += 1

    return created_host, updated_host, created_services, updated_services


@asset_intake_api.route('/v3/ws/<workspace_name>/assets/import', methods=['POST'])
def import_assets(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_admin(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    items = payload.get('items')
    if not isinstance(items, list) or not items:
        abort(HTTP_BAD_REQUEST, "items must be a non-empty list")
    if len(items) > 500:
        abort(HTTP_BAD_REQUEST, "Maximum 500 asset records per import batch")

    created_hosts = 0
    updated_hosts = 0
    created_services = 0
    updated_services = 0
    skipped = 0
    errors = []

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append({'index': idx, 'ip': '', 'error': 'Item must be an object'})
            continue
        ip_label = str(item.get('ip') or '').strip()
        try:
            with db.session.begin_nested():
                ch, uh, cs, us = _upsert_host_and_services(workspace, item)
            if ch:
                created_hosts += 1
            elif uh:
                updated_hosts += 1
            else:
                skipped += 1
            created_services += cs
            updated_services += us
        except IntegrityError:
            # Concurrent insert on the same (ip, workspace_id) or service key: retry once as update
            try:
                with db.session.begin_nested():
                    ch, uh, cs, us = _upsert_host_and_services(workspace, item)
                if ch:
                    created_hosts += 1
                elif uh:
                    updated_hosts += 1
                else:
                    skipped += 1
                created_services += cs
                updated_services += us
            except Exception as retry_err:
                errors.append({'index': idx, 'ip': ip_label, 'error': str(retry_err)})
        except Exception as err:
            errors.append({'index': idx, 'ip': ip_label, 'error': str(err)})

    db.session.commit()
    debounce_workspace_update(workspace_name)
    debounce_workspace_host_count(workspace_name=workspace_name)
    debounce_workspace_service_count(workspace_name=workspace_name)

    return make_response(
        jsonify({
            'created_hosts': created_hosts,
            'updated_hosts': updated_hosts,
            'created_services': created_services,
            'updated_services': updated_services,
            'skipped': skipped,
            'error_count': len(errors),
            'errors': errors,
        }),
        HTTP_OK,
    )


@asset_intake_api.route('/v3/ws/<workspace_name>/hosts/claim', methods=['POST'])
def claim_hosts(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_admin(workspace)
    require_workspace_writable(workspace)

    payload = request.get_json(silent=True) or {}
    host_ids = payload.get('host_ids')
    business_unit = (payload.get('business_unit') or '').strip()
    raw_owner_id = payload.get('asset_owner_id')

    if not isinstance(host_ids, list) or not host_ids or not all(
        isinstance(i, int) and not isinstance(i, bool) for i in host_ids
    ):
        abort(HTTP_BAD_REQUEST, "host_ids must be a non-empty list of integers")
    if not business_unit and raw_owner_id is None:
        abort(HTTP_BAD_REQUEST, "Either business_unit or asset_owner_id must be provided")

    try:
        owner_id = _validate_owner_id(workspace, raw_owner_id)
    except ValueError as err:
        abort(HTTP_BAD_REQUEST, str(err))

    deduped_ids = list(dict.fromkeys(host_ids))
    hosts = (
        db.session.query(Host)
        .filter(Host.workspace_id == workspace.id, Host.id.in_(deduped_ids))
        .with_for_update()
        .all()
    )
    found_ids = {h.id for h in hosts}
    missing = [hid for hid in deduped_ids if hid not in found_ids]
    if missing:
        abort(HTTP_NOT_FOUND, f"Hosts not found in this workspace: {missing}")

    for host in hosts:
        if business_unit:
            host.business_unit = business_unit
        if 'asset_owner_id' in payload:
            host.asset_owner_id = owner_id
        host.update_user = current_user

    db.session.commit()
    debounce_workspace_update(workspace_name)
    return make_response(
        jsonify({
            'claimed': len(hosts),
            'host_ids': [h.id for h in hosts],
        }),
        HTTP_OK,
    )
