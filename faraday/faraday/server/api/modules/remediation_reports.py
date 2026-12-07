"""
Business-unit remediation summary report and filtered CSV ledger export for VulnGuard P1.
"""
import csv
import io
from datetime import datetime, timezone
from http.client import OK as HTTP_OK

from flask import Blueprint, Response, jsonify, make_response, request
from sqlalchemy import func
from sqlalchemy.orm import joinedload, selectinload

from faraday.server.api.base import get_workspace
from faraday.server.api.modules.vuln_exceptions import (
    exception_matches_vuln,
    get_effective_exceptions_for_workspace,
)
from faraday.server.models import (
    Command,
    CommandObject,
    Host,
    RemediationTicket,
    Service,
    VulnerabilityGeneric,
    db,
)
from faraday.server.utils.vulnguard_rbac import require_workspace_access

remediation_reports_api = Blueprint('remediation_reports_api', __name__)

UNASSIGNED_BUSINESS_UNIT = '未归属业务系统'

REPORT_CRITERIA = {
    'business_unit_source': '按漏洞关联主机（含服务所属主机）的 Host.business_unit 归属汇总，未填写归入「未归属业务系统」',
    'pending_remediation': '漏洞状态为 open 或 re-opened，且未命中当前有效的白名单/豁免记录',
    'overdue': '存在未关闭整改工单且当前时间已超过工单截止时间（due_date）',
    'closed': '漏洞状态为 closed，或最新关联整改工单状态为 closed',
    'recurring': '漏洞状态为 re-opened，或状态历史中存在已关闭后重新打开，或被多次已完成的报告导入重复检出（不计入工单退回与普通活动）',
    'exempted': '命中同工作区且已审批通过、未过期的白名单/误报/不可整改记录',
}


def _iso_utc(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value is not None else None


def _build_report_data(workspace, business_unit_filter=None, severity_filter=None, status_filter=None):
    now = datetime.utcnow()
    vulns = (
        db.session.query(VulnerabilityGeneric)
        .options(
            joinedload(VulnerabilityGeneric.host).joinedload(Host.asset_owner),
            joinedload(VulnerabilityGeneric.service).joinedload(Service.host).joinedload(Host.asset_owner),
            selectinload(VulnerabilityGeneric.status_history),
        )
        .filter(VulnerabilityGeneric.workspace_id == workspace.id)
        .order_by(VulnerabilityGeneric.id.desc())
        .all()
    )

    tickets = (
        db.session.query(RemediationTicket)
        .options(
            joinedload(RemediationTicket.assignee),
            joinedload(RemediationTicket.reviewer),
            selectinload(RemediationTicket.retest_links),
        )
        .filter(RemediationTicket.workspace_id == workspace.id)
        .order_by(RemediationTicket.id.asc())
        .all()
    )
    latest_ticket_by_vuln = {}
    for t in tickets:
        latest_ticket_by_vuln[t.vulnerability_id] = t

    report_cmd_counts = dict(
        db.session.query(
            CommandObject.object_id,
            func.count(func.distinct(CommandObject.command_id)),
        )
        .join(Command, Command.id == CommandObject.command_id)
        .filter(
            CommandObject.workspace_id == workspace.id,
            CommandObject.object_type == 'vulnerability',
            Command.workspace_id == workspace.id,
            Command.import_source == 'report',
            Command.report_import_status == Command.REPORT_IMPORT_SUCCEEDED,
            Command.end_date.isnot(None),
            func.lower(Command.command) != 'error',
        )
        .group_by(CommandObject.object_id)
        .all()
    )

    effective_exceptions = get_effective_exceptions_for_workspace(workspace.id, now=now)

    groups = {}
    ledger = []
    totals = {
        'total_vulns': 0,
        'pending_remediation': 0,
        'overdue': 0,
        'closed': 0,
        'recurring': 0,
        'exempted': 0,
    }

    for v in vulns:
        host = v.host or (v.service.host if getattr(v, 'service', None) else None)
        bu = (host.business_unit or '').strip() if host else ''
        bu_label = bu or UNASSIGNED_BUSINESS_UNIT

        if business_unit_filter and bu_label != business_unit_filter:
            continue
        if severity_filter and v.severity != severity_filter:
            continue
        if status_filter and v.status != status_filter:
            continue

        matched_exc = next(
            (exc for exc in effective_exceptions if exception_matches_vuln(exc, v, host=host)),
            None,
        )
        ticket = latest_ticket_by_vuln.get(v.id)

        is_exempted = matched_exc is not None
        is_closed = (v.status == 'closed') or (ticket is not None and ticket.status == RemediationTicket.STATUS_CLOSED)
        is_pending = (v.status in ('open', 're-opened')) and not is_exempted and not is_closed
        is_overdue = (
            ticket is not None
            and ticket.status != RemediationTicket.STATUS_CLOSED
            and ticket.due_date < now
        )

        # Recurring detection: re-opened status, closed->re-opened/open history, rejected ticket, or multi-command detection
        reopened_in_history = False
        history = list(v.status_history or [])
        if len(history) >= 2:
            # status_history is ordered desc by change_date
            statuses_chrono = [h.status for h in reversed(history)]
            seen_closed = False
            for st in statuses_chrono:
                if st == 'closed':
                    seen_closed = True
                elif seen_closed and st in ('open', 're-opened'):
                    reopened_in_history = True
                    break

        is_recurring = (
            v.status == 're-opened'
            or reopened_in_history
            or report_cmd_counts.get(v.id, 0) > 1
        )

        latest_retest = None
        if ticket and ticket.retest_links:
            latest_retest = ticket.retest_links[-1]

        group = groups.setdefault(
            bu_label,
            {
                'business_unit': bu_label,
                'total_vulns': 0,
                'pending_remediation': 0,
                'overdue': 0,
                'closed': 0,
                'recurring': 0,
                'exempted': 0,
            },
        )
        group['total_vulns'] += 1
        totals['total_vulns'] += 1
        if is_pending:
            group['pending_remediation'] += 1
            totals['pending_remediation'] += 1
        if is_overdue:
            group['overdue'] += 1
            totals['overdue'] += 1
        if is_closed:
            group['closed'] += 1
            totals['closed'] += 1
        if is_recurring:
            group['recurring'] += 1
            totals['recurring'] += 1
        if is_exempted:
            group['exempted'] += 1
            totals['exempted'] += 1

        ledger.append({
            'vulnerability_id': v.id,
            'vulnerability_name': v.name,
            'vulnerability_type': v.type,
            'severity': v.severity,
            'status': v.status,
            'host_id': host.id if host else None,
            'host_ip': host.ip if host else '',
            'business_unit': bu_label,
            'asset_owner': host.asset_owner.username if (host and host.asset_owner) else '',
            'ticket_id': ticket.id if ticket else None,
            'ticket_status': ticket.status if ticket else '',
            'assignee': ticket.assignee.username if (ticket and ticket.assignee) else '',
            'reviewer': ticket.reviewer.username if (ticket and ticket.reviewer) else '',
            'due_date': _iso_utc(ticket.due_date) if ticket else None,
            'is_pending': is_pending,
            'is_overdue': is_overdue,
            'is_closed': is_closed,
            'is_recurring': is_recurring,
            'is_exempted': is_exempted,
            'exception_type': matched_exc.exception_type if matched_exc else '',
            'exception_expires_at': _iso_utc(matched_exc.expires_at) if matched_exc else None,
            'latest_retest_result': latest_retest.result if latest_retest else '',
            'update_date': _iso_utc(v.update_date),
        })

    summary_rows = sorted(groups.values(), key=lambda r: (-r['overdue'], -r['pending_remediation'], r['business_unit']))
    return {
        'workspace': workspace.name,
        'generated_at': _iso_utc(now),
        'criteria': REPORT_CRITERIA,
        'totals': totals,
        'by_business_unit': summary_rows,
        'ledger': ledger,
        'count': len(ledger),
    }


@remediation_reports_api.route('/v3/ws/<workspace_name>/reports/remediation', methods=['GET'])
def get_remediation_report(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    business_unit_filter = (request.args.get('business_unit') or '').strip() or None
    severity_filter = (request.args.get('severity') or '').strip() or None
    status_filter = (request.args.get('status') or '').strip() or None
    export_csv = request.args.get('export_csv', '').lower() == 'true'

    report = _build_report_data(
        workspace,
        business_unit_filter=business_unit_filter,
        severity_filter=severity_filter,
        status_filter=status_filter,
    )

    if export_csv:
        buf = io.StringIO()
        buf.write('\ufeff')  # UTF-8 BOM for Excel Chinese compatibility
        writer = csv.writer(buf)
        writer.writerow([
            '漏洞ID', '漏洞名称', '漏洞类型', '严重等级', '漏洞状态',
            '资产IP', '业务归属', '资产责任人',
            '工单ID', '工单状态', '整改人', '复核人', '截止时间(UTC)',
            '待整改', '已超期', '已关闭', '重复出现', '有效白名单',
            '白名单类型', '白名单到期(UTC)', '最近复测结果', '更新时间(UTC)',
        ])
        for row in report['ledger']:
            writer.writerow([
                row['vulnerability_id'],
                row['vulnerability_name'],
                row['vulnerability_type'],
                row['severity'],
                row['status'],
                row['host_ip'],
                row['business_unit'],
                row['asset_owner'],
                row['ticket_id'] or '',
                row['ticket_status'],
                row['assignee'],
                row['reviewer'],
                row['due_date'] or '',
                '是' if row['is_pending'] else '否',
                '是' if row['is_overdue'] else '否',
                '是' if row['is_closed'] else '否',
                '是' if row['is_recurring'] else '否',
                '是' if row['is_exempted'] else '否',
                row['exception_type'],
                row['exception_expires_at'] or '',
                row['latest_retest_result'],
                row['update_date'] or '',
            ])
        filename = f"VulnGuard-remediation-{workspace.name}.csv"
        return Response(
            buf.getvalue(),
            status=HTTP_OK,
            mimetype='text/csv; charset=utf-8',
            headers={'Content-Disposition': f'attachment; filename="{filename}"'},
        )

    return make_response(jsonify(report), HTTP_OK)
