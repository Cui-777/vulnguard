"""Exercise P0 APIs against a disposable VulnGuard instance using synthetic data."""

import argparse
from datetime import datetime, timedelta, timezone
import os
import secrets
from uuid import uuid4

from acceptance import Session


def request(api, method, path, expected, **kwargs):
    headers = {'X-CSRFToken': api.csrf_token} if api.csrf_token else {}
    response = api.request(method, '/_api' + path, headers=headers, **kwargs)
    if response.status != expected:
        raise AssertionError(f'{method} {path}: expected HTTP {expected}, got {response.status}')
    return response.json


def login(base, username, password):
    api = Session(base)
    request(api, 'POST', '/login', 200, body={'email': username, 'password': password})
    api.csrf_token = request(api, 'GET', '/session', 200)['csrf_token']
    return api


def create_fixture(admin, workspace, ip):
    request(admin, 'POST', '/v3/ws', 201, body={'name': workspace})
    path = f'/v3/ws/{workspace}'
    host = request(admin, 'POST', f'{path}/hosts', 201, body={
        'ip': ip, 'description': 'Synthetic host', 'os': 'unknown', 'hostnames': [],
    })
    vuln = request(admin, 'POST', f'{path}/vulns', 201, body={
        'name': 'Synthetic finding', 'severity': 'low', 'description': 'Synthetic remediation',
        'status': 'open', 'type': 'Vulnerability', 'parent': host['id'], 'parent_type': 'Host',
    })
    return path, host['id'], vuln['id']


def upload_evidence(api, vuln_path, filename, expected=200):
    request(api, 'POST', f'{vuln_path}/attachment', expected,
            form={'csrf_token': api.csrf_token},
            files={'file': (filename, b'Synthetic acceptance evidence')})


def verify_password(base, username, old_password):
    api = login(base, username, old_password)
    new_password = f'Fresh!83{secrets.token_hex(8)}'
    payload = {
        'password': old_password, 'new_password': new_password,
        'new_password_confirm': new_password, 'csrf_token': api.csrf_token,
    }
    request(api, 'POST', '/change', 400, body={**payload, 'password': 'Wrong!Example43'})
    request(api, 'GET', '/v3/ws', 200)
    request(api, 'POST', '/change', 200, body=payload)
    request(api, 'GET', '/v3/ws', 401)
    return login(base, username, new_password)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', required=True, help='URL of the disposable VulnGuard server')
    parser.add_argument('--user', default='faraday')
    args = parser.parse_args()
    if not (admin_password := os.environ.get('VG_P0_VERIFY_PASSWORD')):
        parser.error('Set VG_P0_VERIFY_PASSWORD to the disposable instance administrator password.')

    admin = login(args.base, args.user, admin_password)
    suffix = uuid4().hex[:8]
    a, host_id, vuln_id = create_fixture(admin, f'p0_a_{suffix}', '192.0.2.44')
    b, _, other_vuln_id = create_fixture(admin, f'p0_b_{suffix}', '192.0.2.45')
    vuln_path = f'{a}/vulns/{vuln_id}'
    other_vuln_path = f'{b}/vulns/{other_vuln_id}'
    upload_evidence(admin, vuln_path, 'original.txt')
    upload_evidence(admin, other_vuln_path, 'unrelated.txt')
    evidence = request(admin, 'GET', f'{vuln_path}/attachment', 200)
    request(admin, 'PATCH', vuln_path, 200, body={
        'name': 'Edited finding', 'severity': 'low', 'status': 'open',
        'desc': 'Edited synthetic description', 'resolution': 'Review the evidence',
    })
    assert request(admin, 'GET', f'{vuln_path}/attachment', 200) == evidence
    print('PASS: editing preserves the original evidence')

    accounts = {}
    initial_password = f'Initial!42{secrets.token_hex(8)}'
    users_path = '/v3/vulnguard/users'
    for workspace, role in ((a, 'remediator'), (a, 'reviewer'), (b, 'admin')):
        username = f'p0_{role}_{suffix}'
        account = request(admin, 'POST', users_path, 201, body={
            'username': username, 'email': f'{username}@example.test',
            'password': initial_password, 'role': 'client',
        })
        request(admin, 'POST', f'{workspace}/members', 201,
                body={'user_id': account['id'], 'role': role})
        accounts[role] = account

    remediator_account = accounts['remediator']
    reviewer_account = accounts['reviewer']
    outsider_account = accounts['admin']
    remediator = verify_password(args.base, remediator_account['username'], initial_password)
    reviewer = login(args.base, reviewer_account['username'], initial_password)
    outsider = login(args.base, outsider_account['username'], initial_password)
    print('PASS: wrong password is rejected and successful password change revokes the session')

    asset_path = f'{a}/hosts/{host_id}'
    owner = {'business_unit': 'Synthetic business unit', 'asset_owner_id': remediator_account['id']}
    request(admin, 'PATCH', asset_path, 200, body=owner)
    asset = request(admin, 'GET', asset_path, 200)
    assert all(asset[key] == value for key, value in owner.items())
    request(admin, 'PATCH', asset_path, 400, body={'asset_owner_id': outsider_account['id']})
    request(remediator, 'PATCH', asset_path, 403, body=owner)
    request(remediator, 'PATCH', vuln_path, 403, body={'status': 'closed'})
    request(remediator, 'POST', f'{a}/members', 403,
            body={'user_id': outsider_account['id'], 'role': 'admin'})
    for page in ('hosts', 'vulns', 'credential', 'members', 'tickets'):
        request(outsider, 'GET', f'{a}/{page}', 403)
    request(remediator, 'GET', '/v3/agents', 403)
    request(outsider, 'GET', f'{b}/vulns/{vuln_id}/attachment', 404)
    print('PASS: ownership, member permissions and workspace boundaries')

    tickets_path = f'{a}/tickets'
    ticket_form = {
        'vulnerability_id': vuln_id, 'assignee_id': remediator_account['id'],
        'reviewer_id': reviewer_account['id'],
        'due_date': (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
    }
    request(admin, 'POST', tickets_path, 400,
            body={**ticket_form, 'reviewer_id': remediator_account['id']})
    request(admin, 'POST', tickets_path, 404,
            body={**ticket_form, 'vulnerability_id': other_vuln_id})
    row = request(admin, 'POST', tickets_path, 201, body=ticket_form)
    assert datetime.fromisoformat(row['due_date']) == datetime.fromisoformat(ticket_form['due_date'])
    ticket = f"{tickets_path}/{row['id']}"
    request(reviewer, 'POST', f'{ticket}/close', 409, body={'version': row['version']})
    request(outsider, 'GET', ticket, 403)

    upload_evidence(remediator, vuln_path, 'remediation.txt')
    detail = request(remediator, 'GET', ticket, 200)
    proof = next(att['id'] for att in detail['available_attachments']
                 if att['filename'] == 'remediation.txt')
    submission = {'version': row['version'], 'note': 'Fix applied', 'evidence_attachment_ids': [proof]}
    request(reviewer, 'POST', f'{ticket}/submit', 403, body=submission)
    request(remediator, 'POST', f'{ticket}/submit', 400,
            body={**submission, 'evidence_attachment_ids': [99999999]})
    posted = request(remediator, 'POST', f'{ticket}/submit', 200, body=submission)
    request(remediator, 'POST', f'{ticket}/submit', 409, body=submission)
    request(remediator, 'POST', f'{ticket}/close', 403, body={'version': posted['version']})
    rejected = request(reviewer, 'POST', f'{ticket}/reject', 200,
                       body={'version': posted['version'], 'note': 'Add verification details'})
    posted = request(remediator, 'POST', f'{ticket}/submit', 200,
                     body={**submission, 'version': rejected['version']})
    closed = request(reviewer, 'POST', f'{ticket}/close', 200, body={'version': posted['version']})
    assert closed['status'] == 'closed'
    assert [event['action'] for event in closed['events']] == ['create', 'submit', 'reject', 'submit', 'close']
    assert closed['evidence_attachment_ids'] == [proof]
    print('PASS: independent submission, rejection, resubmission and closure with evidence and audit history')

    request(admin, 'PUT', f'{a}/change_readonly/', 200, body={'readonly': True})
    request(admin, 'POST', tickets_path, 403, body=ticket_form)
    request(admin, 'PATCH', asset_path, 403, body=owner)
    request(admin, 'POST', f'{a}/members', 403,
            body={'user_id': outsider_account['id'], 'role': 'admin'})
    print('PASS: read-only workspace rejects ticket, membership and ownership changes')


if __name__ == '__main__':
    main()
