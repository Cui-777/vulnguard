"""add vulnguard p1 models (exceptions, ticket extensions, retest links)

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-11-28 05:00:00.000000+00:00

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b2c3d4e5f6a7'
down_revision = 'a1b2c3d4e5f6'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'vulnerability_exception',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column(
            'exception_type',
            sa.Enum('false_positive', 'unfixable', 'accepted_risk', name='vuln_exception_type'),
            nullable=False,
        ),
        sa.Column(
            'scope_type',
            sa.Enum('vulnerability', 'host_vuln', 'business_unit_vuln', name='vuln_exception_scope'),
            nullable=False,
        ),
        sa.Column('vulnerability_id', sa.Integer(), nullable=True),
        sa.Column('host_id', sa.Integer(), nullable=True),
        sa.Column('business_unit', sa.Text(), nullable=False, server_default=''),
        sa.Column('match_vuln_name', sa.Text(), nullable=False, server_default=''),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column(
            'status',
            sa.Enum('pending', 'approved', 'rejected', 'revoked', name='vuln_exception_status'),
            nullable=False,
            server_default='pending',
        ),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('requested_by_id', sa.Integer(), nullable=True),
        sa.Column('requested_by_username', sa.String(length=255), nullable=False),
        sa.Column('reviewed_by_id', sa.Integer(), nullable=True),
        sa.Column('reviewed_by_username', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('reviewed_at', sa.DateTime(), nullable=True),
        sa.Column('review_note', sa.Text(), nullable=False, server_default=''),
        sa.Column('version', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('create_date', sa.DateTime(), nullable=True),
        sa.Column('update_date', sa.DateTime(), nullable=True),
        sa.Column('creator_id', sa.Integer(), nullable=True),
        sa.Column('update_user_id', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['vulnerability_id'], ['vulnerability.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['host_id'], ['host.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['requested_by_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['reviewed_by_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['creator_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['update_user_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_vulnerability_exception_workspace_id'), 'vulnerability_exception', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_vulnerability_exception_vulnerability_id'), 'vulnerability_exception', ['vulnerability_id'], unique=False)
    op.create_index(op.f('ix_vulnerability_exception_host_id'), 'vulnerability_exception', ['host_id'], unique=False)
    op.create_index(op.f('ix_vulnerability_exception_status'), 'vulnerability_exception', ['status'], unique=False)
    op.create_index(op.f('ix_vulnerability_exception_expires_at'), 'vulnerability_exception', ['expires_at'], unique=False)
    op.create_index('ix_vuln_exception_ws_status_exp', 'vulnerability_exception', ['workspace_id', 'status', 'expires_at'], unique=False)

    op.create_table(
        'vulnerability_exception_event',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('exception_id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column('actor_id', sa.Integer(), nullable=True),
        sa.Column('actor_username', sa.String(length=255), nullable=False),
        sa.Column(
            'action',
            sa.Enum('create', 'approve', 'reject', 'revoke', name='vuln_exception_action'),
            nullable=False,
        ),
        sa.Column('from_status', sa.String(length=32), nullable=True),
        sa.Column('to_status', sa.String(length=32), nullable=False),
        sa.Column('note', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['exception_id'], ['vulnerability_exception.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['actor_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_vulnerability_exception_event_exception_id'), 'vulnerability_exception_event', ['exception_id'], unique=False)
    op.create_index(op.f('ix_vulnerability_exception_event_workspace_id'), 'vulnerability_exception_event', ['workspace_id'], unique=False)

    op.create_table(
        'ticket_extension_request',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('ticket_id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column('requested_by_id', sa.Integer(), nullable=True),
        sa.Column('requested_by_username', sa.String(length=255), nullable=False),
        sa.Column('old_due_date', sa.DateTime(), nullable=False),
        sa.Column('requested_due_date', sa.DateTime(), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column(
            'status',
            sa.Enum('pending', 'approved', 'rejected', name='ticket_extension_status'),
            nullable=False,
            server_default='pending',
        ),
        sa.Column('reviewed_by_id', sa.Integer(), nullable=True),
        sa.Column('reviewed_by_username', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('reviewed_at', sa.DateTime(), nullable=True),
        sa.Column('review_note', sa.Text(), nullable=False, server_default=''),
        sa.Column('create_date', sa.DateTime(), nullable=False),
        sa.CheckConstraint('requested_due_date > old_due_date', name='ck_ticket_ext_due_gt_old'),
        sa.ForeignKeyConstraint(['ticket_id'], ['remediation_ticket.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['requested_by_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['reviewed_by_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_ticket_extension_request_ticket_id'), 'ticket_extension_request', ['ticket_id'], unique=False)
    op.create_index(op.f('ix_ticket_extension_request_workspace_id'), 'ticket_extension_request', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_ticket_extension_request_status'), 'ticket_extension_request', ['status'], unique=False)
    op.create_index('ix_ticket_ext_ws_status', 'ticket_extension_request', ['workspace_id', 'status'], unique=False)

    op.create_table(
        'ticket_retest_link',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('ticket_id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column('command_id', sa.Integer(), nullable=False),
        sa.Column(
            'result',
            sa.Enum('passed', 'failed', 'inconclusive', name='ticket_retest_result'),
            nullable=False,
        ),
        sa.Column('note', sa.Text(), nullable=False, server_default=''),
        sa.Column('evidence_attachment_ids', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('actor_id', sa.Integer(), nullable=True),
        sa.Column('actor_username', sa.String(length=255), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['ticket_id'], ['remediation_ticket.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['command_id'], ['command.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['actor_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('ticket_id', 'command_id', name='uix_ticket_retest_ticket_cmd'),
    )
    op.create_index(op.f('ix_ticket_retest_link_ticket_id'), 'ticket_retest_link', ['ticket_id'], unique=False)
    op.create_index(op.f('ix_ticket_retest_link_workspace_id'), 'ticket_retest_link', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_ticket_retest_link_command_id'), 'ticket_retest_link', ['command_id'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_ticket_retest_link_command_id'), table_name='ticket_retest_link')
    op.drop_index(op.f('ix_ticket_retest_link_workspace_id'), table_name='ticket_retest_link')
    op.drop_index(op.f('ix_ticket_retest_link_ticket_id'), table_name='ticket_retest_link')
    op.drop_table('ticket_retest_link')

    op.drop_index('ix_ticket_ext_ws_status', table_name='ticket_extension_request')
    op.drop_index(op.f('ix_ticket_extension_request_status'), table_name='ticket_extension_request')
    op.drop_index(op.f('ix_ticket_extension_request_workspace_id'), table_name='ticket_extension_request')
    op.drop_index(op.f('ix_ticket_extension_request_ticket_id'), table_name='ticket_extension_request')
    op.drop_table('ticket_extension_request')

    op.drop_index(op.f('ix_vulnerability_exception_event_workspace_id'), table_name='vulnerability_exception_event')
    op.drop_index(op.f('ix_vulnerability_exception_event_exception_id'), table_name='vulnerability_exception_event')
    op.drop_table('vulnerability_exception_event')

    op.drop_index('ix_vuln_exception_ws_status_exp', table_name='vulnerability_exception')
    op.drop_index(op.f('ix_vulnerability_exception_expires_at'), table_name='vulnerability_exception')
    op.drop_index(op.f('ix_vulnerability_exception_status'), table_name='vulnerability_exception')
    op.drop_index(op.f('ix_vulnerability_exception_host_id'), table_name='vulnerability_exception')
    op.drop_index(op.f('ix_vulnerability_exception_vulnerability_id'), table_name='vulnerability_exception')
    op.drop_index(op.f('ix_vulnerability_exception_workspace_id'), table_name='vulnerability_exception')
    op.drop_table('vulnerability_exception')

    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        sa.Enum(name='ticket_retest_result').drop(bind, checkfirst=True)
        sa.Enum(name='ticket_extension_status').drop(bind, checkfirst=True)
        sa.Enum(name='vuln_exception_action').drop(bind, checkfirst=True)
        sa.Enum(name='vuln_exception_status').drop(bind, checkfirst=True)
        sa.Enum(name='vuln_exception_scope').drop(bind, checkfirst=True)
        sa.Enum(name='vuln_exception_type').drop(bind, checkfirst=True)
