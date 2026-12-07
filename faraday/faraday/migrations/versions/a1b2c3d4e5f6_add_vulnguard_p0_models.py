"""add vulnguard p0 models (host ownership, workspace members, remediation tickets)

Revision ID: a1b2c3d4e5f6
Revises: a0b302b596ac
Create Date: 2026-11-26 10:00:00.000000+00:00

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'a1b2c3d4e5f6'
down_revision = 'a0b302b596ac'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Host business ownership & asset owner
    op.add_column('host', sa.Column('business_unit', sa.Text(), nullable=False, server_default=''))
    op.add_column('host', sa.Column('asset_owner_id', sa.Integer(), nullable=True))
    op.create_foreign_key(
        'host_asset_owner_id_fkey',
        'host',
        'faraday_user',
        ['asset_owner_id'],
        ['id'],
        ondelete='SET NULL',
    )
    op.create_index(op.f('ix_host_asset_owner_id'), 'host', ['asset_owner_id'], unique=False)

    # 2. Workspace members & roles
    op.create_table(
        'workspace_member',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column(
            'role',
            sa.Enum('admin', 'remediator', 'reviewer', name='workspace_member_role'),
            nullable=False,
        ),
        sa.Column('create_date', sa.DateTime(), nullable=True),
        sa.Column('update_date', sa.DateTime(), nullable=True),
        sa.Column('creator_id', sa.Integer(), nullable=True),
        sa.Column('update_user_id', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['faraday_user.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['creator_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['update_user_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('workspace_id', 'user_id', name='uix_workspace_member_ws_user'),
    )
    op.create_index(op.f('ix_workspace_member_workspace_id'), 'workspace_member', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_workspace_member_user_id'), 'workspace_member', ['user_id'], unique=False)

    # 3. Remediation tickets
    op.create_table(
        'remediation_ticket',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column('vulnerability_id', sa.Integer(), nullable=False),
        sa.Column('title', sa.Text(), nullable=False),
        sa.Column('description', sa.Text(), nullable=False, server_default=''),
        sa.Column(
            'status',
            sa.Enum('open', 'in_review', 'rejected', 'closed', name='remediation_ticket_status'),
            nullable=False,
            server_default='open',
        ),
        sa.Column('assignee_id', sa.Integer(), nullable=False),
        sa.Column('reviewer_id', sa.Integer(), nullable=False),
        sa.Column('due_date', sa.DateTime(), nullable=False),
        sa.Column('remediation_note', sa.Text(), nullable=False, server_default=''),
        sa.Column('evidence_attachment_ids', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('version', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('submitted_at', sa.DateTime(), nullable=True),
        sa.Column('closed_at', sa.DateTime(), nullable=True),
        sa.Column('create_date', sa.DateTime(), nullable=True),
        sa.Column('update_date', sa.DateTime(), nullable=True),
        sa.Column('creator_id', sa.Integer(), nullable=True),
        sa.Column('update_user_id', sa.Integer(), nullable=True),
        sa.CheckConstraint('assignee_id <> reviewer_id', name='ck_remediation_ticket_assignee_ne_reviewer'),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['vulnerability_id'], ['vulnerability.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['assignee_id'], ['faraday_user.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['reviewer_id'], ['faraday_user.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['creator_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['update_user_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_remediation_ticket_workspace_id'), 'remediation_ticket', ['workspace_id'], unique=False)
    op.create_index(op.f('ix_remediation_ticket_vulnerability_id'), 'remediation_ticket', ['vulnerability_id'], unique=False)
    op.create_index(op.f('ix_remediation_ticket_status'), 'remediation_ticket', ['status'], unique=False)
    op.create_index(op.f('ix_remediation_ticket_assignee_id'), 'remediation_ticket', ['assignee_id'], unique=False)
    op.create_index(op.f('ix_remediation_ticket_reviewer_id'), 'remediation_ticket', ['reviewer_id'], unique=False)
    op.create_index('ix_remediation_ticket_ws_status', 'remediation_ticket', ['workspace_id', 'status'], unique=False)

    # 4. Remediation ticket audit events
    op.create_table(
        'remediation_ticket_event',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('ticket_id', sa.Integer(), nullable=False),
        sa.Column('workspace_id', sa.Integer(), nullable=False),
        sa.Column('actor_id', sa.Integer(), nullable=True),
        sa.Column('actor_username', sa.String(length=255), nullable=False),
        sa.Column(
            'action',
            sa.Enum('create', 'submit', 'reject', 'close', name='remediation_ticket_action'),
            nullable=False,
        ),
        sa.Column('from_status', sa.String(length=32), nullable=True),
        sa.Column('to_status', sa.String(length=32), nullable=False),
        sa.Column('note', sa.Text(), nullable=False, server_default=''),
        sa.Column('evidence_attachment_ids', sa.JSON(), nullable=False, server_default='[]'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['ticket_id'], ['remediation_ticket.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['workspace_id'], ['workspace.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['actor_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_remediation_ticket_event_ticket_id'), 'remediation_ticket_event', ['ticket_id'], unique=False)
    op.create_index(op.f('ix_remediation_ticket_event_workspace_id'), 'remediation_ticket_event', ['workspace_id'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_remediation_ticket_event_workspace_id'), table_name='remediation_ticket_event')
    op.drop_index(op.f('ix_remediation_ticket_event_ticket_id'), table_name='remediation_ticket_event')
    op.drop_table('remediation_ticket_event')

    op.drop_index('ix_remediation_ticket_ws_status', table_name='remediation_ticket')
    op.drop_index(op.f('ix_remediation_ticket_reviewer_id'), table_name='remediation_ticket')
    op.drop_index(op.f('ix_remediation_ticket_assignee_id'), table_name='remediation_ticket')
    op.drop_index(op.f('ix_remediation_ticket_status'), table_name='remediation_ticket')
    op.drop_index(op.f('ix_remediation_ticket_vulnerability_id'), table_name='remediation_ticket')
    op.drop_index(op.f('ix_remediation_ticket_workspace_id'), table_name='remediation_ticket')
    op.drop_table('remediation_ticket')

    op.drop_index(op.f('ix_workspace_member_user_id'), table_name='workspace_member')
    op.drop_index(op.f('ix_workspace_member_workspace_id'), table_name='workspace_member')
    op.drop_table('workspace_member')

    op.drop_index(op.f('ix_host_asset_owner_id'), table_name='host')
    op.drop_constraint('host_asset_owner_id_fkey', 'host', type_='foreignkey')
    op.drop_column('host', 'asset_owner_id')
    op.drop_column('host', 'business_unit')

    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        sa.Enum(name='remediation_ticket_action').drop(bind, checkfirst=True)
        sa.Enum(name='remediation_ticket_status').drop(bind, checkfirst=True)
        sa.Enum(name='workspace_member_role').drop(bind, checkfirst=True)
