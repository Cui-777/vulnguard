"""add nvd_sync_state table for knowledge base incremental NVD sync

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-01 12:55:00.000000+00:00

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


# revision identifiers, used by Alembic.
revision = 'e5f6a7b8c9d0'
down_revision = 'd4e5f6a7b8c9'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'nvd_sync_state',
        sa.Column('id', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('initial_start', sa.DateTime(timezone=True), nullable=True),
        sa.Column('watermark', sa.DateTime(timezone=True), nullable=True),
        sa.Column('sync_interval_hours', sa.Integer(), nullable=False, server_default='6'),
        sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_status', sa.String(length=32), nullable=True),
        sa.Column('last_trigger', sa.String(length=16), nullable=True),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column(
            'last_result',
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column('api_key_configured', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('updated_by_id', sa.Integer(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['updated_by_id'], ['faraday_user.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.CheckConstraint('id = 1', name='ck_nvd_sync_state_singleton'),
        sa.CheckConstraint(
            'sync_interval_hours >= 1 AND sync_interval_hours <= 168',
            name='ck_nvd_sync_state_interval',
        ),
        sa.CheckConstraint(
            'NOT enabled OR initial_start IS NOT NULL',
            name='ck_nvd_sync_state_enabled_requires_start',
        ),
    )
    op.execute(
        "INSERT INTO nvd_sync_state (id, enabled, sync_interval_hours, last_result, api_key_configured) "
        "VALUES (1, false, 6, '{}'::jsonb, false) ON CONFLICT (id) DO NOTHING"
    )


def downgrade():
    op.drop_table('nvd_sync_state')
