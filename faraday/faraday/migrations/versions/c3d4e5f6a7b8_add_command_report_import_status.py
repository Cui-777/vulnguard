"""add trusted report_import_status column to command

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-11-28 07:00:00.000000+00:00

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c3d4e5f6a7b8'
down_revision = 'b2c3d4e5f6a7'
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    status_enum = sa.Enum('pending', 'succeeded', 'failed', name='command_report_import_status')
    if bind.dialect.name == 'postgresql':
        status_enum.create(bind, checkfirst=True)

    # Intentionally nullable with no backfill so unverified historical Command rows
    # are NOT falsely treated as succeeded report imports.
    op.add_column('command', sa.Column('report_import_status', status_enum, nullable=True))
    op.create_index(op.f('ix_command_report_import_status'), 'command', ['report_import_status'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_command_report_import_status'), table_name='command')
    op.drop_column('command', 'report_import_status')

    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        sa.Enum(name='command_report_import_status').drop(bind, checkfirst=True)
