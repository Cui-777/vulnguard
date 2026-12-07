"""Store ticket-scoped retest report submissions."""

from alembic import op
import sqlalchemy as sa


revision = 'd4e5f6a7b8c9'
down_revision = 'c3d4e5f6a7b8'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'ticket_retest_report',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('ticket_id', sa.Integer(), sa.ForeignKey('remediation_ticket.id', ondelete='CASCADE'), nullable=False),
        sa.Column('filename', sa.String(255), nullable=False),
        sa.Column('content', sa.LargeBinary(), nullable=False),
        sa.Column('submitted_by_id', sa.Integer(), sa.ForeignKey('faraday_user.id', ondelete='SET NULL')),
        sa.Column('submitted_by_username', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_ticket_retest_report_ticket_id', 'ticket_retest_report', ['ticket_id'])
    op.add_column('ticket_retest_link', sa.Column('report_id', sa.Integer()))
    op.create_foreign_key(
        'fk_ticket_retest_link_report_id', 'ticket_retest_link', 'ticket_retest_report',
        ['report_id'], ['id'], ondelete='CASCADE',
    )
    op.alter_column('ticket_retest_link', 'command_id', existing_type=sa.Integer(), nullable=True)
    op.create_unique_constraint('uix_ticket_retest_report', 'ticket_retest_link', ['report_id'])
    op.create_check_constraint(
        'ck_ticket_retest_one_source', 'ticket_retest_link', '(command_id IS NULL) <> (report_id IS NULL)',
    )


def downgrade():
    op.execute('DELETE FROM ticket_retest_link WHERE report_id IS NOT NULL')
    op.drop_constraint('ck_ticket_retest_one_source', 'ticket_retest_link', type_='check')
    op.drop_constraint('uix_ticket_retest_report', 'ticket_retest_link', type_='unique')
    op.alter_column('ticket_retest_link', 'command_id', existing_type=sa.Integer(), nullable=False)
    op.drop_column('ticket_retest_link', 'report_id')
    op.drop_table('ticket_retest_report')
