"""add_matching_composite_indexes

Revision ID: 119677f5a94d
Revises: 66ffc6048721
Create Date: 2026-12-10 23:05:54.754264
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '119677f5a94d'
down_revision: Union[str, None] = '66ffc6048721'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_INDEXES = [
    ("ix_match_class_created", "technology_cve_matches", ["match_classification", "created_at"]),
    ("ix_match_tech_class", "technology_cve_matches", ["technology_id", "match_classification"]),
    ("ix_risk_score_match", "risk_assessments", ["risk_score", "match_id"]),
]


def upgrade() -> None:
    for ix_name, table_name, cols in _INDEXES:
        op.create_index(ix_name, table_name, cols, unique=False, if_not_exists=True)


def downgrade() -> None:
    for ix_name, table_name, _ in reversed(_INDEXES):
        op.drop_index(ix_name, table_name=table_name, if_exists=True)

