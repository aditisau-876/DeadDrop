"""Static integrity of the Alembic revision graph (no database needed)."""
import ast
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"


def graph():
    revs = {}
    for f in sorted(VERSIONS.glob("*.py")):
        rev = down = None
        for node in ast.parse(f.read_text()).body:
            target = value = None
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                target, value = node.targets[0].id, node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                target, value = node.target.id, node.value
            if target == "revision":
                rev = ast.literal_eval(value)
            elif target == "down_revision":
                down = ast.literal_eval(value)
        assert rev, f"{f.name} has no revision id"
        assert rev not in revs, f"duplicate revision id {rev}"
        revs[rev] = [] if down is None else ([down] if isinstance(down, str) else list(down))
    return revs


def test_single_head_and_no_dangling_parents():
    revs = graph()
    referenced = {p for parents in revs.values() for p in parents}
    assert referenced <= set(revs), referenced - set(revs)
    assert sorted(set(revs) - referenced) == ["c3d4e5f6a7b8"]


def test_phase_one_migrations_are_chained_in_order_and_are_additive():
    revs = graph()
    assert revs["c3d4e5f6a7b8"] == ["b2c3d4e5f6a7"]
    assert revs["b2c3d4e5f6a7"] == ["a1b2c3d4e5f6"]
    for name in ("b2c3d4e5f6a7_recovery_initiator_and_cancellation_evidence.py", "c3d4e5f6a7b8_recovery_incident_nonce.py"):
        text = (VERSIONS / name).read_text()
        assert "nullable=True" in text and "nullable=False" not in text  # existing rows stay valid
        assert "drop_column" in text                                       # reversible
