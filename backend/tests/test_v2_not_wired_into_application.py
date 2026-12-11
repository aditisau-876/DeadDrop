"""The V2 reference code is a test oracle, not a production dependency.

The ristretto255 / Pedersen / HPKE code under crypto/v2 is hand-written reference code. Until it is
replaced by libsodium / @noble/curves / hpke-js and independently reviewed, no application module
(API routes, services, models, blockchain client) and no frontend page may import it.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND_APP = ROOT / "backend" / "app"
FRONTEND_SRC = ROOT / "frontend" / "src"


def test_backend_application_does_not_import_v2():
    offenders = []
    for path in BACKEND_APP.rglob("*.py"):
        if "crypto/v2" in path.as_posix():
            continue
        if re.search(r"(from|import)\s+app\.crypto\.v2|crypto\.v2", path.read_text()):
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == [], offenders


def test_frontend_application_does_not_import_v2():
    offenders = []
    for path in list(FRONTEND_SRC.rglob("*.ts")) + list(FRONTEND_SRC.rglob("*.tsx")):
        if "crypto/v2" in path.as_posix():
            continue
        if re.search(r"crypto/v2", path.read_text()):
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == [], offenders
