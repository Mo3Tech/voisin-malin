"""Crée dist/voisin-malin.pyz (un seul fichier) et dist/voisin-malin.zip (tout le projet)."""
import shutil
import tempfile
import zipapp
import zipfile
from pathlib import Path

root = Path(__file__).parent
dist = root / "dist"
dist.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
    shutil.copytree(root / "voisin", Path(tmp) / "voisin", ignore=shutil.ignore_patterns("__pycache__"))
    zipapp.create_archive(tmp, dist / "voisin-malin.pyz", "/usr/bin/env python3", "voisin.__main__:main", compressed=True)
with zipfile.ZipFile(dist / "voisin-malin.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.write(dist / "voisin-malin.pyz", "Voisin-Malin/voisin-malin.pyz")
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if p.is_file() and rel.parts[0] not in ("dist", ".git") and "__pycache__" not in rel.parts:
            z.write(p, Path("Voisin-Malin") / rel)
print("Created:", dist / "voisin-malin.pyz", dist / "voisin-malin.zip")
