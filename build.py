"""Crée dist/demon.pyz (un seul fichier) et dist/demon.zip (tout le projet)."""
import shutil
import tempfile
import zipapp
import zipfile
from pathlib import Path

root = Path(__file__).parent
dist = root / "dist"
dist.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
    shutil.copytree(root / "demon", Path(tmp) / "demon", ignore=shutil.ignore_patterns("__pycache__"))
    zipapp.create_archive(tmp, dist / "demon.pyz", "/usr/bin/env python3", "demon.__main__:main", compressed=True)
with zipfile.ZipFile(dist / "demon.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.write(dist / "demon.pyz", "Demon/demon.pyz")
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if p.is_file() and rel.parts[0] not in ("dist", ".git") and "__pycache__" not in rel.parts:
            z.write(p, Path("Demon") / rel)
print("Créé :", dist / "demon.pyz", dist / "demon.zip")
