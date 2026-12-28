"""Crée dist/voisin-malin.exe, sous Windows : pip install pyinstaller==6.22.3, puis python build_exe.py"""
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root))
from voisin import __version__

BLUE, RED = b"\x08\x2f\xb8\xff", b"\xc4\x10\x26\xff"


def png(n):
    """Le damier bleu et rouge de l'interface."""
    half = n // 2
    top, low = b"\0" + BLUE * half + RED * half, b"\0" + RED * half + BLUE * half

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(top * half + low * half)) + chunk(b"IEND", b""))


def ico(sizes=(16, 24, 32, 48, 64, 128, 256)):
    images, at = [png(n) for n in sizes], 6 + 16 * len(sizes)
    head = struct.pack("<HHH", 0, 1, len(sizes))
    for n, data in zip(sizes, images):
        head += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(data), at)
        at += len(data)
    return head + b"".join(images)


VERSION = """VSVersionInfo(
  ffi=FixedFileInfo(filevers=%(n)r, prodvers=%(n)r, mask=0x3f, flags=0, OS=0x40004, fileType=1, subtype=0),
  kids=[StringFileInfo([StringTable('040c04b0', [
      StringStruct('FileDescription', 'Voisin Malin, analyseur de réseau local'), StringStruct('ProductName', 'Voisin Malin'),
      StringStruct('FileVersion', '%(v)s'), StringStruct('ProductVersion', '%(v)s'),
      StringStruct('LegalCopyright', 'Licence MIT, Moe (Mo3Tech)'), StringStruct('OriginalFilename', 'voisin-malin.exe')])]),
    VarFileInfo([VarStruct('Translation', [0x040c, 1200])])])
"""

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "voisin-malin.ico").write_bytes(ico())
        (tmp / "version.txt").write_text(VERSION % {
            "v": __version__, "n": tuple(map(int, __version__.split("."))) + (0,)}, "utf-8")
        (tmp / "lance.py").write_text("import sys\nfrom voisin.__main__ import main\nsys.exit(main())\n", "utf-8")
        subprocess.run([sys.executable, "-m", "PyInstaller", "--onefile", "--noconfirm", "--clean", "--name", "voisin-malin",
                        "--console", "--hide-console", "hide-early", "--noupx",
                        "--icon", str(tmp / "voisin-malin.ico"), "--version-file", str(tmp / "version.txt"),
                        "--paths", str(root), "--add-data", "%s:voisin/web" % (root / "voisin" / "web"),
                        "--add-data", "%s:voisin" % (root / "voisin" / "fabricants.xz"),
                        "--distpath", str(root / "dist"), "--workpath", str(tmp / "w"), "--specpath", str(tmp),
                        str(tmp / "lance.py")], check=True)
    print("Créé :", root / "dist" / "voisin-malin.exe")
