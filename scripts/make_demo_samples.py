"""
Creates HARMLESS demo files for the live presentation in demo_samples/.
They contain no working code — only the byte patterns our analyzer looks for —
so you can safely send them to the bot to show the sandbox verdicts.

Usage: python scripts/make_demo_samples.py
"""
import pathlib
import zipfile

out = pathlib.Path(__file__).resolve().parents[1] / "demo_samples"
out.mkdir(exist_ok=True)
fake_pe = b"MZ" + b"\x00" * 100 + b"GetAsyncKeyState CryptUnprotectData \\Google\\Chrome\\User Data"
(out / "photo.jpg.exe").write_bytes(fake_pe)
with zipfile.ZipFile(out / "invoice.pdf.zip", "w") as z:
    z.writestr("invoice.pdf.exe", b"MZ" + b"\x00" * 200 + b"VirtualAllocEx WriteProcessMemory CreateRemoteThread "
               b"api.telegram.org/bot 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawq")
(out / "notes.txt").write_text("just a normal text file\n")
print("demo files written to", out)
