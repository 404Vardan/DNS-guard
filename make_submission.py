"""Pack the hand-in: submission/DNSGuard_Team10.zip, with the paper beside it.

It packs the last commit, so nothing half-finished or private can slip in.
"""
import shutil
import subprocess
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE / "submission"
# Our own planning and practice notes are not part of the hand-in.
LEFT_OUT = ("MASTER_PROMPT.md", "docs/plan.md", "docs/viva.md", "docs/demo_script.md")
PAPERS = ("paper/DNSGuard_Paper.docx", "paper/DNSGuard_Paper.pdf")


def git(*command):
    return subprocess.run(["git", *command], cwd=HERE, check=True, capture_output=True,
                          text=True).stdout


def pack(target):
    # Without this, Git on Windows would change the line endings of the result files.
    git("-c", "core.autocrlf=false", "archive", "--format=zip", "--prefix=DNSGuard/", f"--output={target}", "HEAD", "--", ".",
        *(f":(exclude){name}" for name in LEFT_OUT))
    with zipfile.ZipFile(target) as file:
        return [name for name in file.namelist() if not name.endswith("/")]


def blanks_left():
    """The team's gaps in the paper that are still open."""
    text = (HERE / "paper_text.py").read_text(encoding="utf-8").partition('TITLE = ')[2]
    return text.count("[[")


def main():
    OUT.mkdir(exist_ok=True)
    names = pack(OUT / "DNSGuard_Team10.zip")
    print(f"packed {len(names)} files into submission/DNSGuard_Team10.zip")
    for paper in PAPERS:
        shutil.copy(HERE / paper, OUT)
    if git("status", "--porcelain", "--untracked-files=no").strip():
        print("WARNING: you have changes that are not committed, so they are NOT in the zip")
    if blanks_left():
        print(f"NOT READY TO HAND IN: the paper still has {blanks_left()} yellow blanks")


if __name__ == "__main__":
    main()
