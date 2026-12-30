"""Pack the hand-in: submission/DNSGuard_Team10.zip, with the paper beside it.

Run make_paper.py first. The zip holds the last commit, so nothing half-finished
can slip in, but with the hand-in copy of the paper, which has the roll numbers.
"""
import subprocess
import tempfile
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


def pack(target, papers=OUT):
    """papers is the folder with the copies that have the roll numbers."""
    with tempfile.TemporaryDirectory() as folder:
        plain = Path(folder) / "commit.zip"
        # Without autocrlf=false, Git on Windows would change the result files.
        git("-c", "core.autocrlf=false", "archive", "--format=zip", "--prefix=DNSGuard/",
            f"--output={plain}", "HEAD", "--", ".",
            *(f":(exclude){name}" for name in (*LEFT_OUT, *PAPERS)))
        with zipfile.ZipFile(plain) as old, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as new:
            for item in old.infolist():
                if not item.is_dir():
                    new.writestr(item, old.read(item), zipfile.ZIP_DEFLATED)
            for paper in PAPERS:
                new.write(Path(papers) / Path(paper).name, "DNSGuard/" + paper)
            return new.namelist()


def main():
    missing = [paper for paper in PAPERS if not (OUT / Path(paper).name).exists()]
    if missing:
        raise SystemExit("Fill in team_private.json and run make_paper.py first")
    names = pack(OUT / "DNSGuard_Team10.zip")
    print(f"packed {len(names)} files into submission/DNSGuard_Team10.zip")
    if git("status", "--porcelain", "--untracked-files=no").strip():
        print("WARNING: you have changes that are not committed, so they are NOT in the zip")


if __name__ == "__main__":
    main()
