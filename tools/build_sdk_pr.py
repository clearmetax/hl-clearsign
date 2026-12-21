"""Generate the hyperliquid-python-sdk pull request from the standalone package (single source of truth).

    python tools/build_sdk_pr.py <path to a clean hyperliquid-python-sdk clone>

1. copies python/hl_clearsign/* (minus CLI and PQ) to hyperliquid/utils/clear_sign/, dropping `# >>> standalone`
   blocks and un-commenting `# >>> sdk` blocks;
2. copies sdk-pr-src/ (tests, example);
3. formats with the SDK's black/isort/pyupgrade config, then runs flake8, mypy, bandit, pylint and pytest;
4. writes sdk-pr/clear-signing.patch and the changed files to sdk-pr/.
Exits non-zero if any check fails.
"""
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "python" / "hl_clearsign"
MODULES = ["__init__.py", "action_schemas.py", "explain.py", "hashing.py", "meta.py", "schemas.py", "validate.py"]


def transform(text: str) -> str:
    text = re.sub(r"[ \t]*# >>> standalone\n.*?[ \t]*# <<< standalone\n", "", text, flags=re.S)

    def uncomment(m):
        return "".join(re.sub(r"^([ \t]*)#\| ?", r"\1", line) for line in m.group(1).splitlines(keepends=True))

    text = re.sub(r"[ \t]*# >>> sdk\n(.*?)[ \t]*# <<< sdk\n", uncomment, text, flags=re.S)
    assert ">>>" not in text and "<<<" not in text and "#|" not in text, "unbalanced markers"
    return text


def run(cmd, cwd):
    print("$", " ".join(cmd))
    r = subprocess.run(cmd, cwd=cwd)
    if r.returncode:
        sys.exit(f"FAILED: {' '.join(cmd)}")


def main(sdk: pathlib.Path):
    dst = sdk / "hyperliquid" / "utils" / "clear_sign"
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for name in MODULES:
        (dst / name).write_text(transform((SRC / name).read_text()))
    for f in (ROOT / "sdk-pr-src").rglob("*.py"):
        out = sdk / f.relative_to(ROOT / "sdk-pr-src")
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(f, out)
    files = [str(dst.relative_to(sdk))] + [str(f.relative_to(ROOT / "sdk-pr-src")) for f in (ROOT / "sdk-pr-src").rglob("*.py")]
    pyfiles = [str(p.relative_to(sdk)) for p in dst.glob("*.py")] + files[1:]
    subprocess.run(["pyupgrade", "--py39-plus", *pyfiles], cwd=sdk)
    run(["isort", "--settings-path", "pyproject.toml", *files], sdk)
    run(["black", "-q", "--config", "pyproject.toml", *files], sdk)
    run(["flake8", "--ignore=E501,E203,W503", *files], sdk)
    # Same scope as the SDK's own mypy pre-commit hook: the whole repo, tests included.
    run(["mypy", "--config-file", "pyproject.toml", "./"], sdk)
    run(["bandit", "-q", "-r", str(dst.relative_to(sdk))], sdk)
    run(["pylint", "--fail-under=10", str(dst.relative_to(sdk)), *[f for f in files[1:] if f.startswith("tests")]], sdk)
    run([sys.executable, "-m", "pytest", "-q", "tests", "-p", "no:cacheprovider"], sdk)
    for junk in ("htmlcov", ".coverage"):
        p = sdk / junk
        shutil.rmtree(p) if p.is_dir() else p.unlink(missing_ok=True)
    run(["git", "add", "-A", *files], sdk)
    patch = subprocess.run(["git", "diff", "--cached"], cwd=sdk, capture_output=True, text=True, check=True).stdout
    out = ROOT / "sdk-pr"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir()
    (out / "clear-signing.patch").write_text(patch)
    for rel in subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=sdk, capture_output=True, text=True,
                              check=True).stdout.split():
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(sdk / rel, out / rel)
    print(f"\nOK: wrote {out / 'clear-signing.patch'} ({len(patch.splitlines())} lines)")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]).resolve())
