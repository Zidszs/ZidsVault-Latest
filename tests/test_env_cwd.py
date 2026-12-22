from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import db
from db import default_env_file

ROOT = Path(__file__).resolve().parents[1]
_ENV_KEYS = ("STORAGE_BACKEND", "DATABASE_URL", "DATABASE_URL_FILE")
_CWD_DATABASE_URL = "postgresql://zidsvault:from-cwd-env@127.0.0.1:1/zidsvault"
_PROCESS_DATABASE_URL = "postgresql://zidsvault:already-set@127.0.0.1:1/zidsvault"


def _isolated_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for key in _ENV_KEYS:
        env.pop(key, None)
    env.pop("PYTHONPATH", None)
    if extra:
        env.update(extra)
    return env


def test_default_env_file_prefers_cwd_when_present(tmp_path: Path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("STORAGE_BACKEND=filesystem\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert default_env_file().resolve() == env_file.resolve()


def test_default_env_file_falls_back_to_module_dir(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert not (tmp_path / ".env").exists()
    assert default_env_file().resolve() == (Path(db.__file__).resolve().parent / ".env")


def test_installed_package_cli_loads_dotenv_from_cwd(tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    work = tmp_path / "workdir"
    site.mkdir()
    work.mkdir()
    (work / ".env").write_text(
        f"STORAGE_BACKEND=postgres\nDATABASE_URL={_CWD_DATABASE_URL}\n",
        encoding="utf-8",
    )
    vault = work / "vault"
    (vault / "Dominios" / "alpha").mkdir(parents=True)

    install = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(site), str(ROOT)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert install.returncode == 0, install.stderr
    installed_db = site / "db.py"
    assert installed_db.is_file()
    assert not (site / ".env").exists()

    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from pathlib import Path\n"
                "import db\n"
                "from db import default_env_file, load_env_file\n"
                "import os, sys\n"
                "site = Path(sys.argv[1]).resolve()\n"
                "loaded = Path(db.__file__).resolve()\n"
                "if loaded.parent != site:\n"
                "    raise SystemExit(f'db loaded from {loaded}, expected {site}')\n"
                "path = default_env_file().resolve()\n"
                "expected = (Path.cwd() / '.env').resolve()\n"
                "if path != expected:\n"
                "    raise SystemExit(f'default_env_file={path}, expected {expected}')\n"
                "load_env_file(path)\n"
                "print(os.environ.get('DATABASE_URL', ''))\n"
                "print(os.environ.get('STORAGE_BACKEND', ''))\n"
            ),
            str(site),
        ],
        cwd=work,
        env=_isolated_env({"PYTHONPATH": str(site)}),
        check=False,
        capture_output=True,
        text=True,
    )
    assert probe.returncode == 0, probe.stderr
    database_url, storage_backend = probe.stdout.strip().splitlines()
    assert database_url == _CWD_DATABASE_URL
    assert storage_backend == "postgres"

    precedence = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from db import default_env_file, load_env_file\n"
                "import os\n"
                "load_env_file(default_env_file())\n"
                "print(os.environ.get('DATABASE_URL', ''))\n"
            ),
        ],
        cwd=work,
        env=_isolated_env({"PYTHONPATH": str(site), "DATABASE_URL": _PROCESS_DATABASE_URL}),
        check=False,
        capture_output=True,
        text=True,
    )
    assert precedence.returncode == 0, precedence.stderr
    assert precedence.stdout.strip() == _PROCESS_DATABASE_URL

    commands = (
        ("migrate", "from migrate import main; raise SystemExit(main())"),
        (
            "import",
            "from vault_io import import_main; raise SystemExit(import_main(['--vault', 'vault']))",
        ),
        (
            "export",
            "from vault_io import export_main; raise SystemExit(export_main(['--vault', 'vault']))",
        ),
    )
    for name, code in commands:
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=work,
            env=_isolated_env({"PYTHONPATH": str(site)}),
            check=False,
            capture_output=True,
            text=True,
        )
        combined = f"{result.stdout}\n{result.stderr}"
        assert "requires DATABASE_URL" not in combined, f"{name} did not load cwd .env: {combined}"
        assert result.returncode != 0, f"{name} unexpectedly succeeded without Postgres"
        assert f"{name} failed:" in combined, f"{name} missing failure output: {combined}"
        assert "connection failed" in combined, f"{name} did not reach Postgres with cwd DATABASE_URL: {combined}"
