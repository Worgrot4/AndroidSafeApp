"""Apply migrations and restart a disposable loopback PostgreSQL cluster."""

import argparse
import json
import os
import secrets
import socket
import subprocess
import tempfile
from pathlib import Path

import psycopg

from androidsafe.database.repository import persist_latest_snapshot
from androidsafe.permissions import restrict_permissions


def rehearse(binary_dir, dashboard=False):
    repo = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="androidsafe-pg-") as tmp:
        root = Path(tmp)
        restrict_permissions(root, directory=True)
        cluster = root / "cluster"
        password = secrets.token_urlsafe(32)
        pwfile = root / "init-password"
        pwfile.write_text(password, encoding="ascii")

        def run(name, *args):
            program = binary_dir / (name + (".exe" if os.name == "nt" else ""))
            subprocess.run([str(program), *map(str, args)], check=True, timeout=90)

        run("initdb", "-D", cluster, "-U", "research", "-A", "scram-sha-256",
            "--pwfile", pwfile, "--encoding=UTF8", "--no-locale")
        pwfile.unlink()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        options = f"-h 127.0.0.1 -p {port}"
        if os.name != "nt":
            options += " -c unix_socket_directories=''"
        sample = json.loads((repo / "tests/fixtures/scan_api/examples-1.0.0.json")
                            .read_text())["examples"]["calibrated_benign"]
        for first_boot in (True, False):
            run("pg_ctl", "-D", cluster, "-l", root / "postgres.log", "-w", "-o", options, "start")
            try:
                with psycopg.connect(host="127.0.0.1", port=port, dbname="postgres",
                                     user="research", password=password, connect_timeout=5) as db:
                    if first_boot:
                        migrations = repo / "src/androidsafe/database/migrations"
                        for migration in sorted(migrations.glob("*.sql")):
                            db.execute(migration.read_text())
                        if dashboard:
                            from smoke_dashboard import exercise

                            db.commit()
                            exercise(root, repo, db)
                        persist_latest_snapshot(db, sample)
                    row = db.execute("SELECT scan_id, classification_verdict "
                                     "FROM llm_identification_apk_hashes WHERE sha256=%s",
                                     (sample["sample"]["sha256"],)).fetchone()
                    if not row or (str(row[0]), row[1]) != (sample["scan_id"], "benign"):
                        raise RuntimeError("snapshot_roundtrip_failed")
            finally:
                run("pg_ctl", "-D", cluster, "-w", "-m", "fast", "stop")
    print("Fresh migrations, snapshot persistence and restart verification passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--dashboard", action="store_true")
    args = parser.parse_args()
    rehearse(args.bin.resolve(), args.dashboard)
