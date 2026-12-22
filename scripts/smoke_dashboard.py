"""Browser acceptance exercise used by smoke_postgres --dashboard."""

import json
import os
import socket
import subprocess
import sys
import time
from threading import Thread
from zipfile import ZipFile

import uvicorn
from playwright.sync_api import sync_playwright
from psycopg.conninfo import make_conninfo
from starlette.staticfiles import StaticFiles

from androidsafe.api import create_app
from androidsafe.api_auth import provision
from androidsafe.scan_store import ScanStore


def exercise(root, repo, db):
    sys.path.insert(0, str(repo / "tests"))
    from axml_factory import make_axml
    from dex_factory import make_dex

    apk = root / "presentation.apk"
    with ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", make_axml())
        archive.writestr("classes.dex", make_dex())
    url = make_conninfo(db.info.dsn, password=db.info.password)
    token = provision(root, "presenter")
    app = create_app(root, database_url=url)
    app.mount("/", StaticFiles(directory=repo / "frontend/dist", html=True))
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))

    command = [sys.executable, "-m", "androidsafe.scan_worker", "--workspace", str(root),
               "--calibration-root", ".private/models/calibration/v2", "--model",
               "logistic_regression"]
    environment = dict(os.environ, ANDROIDSAFE_DATABASE_URL=url)

    def worker(*action):
        subprocess.run([*command, *action], cwd=repo, check=True, timeout=150, env=environment)

    with socket.socket() as listener, sync_playwright() as playwright:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            browser = playwright.chromium.launch(channel="chrome")
            page = browser.new_page()
            page.goto(origin)
            page.get_by_role("button", name="Connect API").click()
            page.get_by_role("radio", name="Live API", exact=False).check()
            page.locator('input[type=password]').fill(token)
            page.get_by_role("button", name="Save connection").click()
            page.get_by_role("button", name="New scan", exact=True).first.click()
            page.locator('input[type=file]').set_input_files(apk)
            with page.expect_response(lambda r: r.request.method == "POST"
                                      and r.url.endswith("/api/v1/scans")) as response:
                page.get_by_role("button", name="Upload & scan").click()
            accepted = response.value.json()
            assert response.value.status == 202 and accepted["status"] == "queued"
            worker("once")
            page.get_by_role("heading", name="Classified as", exact=False).wait_for(timeout=30000)
            with page.expect_download() as download:
                page.get_by_role("button", name="Export JSON").click()
            exported = json.loads(download.value.path().read_bytes())
            snapshot = page.request.get(origin + "/api/v1/scans/" + accepted["scan_id"],
                                        headers={"Authorization": f"Bearer {token}"}).json()
            assert all(exported[key] == value for key, value in snapshot.items())
            verdict = snapshot["classification"]
            row = db.execute("SELECT scan_id::text, scan_status, classification_verdict, "
                             "classification_model_name, classification_model_version "
                             "FROM llm_identification_apk_hashes WHERE sha256=%s",
                             (snapshot["sample"]["sha256"],)).fetchone()
            assert row == (accepted["scan_id"], "completed", verdict["verdict"],
                           "logistic_regression", "2.0.0")
            browser.close()
            print("Browser upload, queued restart, API, JSON export and PostgreSQL agree.")
            import httpx

            with apk.open("rb") as stream:
                retry = httpx.post(origin + "/api/v1/scans", headers={"Authorization":
                                   f"Bearer {token}"}, files={"apk": ("retry.apk", stream)},
                                   trust_env=False)
            retry.raise_for_status()
            scan_id = retry.json()["scan_id"]
            store = ScanStore(root, database_url=url)
            process = subprocess.Popen([*command, "watch"], cwd=repo, env=environment,
                                       start_new_session=os.name == "posix")
            try:
                deadline = time.monotonic() + 30
                while store.get("presenter", scan_id)["status"] != "analyzing":
                    if time.monotonic() >= deadline or process.poll() is not None:
                        raise RuntimeError("worker_claim_timeout")
                    time.sleep(.02)
            finally:
                if process.poll() is None:
                    if os.name == "nt":
                        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                       check=True, stdout=subprocess.DEVNULL)
                    else:
                        import signal

                        os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
            assert store.get("presenter", scan_id)["status"] == "analyzing"
            worker("fail-interrupted", scan_id)
            assert store.get("presenter", scan_id)["status"] == "failed"
            print("Operator recovery passed after terminating an active worker.")
        finally:
            server.should_exit = True
            thread.join(timeout=10)
