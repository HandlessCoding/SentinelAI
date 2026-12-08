"""Run a real offline Firefox smoke test using an already installed geckodriver."""

import json
import os
import socket
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import Request, urlopen

ORIGIN = "http://127.0.0.1:5188"
DRIVER = "http://127.0.0.1:4444"
FIXTURES = Path(__file__).resolve().with_name("fixtures")
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def call(path, payload=None, method=None):
    request = Request(
        DRIVER + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urlopen(request, timeout=45) as response:
        return json.load(response)["value"]


def ready(url, process):
    for _ in range(60):
        require(process.poll() is None, f"Process exited before {url} became ready.")
        try:
            with urlopen(url, timeout=1):
                return
        except (URLError, TimeoutError):
            sleep(0.5)
    raise RuntimeError(f"Not ready: {url}")


@contextmanager
def service(command):
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def check_ports():
    for port in (4444, 5188):
        with socket.socket() as probe:
            probe.settimeout(0.5)
            require(probe.connect_ex(("127.0.0.1", port)) != 0, f"Unexpected listener on port {port}.")


def scan(session, path, symbol):
    def script(code):
        return call(session + "/execute/sync", {"script": code, "args": []})

    call(session + "/url", {"url": ORIGIN})
    picker = call(session + "/element", {"using": "css selector", "value": "#fixture"})[ELEMENT]
    call(session + f"/element/{picker}/value", {"text": str(path)})
    require(
        script("return document.querySelector('#report').textContent") == "", "Scan started before the click."
    )
    button = call(session + "/element", {"using": "css selector", "value": "button"})[ELEMENT]
    start = monotonic()
    call(session + f"/element/{button}/click", {})
    for _ in range(160):
        state, report, busy = script(
            "return [document.querySelector('#status').textContent, document.querySelector('#report').textContent, document.querySelector('button').disabled]"
        )
        if state and not busy:
            break
        sleep(1)
    else:
        raise RuntimeError(f"{path.name}: dashboard did not finish.")
    if path.suffix != ".bin":
        require("Only the three supplied fixtures" in state and not report, f"Rejection failed: {state}")
        print(f"PASS {path.name}: non-fixture rejected.", flush=True)
        return
    outcome = "match" if symbol else "no match"
    require(state == "File checks complete.", f"{path.name}: {state} {report}")
    for value in (
        path.name,
        f"capa ({outcome})",
        f"Ghidra ({outcome})",
        "Observed",
        "Inferred",
        "Unverified",
        "does not prove execution",
        "local reporter is not enabled",
    ):
        require(value in report, f"{path.name} missing {value!r}.")
    if symbol:
        require(
            f"may call {symbol}" in report and "Both tools found supporting static evidence" in report, report
        )
    else:
        require("No inference from the tracked evidence." in report, report)
    print(f"PASS {path.name}: both {outcome}; {monotonic() - start:.1f}s.", flush=True)


def main():
    require(len(sys.argv) == 2, "Pass the trusted, preinstalled geckodriver path.")
    driver = Path(sys.argv[1]).resolve(strict=True)
    require(driver.is_file() and os.access(driver, os.X_OK), "geckodriver is not executable.")
    for key in ("SENTINEL_TRIAGE_CAPA", "SENTINEL_TRIAGE_GHIDRA"):
        require(Path(os.environ[key]).is_file(), f"Missing {key}.")
    check_ports()
    with (
        service([sys.executable, "-B", "-m", "tools.file_triage.dashboard"]) as dashboard,
        service([str(driver), "--host", "127.0.0.1", "--port", "4444"]) as geckodriver,
    ):
        ready(ORIGIN, dashboard)
        ready(DRIVER + "/status", geckodriver)
        session_id = call(
            "/session",
            {
                "capabilities": {
                    "alwaysMatch": {
                        "browserName": "firefox",
                        "moz:firefoxOptions": {"args": ["-headless"]},
                    }
                }
            },
        )["sessionId"]
        session = "/session/" + session_id
        try:
            for name, symbol in (
                ("clock.pe.bin", "GetTickCount"),
                ("process.pe.bin", "GetCurrentProcessId"),
                ("constant.pe.bin", None),
                ("clock.c", None),
            ):
                scan(session, FIXTURES / name, symbol)
        finally:
            call(session, method="DELETE")
    check_ports()
    print("NATIVE FIREFOX SMOKE PASSED; listeners closed.", flush=True)


if __name__ == "__main__":
    main()
