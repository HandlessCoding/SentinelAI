"""Serve only the pinned benign fixture through the authorized lab endpoints."""

import json
import socket
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Lock, Thread
from time import monotonic, sleep

from ml.lab_benign import (
    CLIENT,
    CONTROL_PORT,
    HTTP_PORT,
    SENSOR,
    UDP_PORT,
    client_group,
    event,
    lab_handler,
    receive_udp,
    serve,
    settings_for_capture,
    utc_now,
    verify_isolation,
)
from ml.lab_benign_audit import evidence_key, indexed_events
from ml.lab_registry import write_new_object
from verification.g37_fixture_gate import FixtureGate
from verification.g37_isolation import route_change_monitor


@dataclass(frozen=True)
class FixtureReceipt:
    started_ns: int
    started_utc: str
    client: dict
    spec: dict
    service_events: list


class PilotFixture:
    def __init__(self, sessions, route_probes, require_isolation, record_receipt=None):
        self.sessions = sessions
        self.isolation = verify_isolation("sensor", route_probes)
        self.gate = FixtureGate(tuple(sessions), launch_within_seconds=5)
        self.require_isolation = require_isolation
        self.record_receipt = record_receipt
        self._lock = Lock()
        self._ready_wait = Lock()
        self._peer_waiting = Event()
        self._active = None
        self._events = {}
        self._endpoints = {}
        self._client_proof = None
        self._started_utc = None
        self.completed = {}

    def start(self, capture, proof):
        with self._lock:
            self.require_isolation()
            if (
                not isinstance(proof, dict)
                or proof.get("role") != "client"
                or proof.get("local") != CLIENT
                or proof.get("no_route") != self.isolation["no_route"]
                or proof.get("forwarding") is not False
            ):
                raise ValueError("Client isolation proof differs from the pilot scope")
            self.gate.start(capture)
            self._active = capture
            self._events = {}
            self._endpoints = {}
            self._client_proof = proof
            self._started_utc = utc_now()

    def exchange(self, transaction_id, method, payload, endpoints, respond):
        with self._lock:
            self.require_isolation()
            self.gate.require_active(self._active, first=not self._events)
            _, groups = self.sessions[self._active]
            ordered = [(index, item) for index, group in enumerate(groups) for item in group]
            if len(self._events) >= len(ordered):
                raise ValueError("Unexpected extra benign fixture transaction")
            group, expected = ordered[len(self._events)]
            port = UDP_PORT if expected.method == "udp" else HTTP_PORT
            if (
                transaction_id != f"{self._active}~{expected.id}"
                or expected.method != method
                or expected.request != payload
                or len(endpoints) != 4
                or endpoints[0] != CLIENT
                or type(endpoints[1]) is not int
                or not 0 < endpoints[1] <= 65535
                or endpoints[2:] != [SENSOR, port]
            ):
                raise ValueError("Unexpected or repeated benign fixture transaction")
            if group not in self._endpoints and endpoints in self._endpoints.values():
                raise ValueError("Fixture connection was reused across transaction groups")
            if self._endpoints.setdefault(group, endpoints) != endpoints:
                raise ValueError("Fixture transaction was sent on a different connection")
            started = utc_now()
            sleep(expected.delay_ms / 1000)
            self.require_isolation()
            self.gate.require_active(self._active)
            respond(expected.response)
            self._events[expected.id] = event(expected, endpoints, started)

    def finish(self, capture, client):
        with self._lock:
            self.require_isolation()
            if capture != self._active or not isinstance(client, dict) or client.get("capture_id") != capture:
                raise ValueError("Fixture completion does not match its admitted phase")
            spec, groups = self.sessions[capture]
            if len(self._events) != sum(map(len, groups)):
                raise ValueError("Fixture did not complete every planned service transaction")
            client_events = indexed_events(client["events"])
            if client["isolation"] != self._client_proof or client_events.keys() != self._events.keys():
                raise ValueError("Client fixture evidence differs from its admitted scope")
            for group in groups:
                for transaction in group:
                    sent = client_events[transaction.id]
                    if sent["endpoints"] != self._events[transaction.id]["endpoints"] or any(
                        sent[key] != value for key, value in evidence_key(transaction).items()
                    ):
                        raise ValueError("Client and service disagree on fixture evidence")
            started = self.gate.finish(capture)
            self.completed[capture] = FixtureReceipt(
                started, self._started_utc, client, spec, list(self._events.values())
            )
            if self.record_receipt is not None:
                self.record_receipt(capture, self.completed[capture])
            self._active = None

    def result(self, capture):
        with self._lock:
            return self.completed.get(capture)

    def wait_ready(self):
        if not self._ready_wait.acquire(blocking=False):
            raise ValueError("A fixture client is already waiting")
        try:
            self.require_isolation()
            self._peer_waiting.set()
            ready = self.gate.wait_ready(180)
            self.require_isolation()
            return ready
        finally:
            self._ready_wait.release()

    def wait_for_peer(self, seconds: int = 20) -> None:
        deadline = monotonic() + seconds
        while not self._peer_waiting.wait(0.1):
            self.require_isolation()
            if monotonic() >= deadline:
                raise ValueError("The approved pilot peer did not open its ready request")
        self.require_isolation()


def _control_handler(fixture):
    class Control(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                if self.client_address[0] != CLIENT:
                    raise ValueError("Unexpected fixture peer")
                size = int(self.headers["Content-Length"])
                if not 0 < size <= 16_384:
                    raise ValueError("Unexpected fixture control body length")
                body = json.loads(self.rfile.read(size))
                if self.path == "/ready" and body == {}:
                    result = {"ready": fixture.wait_ready()}
                elif self.path == "/start" and body.keys() == {"capture", "proof"}:
                    fixture.start(body["capture"], body["proof"])
                    result = {}
                elif self.path == "/finish" and body.keys() == {"capture", "client"}:
                    fixture.finish(body["capture"], body["client"])
                    result = {}
                else:
                    raise ValueError("Unexpected fixture control request")
            except (KeyError, TypeError, ValueError, AttributeError, OSError):
                self.send_error(400)
                return
            output = json.dumps(result).encode("ascii")
            self.send_response(200)
            self.send_header("Content-Length", str(len(output)))
            self.end_headers()
            self.wfile.write(output)

    return Control


@contextmanager
def serve_pilot_fixture(fixture):
    stopped = Event()
    with (
        ThreadingHTTPServer((SENSOR, HTTP_PORT), lab_handler(fixture, False)) as service,
        ThreadingHTTPServer((SENSOR, CONTROL_PORT), _control_handler(fixture)) as control,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint,
    ):
        endpoint.bind((SENSOR, UDP_PORT))
        endpoint.settimeout(0.25)
        worker = Thread(target=receive_udp, args=(endpoint, fixture, stopped), daemon=True)
        worker.start()
        try:
            with serve(service), serve(control):
                try:
                    yield
                finally:
                    fixture.gate.revoke()
        finally:
            stopped.set()
            worker.join(timeout=2)


def _request(action, body):
    timeout = 185 if action == "ready" else 3
    with closing(
        HTTPConnection(SENSOR, CONTROL_PORT, timeout=timeout, source_address=(CLIENT, 0))
    ) as connection:
        connection.request("POST", "/" + action, json.dumps(body), {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"Sensor refused fixture {action}")
        return json.loads(response.read(4096))


def run_pilot_client(root: Path, sessions, route_probes, require_host_boundary) -> None:
    """Start each fixture only after the sensor opens its declared phase."""
    require_host_boundary()
    verify_isolation("client", route_probes)
    root.mkdir(mode=0o700)
    settings_for_capture()
    with route_change_monitor() as routes:

        def require_isolation():
            require_host_boundary()
            routes.require_unchanged()

        verify_isolation("client", route_probes)
        require_isolation()
        for capture, (_, groups) in sessions.items():
            deadline = monotonic() + 700
            while True:
                require_isolation()
                if monotonic() >= deadline:
                    raise ValueError("Sensor did not admit the next fixture phase")
                try:
                    admitted = _request("ready", {})["ready"]
                except ConnectionRefusedError:
                    # No fixture action is dispatched while the sensor is still opening the listener.
                    sleep(0.1)
                    continue
                if admitted == capture:
                    break
                if admitted is not None:
                    raise ValueError("Sensor admitted a different fixture than the pinned plan")
            require_isolation()
            proof = verify_isolation("client", route_probes)
            require_isolation()
            _request("start", {"capture": capture, "proof": proof})
            events = []
            for group in groups:
                tagged = tuple(replace(item, id=f"{capture}~{item.id}") for item in group)
                observed = client_group(tagged, before_request=require_isolation)
                for original, receipt in zip(group, observed, strict=True):
                    receipt["id"] = original.id
                    events.append(receipt)
            require_isolation()
            verify_isolation("client", route_probes)
            client = {"capture_id": capture, "isolation": proof, "events": events}
            write_new_object(root / f"{capture}-client.json", client)
            _request("finish", {"capture": capture, "client": client})
            require_isolation()
