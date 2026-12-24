"""Slot affinity (llm.SlotPool): a run of requests that share a prompt stays on one llama-server slot."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from maid.llm import SLOT_ENV, OpenAICompatModel, SlotPool, turn_of


def serve(slots, refuse=False):
    """A stand-in server: /props reports `slots` (None: no such page); each POST's body is kept."""
    seen = []

    class H(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/props" and slots is not None:
                return self._send(200, {"total_slots": slots})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            if refuse and "id_slot" in body:
                return self._send(400, {"error": {"message": "unknown field id_slot"}})
            self._send(200, {"choices": [{"message": {"content": json.dumps({"claims": [], "next": "done"})}}]})

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen, f"http://127.0.0.1:{srv.server_port}/v1"


def body():
    return {"model": "m", "messages": [{"role": "user", "content": "hi"}], "cache_prompt": True}


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    monkeypatch.delenv(SLOT_ENV, raising=False)


def test_a_slot_has_one_holder_and_a_nested_turn_keeps_it():
    pool, busy, clash, used = SlotPool(3), set(), [], set()
    lock = threading.Lock()

    def work():
        for _ in range(40):
            with pool.turn() as k:
                with lock:
                    clash.append(k in busy)
                    busy.add(k)
                    used.add(k)
                with pool.turn() as again:
                    assert again == k
                time.sleep(0.0005)
                with lock:
                    busy.discard(k)

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert not any(t.is_alive() for t in ts) and not any(clash) and used == {0, 1, 2}
    assert sorted(pool.free) == [0, 1, 2]


def test_a_thread_comes_back_to_the_slot_it_had():
    pool = SlotPool(3)
    with pool.turn() as a:
        pass
    got = []
    t = threading.Thread(target=lambda: got.append(pool.turn().__enter__()))  # another worker takes a slot
    t.start()
    t.join()
    with pool.turn() as b:
        assert b == a and got[0] != a


def test_a_thread_that_holds_one_servers_slot_does_not_wait_for_anothers():
    a, b = SlotPool(1), SlotPool(1)
    held = threading.Event()
    go = threading.Event()

    def other():
        with b.turn():
            held.set()
            go.wait(10)

    t = threading.Thread(target=other)
    t.start()
    held.wait(10)
    with a.turn() as k:
        with b.turn() as none:  # b's only slot is taken: no lease, no wait (two such threads would deadlock)
            assert k == 0 and none is None
    go.set()
    t.join()


def test_requests_in_a_turn_name_one_slot_and_two_workers_get_different_ones():
    srv, seen, url = serve(2)
    try:
        m = OpenAICompatModel(url, "m")
        mine = []

        def worker():
            with turn_of(m) as k:
                mine.append(k)
                for _ in range(3):
                    m._post_tolerant({**body(), "tag": k})
                time.sleep(0.05)

        ts = [threading.Thread(target=worker) for _ in range(2)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        assert sorted(mine) == [0, 1]
        assert all(b["id_slot"] == b["tag"] for b in seen) and len(seen) == 6
        seen.clear()
        assert m.act([{"role": "user", "content": "hi"}], {"type": "object"}) == {"claims": [], "next": "done"}
        assert len({b["id_slot"] for b in seen}) == 1  # the plain-text step and its JSON step
    finally:
        srv.shutdown()


def test_no_slot_is_named_when_the_server_reports_none_or_affinity_is_off(monkeypatch):
    srv, seen, url = serve(None)
    try:
        m = OpenAICompatModel(url, "m")
        with turn_of(m) as k:
            m._post_tolerant(body())
        assert k is None and "id_slot" not in seen[0]
    finally:
        srv.shutdown()
    srv, seen, url = serve(4)
    try:
        monkeypatch.setenv(SLOT_ENV, "off")
        OpenAICompatModel(url, "m")._post_tolerant(body())
        assert "id_slot" not in seen[0]
    finally:
        srv.shutdown()


def test_a_server_that_refuses_the_field_is_asked_again_without_it():
    srv, seen, url = serve(2, refuse=True)
    try:
        m = OpenAICompatModel(url, "m")
        assert m._post_tolerant(body()).status_code == 200
        assert m._post_tolerant(body()).status_code == 200
        assert ["id_slot" in b for b in seen] == [True, False, False]
    finally:
        srv.shutdown()


def test_models_without_slots_take_no_turn():
    from maid.heuristic import HeuristicModel
    from maid.hosted import HostedModel
    with turn_of(HeuristicModel()) as k:
        assert k is None
    assert HostedModel.slots(object()) is None
