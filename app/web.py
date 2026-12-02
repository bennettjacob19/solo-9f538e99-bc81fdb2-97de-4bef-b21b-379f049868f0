"""Flask discovery page for the two-network DNS-SD joint-debugging station.

Route configuration comes from the ``ROUTES`` environment variable, JSON
list.  Each route may reach several printers on the same network:

    [{"id": "net1", "local": "172.20.1.10",
      "peers": [{"id": "p1", "addr": "172.20.1.20",
                 "control_port": 5354}, ...]}, ...]

The legacy single-peer form (``"peer": "172.20.1.20"``) is still accepted.
Defaults bind loopback addresses so the whole stack also runs on a plain
laptop without Docker.
"""
from __future__ import annotations

import json
import os

from flask import Flask, jsonify, render_template, request

from .engine import SERVICE_TYPE, RouteEngine

DEFAULT_ROUTES = [
    {"id": "net1", "local": "127.0.0.1",
     "peers": [
         {"id": "p1", "addr": "127.0.0.11", "control_port": 5354},
         {"id": "p2", "addr": "127.0.0.12", "control_port": 5354},
     ]},
    {"id": "net2", "local": "127.0.0.2",
     "peers": [
         {"id": "p3", "addr": "127.0.0.22", "control_port": 5354},
     ]},
]


def load_routes() -> list[dict]:
    raw = os.environ.get("ROUTES")
    if not raw:
        return DEFAULT_ROUTES
    routes = json.loads(raw)
    for route in routes:
        if "peers" not in route:
            route["peers"] = [{
                "id": route.get("peer_id", "peer"),
                "addr": route.get("peer", route.get("peer_addr")),
                "control_port": route.get("control_port", 5354)}]
        for peer in route["peers"]:
            peer.setdefault("control_port",
                            route.get("control_port", 5354))
            peer.setdefault("id", peer["addr"])
    return routes


def create_app() -> Flask:
    app = Flask(__name__)
    routes = load_routes()
    engines: dict[str, RouteEngine] = {}
    for route in routes:
        engine = RouteEngine(
            route_id=route["id"],
            local_addr=route["local"],
            control_port=route.get("control_port", 5354),
            peers=route["peers"],
        )
        engine.start()
        engines[route["id"]] = engine

    app.config["ENGINES"] = engines
    app.config["ROUTES"] = routes

    @app.get("/")
    def index():
        return render_template("index.html",
                               service_type=SERVICE_TYPE,
                               routes=routes)

    @app.get("/api/state")
    def api_state():
        return jsonify({
            "service_type": SERVICE_TYPE,
            "routes": [engine.build_snapshot()
                       for engine in engines.values()],
        })

    @app.post("/api/query")
    def api_query():
        route_id = request.args.get("route")
        targets = engines.values() if route_id in (None, "all") \
            else [engines[route_id]]
        for engine in targets:
            engine.send_query()
            engine.request_now()
        return jsonify({"ok": True,
                        "queried": [engine.route_id for engine in targets]})

    @app.post("/api/command/<route_id>")
    def api_command(route_id: str):
        engine = engines.get(route_id)
        if engine is None:
            return jsonify({"ok": False, "error": "unknown route"}), 404
        payload = request.get_json(silent=True) or {}
        command = payload.pop("command", None)
        if not command:
            return jsonify({"ok": False, "error": "missing command"}), 400
        # Optional per-device targeting; falls back to the first peer.
        peer_id = payload.pop("peer", None)
        timeout = 4.0 if command == "rename" else 2.0
        reply = engine.send_command(command, payload, peer_id=peer_id,
                                    timeout=timeout)
        # No immediate query here: goodbye/silence must not be undone by the
        # sample answering a fresh question.  Announcements and changes are
        # pushed by the sample on their own; the periodic query loop keeps
        # everything warm afterwards.
        return jsonify(reply)

    @app.get("/api/rename_status/<route_id>")
    def api_rename_status(route_id: str):
        """Poll one device's in-flight rename (probing/conflict/renamed)."""
        engine = engines.get(route_id)
        if engine is None:
            return jsonify({"ok": False, "error": "unknown route"}), 404
        peer_id = request.args.get("peer")
        reply = engine.send_command("rename_status", peer_id=peer_id)
        return jsonify(reply)

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=8000, debug=False)
