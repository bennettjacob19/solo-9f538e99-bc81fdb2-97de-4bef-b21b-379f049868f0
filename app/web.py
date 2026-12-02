"""Flask discovery page for the two-network DNS-SD joint-debugging station.

Route configuration comes from the ``ROUTES`` environment variable, JSON list:

    [{"id": "net1", "local": "172.20.1.10", "peer": "172.20.1.20",
      "control_port": 5354}, ...]

Defaults bind two loopback addresses so the whole stack also runs on a plain
laptop without Docker.
"""
from __future__ import annotations

import json
import os

from flask import Flask, jsonify, render_template, request

from .engine import SERVICE_TYPE, RouteEngine

DEFAULT_ROUTES = [
    {"id": "net1", "local": "127.0.0.1", "peer": "127.0.0.11",
     "control_port": 5354},
    {"id": "net2", "local": "127.0.0.2", "peer": "127.0.0.22",
     "control_port": 5354},
]


def load_routes() -> list[dict]:
    raw = os.environ.get("ROUTES")
    if not raw:
        return DEFAULT_ROUTES
    routes = json.loads(raw)
    for route in routes:
        route.setdefault("control_port", 5354)
    return routes


def create_app() -> Flask:
    app = Flask(__name__)
    routes = load_routes()
    engines: dict[str, RouteEngine] = {}
    for route in routes:
        engine = RouteEngine(
            route_id=route["id"],
            local_addr=route["local"],
            peer_addr=route["peer"],
            control_port=route.get("control_port", 5354),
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
        reply = engine.send_command(command, payload)
        # No immediate query here: goodbye/silence must not be undone by the
        # sample answering a fresh question.  Announcements and changes are
        # pushed by the sample on their own; the periodic query loop keeps
        # everything warm afterwards.
        return jsonify(reply)

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=8000, debug=False)
