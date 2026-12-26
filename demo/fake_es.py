#!/usr/bin/env python3
"""Fake Elasticsearch node for a local demo of exposure-scanner.

It listens on 127.0.0.1 only and serves a small, made-up data set that
answers the requests sent by the `elasticsearch` module and by
`es_deep_inspector.py`. Every name, address and value below is synthetic.
"""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
CLUSTER_NAME = "lab-cluster"

INDICES = {
    "customers": {
        "properties": {
            "customer_id": {"type": "keyword"},
            "full_name": {"type": "text"},
            "email": {"type": "keyword"},
            "phone": {"type": "keyword"},
            "password_hash": {"type": "keyword"},
        },
        "docs": [
            {"customer_id": "lab-a", "full_name": "Alice Example", "email": "alice@example.com",
             "phone": "+1-555-0100", "password_hash": "not-a-real-hash"},
            {"customer_id": "lab-b", "full_name": "Bob Example", "email": "bob@example.org",
             "phone": "+1-555-0199", "password_hash": "not-a-real-hash"},
        ],
    },
    "app-logs": {
        "properties": {
            "level": {"type": "keyword"},
            "message": {"type": "text"},
        },
        "docs": [
            {"level": "info", "message": "health check ok"},
            {"level": "warn", "message": "slow query on reports page"},
        ],
    },
}


class FakeElasticsearchHandler(BaseHTTPRequestHandler):
    server_version = "fake-es-lab/1.0"

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def log_message(self, format, *args):
        if not self.server.quiet:
            super().log_message(format, *args)

    def _route(self):
        url = urlparse(self.path)
        params = parse_qs(url.query)
        parts = [part for part in url.path.split("/") if part]
        body = self._read_json_body()

        if not parts:
            self._send_json({
                "name": "lab-node-1",
                "cluster_name": CLUSTER_NAME,
                "version": {"number": "8.13.0"},
                "tagline": "You Know, for Search",
            })
        elif parts == ["_cat", "indices"]:
            rows = [{"health": "green", "status": "open", "index": name, "docs.count": str(len(index["docs"]))}
                    for name, index in INDICES.items()]
            if params.get("format") == ["json"]:
                self._send_json(rows)
            else:
                lines = ["health status index docs.count"]
                lines += [f"{row['health']} {row['status']} {row['index']} {row['docs.count']}" for row in rows]
                self._send_text("\n".join(lines) + "\n")
        elif parts == ["_cluster", "health"]:
            self._send_json({"cluster_name": CLUSTER_NAME, "status": "green", "number_of_nodes": 1})
        elif parts == ["_cluster", "state"]:
            self._send_json({"cluster_name": CLUSTER_NAME,
                             "metadata": {"indices": {name: {"state": "open"} for name in INDICES}}})
        elif parts == ["_search"]:
            self._send_json(self._search(list(INDICES), params, body))
        elif len(parts) == 2 and parts[0] in INDICES and parts[1] == "_search":
            self._send_json(self._search([parts[0]], params, body))
        elif len(parts) == 2 and parts[0] in INDICES and parts[1] == "_mapping":
            self._send_json({parts[0]: {"mappings": {"properties": INDICES[parts[0]]["properties"]}}})
        else:
            self._send_json({"error": f"no handler for {url.path}", "status": 404}, status=404)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except ValueError:
            return {}

    @staticmethod
    def _search(index_names, params, body):
        try:
            size = int(params.get("size", [body.get("size", 10)])[0])
        except (TypeError, ValueError):
            size = 10
        hits = [{"_index": name, "_id": str(number), "_source": doc}
                for name in index_names
                for number, doc in enumerate(INDICES[name]["docs"], start=1)]
        return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits[:max(size, 0)]}}

    def _send_json(self, payload, status=200):
        self._send(json.dumps(payload).encode("utf-8"), "application/json", status)

    def _send_text(self, text):
        self._send(text.encode("utf-8"), "text/plain; charset=UTF-8", 200)

    def _send(self, data, content_type, status):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def create_server(port=9200, quiet=False):
    """Bind the fake node to 127.0.0.1. Port 0 picks a free port."""
    server = ThreadingHTTPServer((HOST, port), FakeElasticsearchHandler)
    server.quiet = quiet
    return server


def main():
    parser = argparse.ArgumentParser(description="Fake Elasticsearch node with synthetic data, bound to 127.0.0.1")
    parser.add_argument("--port", type=int, default=9200, help="TCP port on 127.0.0.1 (default: 9200)")
    args = parser.parse_args()

    server = create_server(args.port)
    print(f"Fake Elasticsearch with synthetic data on http://{HOST}:{server.server_address[1]} (Ctrl+C to stop)",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
