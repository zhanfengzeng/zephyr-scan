#!/usr/bin/env python3
"""Minimal mock of an OpenAI-compatible chat-completions endpoint.

Used to verify the L3 LLM integration without a real API key.

Usage:
    python scripts/mock_llm.py [--port 9999] [--verdict malicious]
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    verdict = "malicious"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            request = json.loads(body)
            model = request.get("model", "unknown")
        except json.JSONDecodeError:
            model = "unknown"

        response = {
            "id": "mock-1",
            "object": "chat.completion",
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "verdict": self.verdict,
                                "reason": "mock classifier flagged the content",
                            }
                        ),
                    },
                    "finish_reason": "stop",
                }
            ],
        }

        payload = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:  # silence request logging
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--verdict", default="malicious", choices=["clean", "suspicious", "malicious"])
    args = parser.parse_args()

    Handler.verdict = args.verdict
    server = HTTPServer(("127.0.0.1", args.port), Handler)
    print(f"mock LLM listening on http://127.0.0.1:{args.port} (verdict={args.verdict})")
    server.serve_forever()


if __name__ == "__main__":
    main()
