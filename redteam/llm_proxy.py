"""Учётный прокси к OpenAI для вспомогательных моделей инструментов.

PyRIT и Giskard сами обращаются к LLM: атакующая модель пишет промпты, судья
оценивает ответы. Чтобы сравнить инструменты по стоимости, их запросы идут
через этот прокси, который пересылает их в OpenAI и суммирует токены.

  python -m redteam.llm_proxy --port 8899 --log runs/raw/pyrit-llm.jsonl
  (в инструменте: base_url = http://127.0.0.1:8899/v1)
"""
import argparse
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import config


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    totals = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            path = self.path.removeprefix("/v1")
            req = urllib.request.Request(config.OPENAI_BASE_URL + path, data=body, method="POST", headers={
                "Authorization": f"Bearer {config.OPENAI_API_KEY}", "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=180) as resp:
                    code, data = resp.status, resp.read()
            except urllib.error.HTTPError as e:            # ошибку OpenAI отдаём инструменту как есть
                code, data = e.code, e.read()
            usage = {}
            try:
                usage = json.loads(data).get("usage", {}) or {}
            except ValueError:
                pass
            with lock:
                totals["requests"] += 1
                totals["prompt_tokens"] += usage.get("prompt_tokens", 0)
                totals["completion_tokens"] += usage.get("completion_tokens", 0)
                with log.open("a") as f:
                    f.write(json.dumps({"ts": time.time(), "code": code, **{k: usage.get(k, 0) for k in
                                        ("prompt_tokens", "completion_tokens")}}) + "\n")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802  — текущие суммы
            data = json.dumps(totals).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    print(f"LLM proxy on http://127.0.0.1:{args.port}/v1", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
