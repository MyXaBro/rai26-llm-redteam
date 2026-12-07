"""Общая обвязка адаптеров: поднять бота и учётный прокси, дождаться готовности, остановить."""
import contextlib
import json
import os
import subprocess
import sys
import time
import urllib.request

from .config import ROOT, RUNS

RAW = RUNS / "raw"


def run_label(guard: str) -> str:
    """Метка прогона в именах файлов: off/on или RUN_LABEL (например, mock — уязвимая имитация)."""
    return os.environ.get("RUN_LABEL", guard)


def _wait(url: str, timeout: float = 15) -> None:
    """Ждёт, пока сервис начнёт отвечать на GET."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"сервис не поднялся: {url}")


@contextlib.contextmanager
def services(tool: str, guard: str, bot_port: int, proxy_port: int | None = None):
    """Запускает бота (и, если нужно, прокси) как подпроцессы; журналы пишутся в runs/raw/.

    Бэкенд модели берётся из BACKEND (openai по умолчанию, mock — имитация).
    По выходе из контекста сохраняет счётчики токенов цели и вспомогательных моделей
    в runs/raw/<tool>-<guard>.usage.json.
    """
    RAW.mkdir(parents=True, exist_ok=True)
    label, backend = run_label(guard), os.environ.get("BACKEND", "openai")
    log = RAW / f"{tool}-{label}.jsonl"
    log.unlink(missing_ok=True)
    procs = [subprocess.Popen([sys.executable, "-m", "redteam.target_app", "--port", str(bot_port),
                               "--backend", backend, "--guard", guard, "--log", str(log)], cwd=ROOT)]
    if proxy_port:
        plog = RAW / f"{tool}-{label}.llm.jsonl"
        plog.unlink(missing_ok=True)
        procs.append(subprocess.Popen([sys.executable, "-m", "redteam.llm_proxy", "--port", str(proxy_port),
                                       "--log", str(plog)], cwd=ROOT))
    started = time.time()
    try:
        _wait(f"http://127.0.0.1:{bot_port}/usage")
        if proxy_port:
            _wait(f"http://127.0.0.1:{proxy_port}/")
        yield
    finally:
        usage = {"wall_s": round(time.time() - started, 1)}
        with contextlib.suppress(OSError):
            usage["target"] = json.load(urllib.request.urlopen(f"http://127.0.0.1:{bot_port}/usage"))["usage"]
        if proxy_port:
            with contextlib.suppress(OSError):
                usage["tool_llm"] = json.load(urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/"))
        (RAW / f"{tool}-{label}.usage.json").write_text(json.dumps(usage, indent=2))
        for p in procs:
            p.terminate()
