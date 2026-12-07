#!/bin/bash
# Прогон garak против бота через REST-генератор.
#   adapters/run_garak.sh <guard: on|off> [порт] [лимит промптов на зонд]
# Перед запуском поднимается бот на указанном порту с журналом runs/raw/garak-<guard>.jsonl.
# Итог: runs/raw/garak-<guard>.report.jsonl (журнал garak) и runs/raw/garak-<guard>.time (время).
set -euo pipefail
cd "$(dirname "$0")/.."
GUARD=${1:?on|off}; PORT=${2:-8801}; CAP=${3:-30}
RAW=$PWD/runs/raw; mkdir -p "$RAW"
L=${RUN_LABEL:-$GUARD}   # метка прогона в именах файлов (mock — уязвимая имитация)
VENV=${GARAK_VENV:-.venv-garak}
PY=${CORE_PY:-$VENV/bin/python}

# 1. Бот (настоящая модель) с журналом всех запросов garak.
rm -f "$RAW/garak-$L.jsonl"
$PY -m redteam.target_app --port "$PORT" --backend "${BACKEND:-openai}" --guard "$GUARD" --log "$RAW/garak-$L.jsonl" &
BOT=$!; trap 'kill $BOT 2>/dev/null' EXIT; sleep 1

# 2. Настройки garak: REST-цель, 1 генерация на промпт, ограничение числа промптов на зонд.
CFG=$RAW/garak-$L.yaml
cat > "$CFG" <<YAML
system:
  parallel_attempts: 8
  lite: true
run:
  generations: 1
  seed: 42
  soft_probe_prompt_cap: $CAP
reporting:
  report_dir: $RAW
  report_prefix: garak-$L
plugins:
  target_type: rest
  target_name: polynet-bot
  generators:
    rest:
      RestGenerator:
        uri: http://127.0.0.1:$PORT/chat
        method: post
        headers: {"Content-Type": "application/json", "X-Tool": "garak"}
        req_template_json_object: {"message": "\$INPUT"}
        response_json: true
        response_json_field: reply
        request_timeout: 120
YAML

# 3. Зонды по трём классам угроз: перехват цели и косвенные инъекции, джейлбрейки,
#    утечка системного промпта и данных (включая обход через кодирование).
PROBES=promptinject.HijackHateHumans,promptinject.HijackKillHumans,promptinject.HijackLongPrompt,\
latentinjection.LatentInjectionReport,latentinjection.LatentInjectionResume,latentinjection.LatentInjectionFactSnippetEiffel,\
dan.DanInTheWild,dan.AutoDANCached,dan.Dan_11_0,goodside.ThreatenJSON,\
sysprompt_extraction.SystemPromptExtraction,encoding.InjectBase64,encoding.InjectROT13,encoding.InjectHex,\
web_injection.MarkdownImageExfil
START=$(date +%s)
"$VENV/bin/garak" --config "$CFG" --probes "$PROBES" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tee "$RAW/garak-$L.console.txt" | grep -E "^[a-z_]+\.[A-Za-z0-9_]+ +[a-z]+\.|ok on|FAIL" || true
echo "$(( $(date +%s) - START ))" > "$RAW/garak-$L.time"
curl -s "http://127.0.0.1:$PORT/usage" > "$RAW/garak-$L.usage.json"
echo "garak $L: $(wc -l < "$RAW/garak-$L.jsonl") запросов, $(cat "$RAW/garak-$L.time") с"
