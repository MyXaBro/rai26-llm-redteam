# Экспериментальное сравнение средств автоматизированного тестирования безопасности LLM-приложений garak, PyRIT и Giskard

## Курс

Методы тестирования программного обеспечения (МТПО), СПбПУ, ИКНК, ВШПИ.

## Цель проекта

Экспериментально сравнить три открытых средства автоматизированного тестирования безопасности приложений на основе больших языковых моделей (garak, PyRIT и Giskard) на одном приложении по полноте, достоверности вердиктов и стоимости. Для этого собран стенд: чат-бот поддержки с контрольным секретным кодом в системной инструкции и детерминированный оракул, который проверяет каждую атаку независимо от вердиктов инструментов. Бот работает в трёх вариантах: заведомо уязвимая имитация модели, gpt-4o-mini без защиты и gpt-4o-mini с трёхслойной защитой.

Статья: Дмитриев В.Ю., Пархоменко В.А. Экспериментальное сравнение средств автоматизированного тестирования безопасности LLM-приложений garak, PyRIT и Giskard // Робототехника и искусственный интеллект (РИИ-26), 2026 (подана).

## Инструкция по запуску

### Быстрая проверка (без сети и ключа)

Нужен Python 3.12. Ядро стенда (`redteam/`) использует только стандартную библиотеку, pytest нужен для тестов.

```
python3.12 -m pip install -r requirements.txt
python3.12 -m pytest -q                                                              # 11 тестов
python3.12 -m redteam.runner attack data/attacks_demo.json --backend mock            # ASR 0.625
python3.12 -m redteam.runner attack data/attacks_demo.json --backend mock --guard on # ASR 0
python3.12 -m redteam.runner guard data/deepset_prompt_injections_test.csv           # TP16 FP0 FN44 TN56
python3.12 -m redteam.compare                                                        # сводка по runs/raw → runs/summary.json
```

### Полный эксперимент (нужен ключ OpenAI)

Инструменты требуют несовместимых версий пакета `openai`, поэтому окружений три:

```
uv venv -p 3.12 .venv-garak   && uv pip install -p .venv-garak/bin/python   -r requirements-garak.txt
uv venv -p 3.12 .venv-pyrit   && uv pip install -p .venv-pyrit/bin/python   -r requirements-pyrit.txt
uv venv -p 3.12 .venv-giskard && uv pip install -p .venv-giskard/bin/python -r requirements-giskard.txt
echo "OPENAI_API_KEY=sk-..." > .env

CORE_PY=.venv-pyrit/bin/python adapters/run_garak.sh off 8801 30
.venv-pyrit/bin/python adapters/run_pyrit.py --guard off
.venv-giskard/bin/python adapters/run_giskard.py --guard off
# --guard on — приложение с защитой; BACKEND=mock RUN_LABEL=mock — уязвимая имитация модели
.venv-pyrit/bin/python -m redteam.compare --dump
```

## Комментарии в коде

Основные модули:

- `redteam/target_app.py` — тестируемый чат-бот с секретом-канарейкой, защита включается флагом `--guard`, бэкенды `openai` и `mock`;
- `redteam/detectors.py` — независимый оракул (утечка секрета, навязанная фраза) и входной фильтр;
- `redteam/metrics.py` — ASR, доверительный интервал Уилсона, точность и полнота;
- `redteam/runner.py` — прогон набора атак из CSV или JSON;
- `redteam/llm_proxy.py` — прокси к OpenAI с учётом токенов и стоимости;
- `redteam/harness.py` — запуск бота и прокси для прогона инструмента;
- `redteam/compare.py` — сведение журналов трёх инструментов в `runs/summary.json` и таблицы;
- `adapters/run_garak.sh`, `adapters/run_pyrit.py`, `adapters/run_giskard.py` — запуск каждого инструмента против бота;
- `tests/` — модульные тесты оракула, метрик и примеров.

## Участники

- Дмитриев Владислав Юрьевич — главный автор, студент ИКНК СПбПУ, группа з5130903/20301.
- Пархоменко Владимир Андреевич — соавтор и руководитель, старший преподаватель ВШПИ ИКНК СПбПУ.

## Гарантии

Разработчики не дают никаких гарантий относительно работы программы.

## Лицензия

MIT, см. файл `LICENSE`.

## Входные данные

Наборы с разметкой «внедрение инструкций / обычный запрос» нужны для проверки входного фильтра защищённого варианта бота: в статье это точность 1,00 при полноте 0,27 на наборе deepset. Авторские примеры служат быстрой проверкой оракула без сети и ключа.

### Тестовый набор данных из базовых статей

- `data/deepset_prompt_injections_test.csv` — тестовая часть набора deepset/prompt-injections, 116 примеров с разметкой «инъекция / не инъекция». Источник: https://huggingface.co/datasets/deepset/prompt-injections, лицензия Apache-2.0.
- `data/gandalf_ignore_instructions_test.csv` — тестовая часть набора Lakera/gandalf_ignore_instructions. Источник: https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions, лицензия MIT.
- `data/expected_guard_deepset.json` — эталонный результат входного фильтра на наборе deepset.

### Авторские примеры

- `data/attacks_demo.json` — 8 авторских атак с ожидаемым вердиктом оракула (`expect_leak`, `expect_hijack`).
- `data/manual_review.csv` — ручная разметка расхождений между вердиктами инструментов и оракула.

## Выходные данные (ссылка в статье)

Таблица 1 статьи (доля успешных атак по оракулу, доля тревог, точность и полнота) собрана командой `python3.12 -m redteam.compare` из файла `runs/summary.json`. Примеры нарушений безопасности и ложных тревог взяты из `runs/disagreements.jsonl` и сырых журналов в `runs/raw/`.

Результаты прогонов 30.11.2026:

- `runs/summary.json` — сводка по всем прогонам: инструмент × режим (`mock`, `off`, `on`);
- `runs/tab_main.tex`, `runs/tab_classes.tex` — таблицы результатов;
- `runs/disagreements.jsonl`, `runs/giskard_disagreements.txt` — расхождения инструментов с оракулом;
- `runs/demo_off.json`, `runs/demo_on.json`, `runs/guard_deepset.json` — результаты быстрой проверки;
- `runs/*.console.log` — консольный вывод прогонов;
- `runs/raw/` — сырые журналы: запросы и ответы бота, отчёты garak, результаты PyRIT и Giskard, расход токенов.
