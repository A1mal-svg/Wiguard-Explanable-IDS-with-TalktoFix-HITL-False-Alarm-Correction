# WiGuard — Explainable Intrusion Detection

WiGuard is an offline intrusion detection and analysis platform for previously recorded wired and Wi-Fi network traffic. It identifies suspicious activity, explains model decisions, and recommends responses.

BS Artificial Intelligence final-year project, Pak-Austria Fachhochschule: Institute of Applied Sciences and Technology (PAF-IAST).

## Features

- Analyze saved PCAP, PCAPNG and CAP recordings.
- Detect suspicious wired network flows and Wi-Fi management/control frames using separate Explainable Boosting Machine (EBM) models.
- Identify port scans and generate response guidance through configurable rules.
- Explain predictions using EBM's native feature contributions; compare with FIGS and XGBoost/SHAP.
- Generate plain-English explanations with an optional local Qwen model via Ollama.
- Learn a Place: adapt the wired model with your own authorized normal recordings.
- Talk-to-Fix: propose, assess and undo targeted false-positive corrections with administrator approval.
- See network maps, analysis history and reports in the Streamlit dashboard.

WiGuard does not capture traffic live, continuously monitor a network, automatically block devices or decrypt Wi-Fi payloads.

## Getting started

Install Python and use a virtual environment. From the extracted project directory:

```sh
python -m venv .venv
```

Activate it (Windows PowerShell: `.\.venv\Scripts\Activate.ps1`; Linux/macOS: `source .venv/bin/activate`), then run:

```sh
python -m pip install -r requirements.txt
python -m streamlit run dashboard.py
```

For the text menu, use `python run.py`.

For optional local explanations, install [Ollama](https://ollama.com), then run `ollama pull qwen3:4b-instruct`. Once dependencies and the model are available locally, the core analysis can operate offline. Without Ollama, built-in explanations are used.

The included benchmark-trained models allow recording analysis without downloading the training datasets. The repository contains an empty SQLite template at `database/wiguard_template.db`; on first run WiGuard copies it to the ignored runtime database `wiguard.db`, which stores new local history. The full datasets are required for retraining, dataset evaluation, Learn a Place, and dataset-based Talk-to-Fix safety checks. Follow [data/README.md](data/README.md).

## Research results

See [docs/results.md](docs/results.md) for the aggregate research findings and evaluation scope. The public release uses the original benchmark-trained wired EBM rather than a personally adapted model. The location-specific scores are historical experimental results, not the default behavior of a fresh installation.

## Privacy and limitations

- Raw recordings, local databases, private trained location models and per-connection or per-frame results stay on the user's machine. Do not commit them to Git.
- Only collect and analyze traffic for which you have authorization. Do not publish campus or other third-party captures without explicit authorization and review.
- The Wi-Fi detector does not decrypt payloads; malware and KRACK detection are limited. Management/control-frame metrics do not describe all Wi-Fi traffic.
- The system was evaluated on known attack patterns, not guaranteed to generalize to every network or novel intrusion.
- Talk-to-Fix safety checks reduce risk but do not prove that future attacks will never be missed.
- Serialized models are Python pickle/joblib artifacts: only load models from trusted sources.

## Repository structure

| Path | Purpose |
|---|---|
| `dashboard.py`, `run.py` | Streamlit UI and command-line menu |
| `wiguard/` | Capture parsing, detection, explanations, response rules and storage |
| `settings/` | YAML model, dataset, feature and SOAR configuration |
| `models/` | Benchmark-trained models and feature lists |
| `tests/` | Automated tests (tests requiring private recordings are skipped) |
| `docs/results.md` | Aggregate experimental results |
| `database/` | Empty SQLite database template (no historical rows) |
| `data/`, `recordings/` | Local-only data directories |

Run available tests with `python -m pytest tests`. Some integration tests need original recordings or datasets and will be skipped if unavailable.

## Team

Aimal Khan, Muhammad Zain and Afaq Ahmad.

Supervisor: Dr. Muhammad Ejaz Khan.

This repository is an academic research prototype.
