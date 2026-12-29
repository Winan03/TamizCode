# TamizCode CLI

[![License](https://img.shields.io/badge/License-Apache_2.0-0f766e.svg)](./LICENSE)
[![Model on Hugging Face](https://img.shields.io/badge/HuggingFace-Jefer21%2FTamizCode--4B--GGUF-ffd21e.svg)](https://huggingface.co/Jefer21/TamizCode-4B-GGUF)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Ollama](https://img.shields.io/badge/Runtime-Ollama%20%7C%20llama.cpp-111827.svg)](https://ollama.com/)

**Auditor local de seguridad de código multi-lenguaje (100% offline, diseñado para GPUs de 4 GB VRAM)** que combina extracción AST (`ast` nativo para Python + `Tree-sitter` para TypeScript, JavaScript, C#, Java y Go), inferencia local con **TamizCode-4B** vía Ollama, escaneo determinista de configuración/plantillas (`YAML`, `SQL`, `Jinja2`), integración opcional con `Bandit`/`Semgrep` y un **Gatekeeper** automático de parches.

> **Licencia:** Apache 2.0 (libre para uso personal y comercial).  
> **Modelo recomendado (4 GB VRAM):** `tamizcode-4b-Q4_K_S.gguf` (`2.38 GB`, `3.05 GB` VRAM con `ctx=4096`) disponible en [Jefer21/TamizCode-4B-GGUF](https://huggingface.co/Jefer21/TamizCode-4B-GGUF).

---

## Stack Tecnológico y Herramientas

| Capa | Tecnologías / Herramientas | Propósito |
| :--- | :--- | :--- |
| **Modelo Base y Fine-Tuning** | `Qwen/Qwen3-4B`, `PyTorch`, `Transformers`, `PEFT (QLoRA 4-bit NF4)`, `bitsandbytes`, `Accelerate` | Entrenamiento supervisado (*assistant-only loss*) en GPU NVIDIA L4 (24 GB) |
| **Curación de Dataset Real** | `Tree-sitter` (`tree-sitter-language-pack`), `vLLM` (`Qwen2.5-Coder-14B-Instruct-AWQ`), `scikit-learn` (`GroupShuffleSplit`), `Semgrep Rules`, `CrossVul`, `CVEFixes` | Extracción de código real en 6 lenguajes, split 0% fuga por repositorio/commit y doble explicación técnica + clara |
| **Compresión e Inferencia Local** | `llama.cpp` (`convert_hf_to_gguf`, `llama-imatrix`, `llama-quantize`, `llama-server`), `GGUF`, `Ollama` | Cuantización consciente de sensibilidad (`imatrix`) para correr en 3.05 GB VRAM locales |
| **Harness CLI y Análisis Estático** | `Python 3.10+`, `ast` nativo + `Tree-sitter` (6 lenguajes), `requests`, `Bandit`, `Semgrep` (opcional), `git diff`, `unittest` | Extracción por función/método en Python, TS, JS, C#, Java y Go, auditoría incremental (`diff --staged`) y Gatekeeper multi-lenguaje |
| **Reportes y CI/CD** | `HTML5/CSS3/JS` autocontenido, `Markdown`, `JSON`, `SARIF 2.1.0` | Visor interactivo con filtros y diff antes/después + integración con GitHub Code Scanning |

---

## Arquitectura del Harness

```text
Código fuente (.py, .ts/.tsx, .js/.jsx, .cs, .java, .go + .yaml/.yml/.sql/.jinja2)
   │
   ├──► 1. AST / Tree-sitter Extractor (ast_extractor.py)
   │       Extrae funciones y métodos reales en 6 lenguajes (omite ruido de clases/campos sueltos)
   │       y soporta filtrado por líneas modificadas en `git diff`.
   │
   ├──► 2. Ollama Client (ollama_client.py)
   │       Inferencia local determinista (temperature=0.0, num_ctx=2048) con
   │       timeouts, reintentos y doble salida: técnica + explicación clara.
   │
   ├──► 3. Escáner Determinista + SAST (deterministic.py)
   │       Reglas estáticas para .jinja2, .yaml, .yml y .sql + integración
   │       opcional con Bandit y Semgrep.
   │
   ├──► 4. Security Gatekeeper (gatekeeper.py)
   │       Valida sintaxis (`ast.parse` en Python y `Tree-sitter` en TS/JS/C#/Java/Go),
   │       exige consultas parametrizadas en CWE-89, bloquea hashes débiles / sin KDF
   │       en CWE-327/CWE-328, detecta parches no-op y verifica alertas de Bandit.
   │
   └──► 5. Reportes y CI/CD (report.py + cli.py)
           Exporta JSON, Markdown, SARIF 2.1.0 (GitHub Security) y HTML
           autocontenido con filtros y diff antes/después + exit codes (`--fail-on`).
```

---

## Requisitos

- Python `>= 3.10`
- [Ollama](https://ollama.com/) ejecutándose en `http://localhost:11434`
- GPU con **4 GB de VRAM** (para `Q4_K_S` / `IQ4_XS`) o CPU con 8+ GB de RAM
- *(Opcional)* `bandit` y/o `semgrep` para enriquecimiento SAST

---

## Instalación rápida

### 1. Instalar el CLI

```bash
git clone https://github.com/Winan03/TamizCode.git
cd TamizCode
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -e .
# Opcional con Bandit:
pip install -e ".[sast]"
```

### 2. Descargar el modelo GGUF y registrarlo en Ollama

```bash
pip install -U "huggingface_hub[cli]"
hf download Jefer21/TamizCode-4B-GGUF tamizcode-4b-Q4_K_S.gguf --local-dir ./models
ollama create tamizcode -f Modelfile.example
```

---

## Uso

### 1. Auditar un proyecto completo y generar reporte HTML interactivo

```bash
tamizcode audit ./mi_proyecto --model tamizcode --fail-on high --format json -o reporte.json
tamizcode report reporte.json --format html -o reporte.html
```

### 2. Uso diario *Shift-Left* antes de hacer commit (`git diff --staged`)

Audita únicamente las funciones y archivos de configuración tocados en el *staging* (~30–90 s en laptop de 4 GB VRAM):

```bash
tamizcode diff --staged --model tamizcode --fail-on high --format md
```

### 3. Exportar a SARIF 2.1.0 (GitHub Code Scanning / CI)

```bash
tamizcode audit ./src --model tamizcode --with-bandit --fail-on high --format sarif -o results.sarif
```

### 4. Auditoría rápida determinista + Bandit (sin LLM)

```bash
tamizcode audit ./mi_proyecto --skip-llm --with-bandit --fail-on high --format md
```

### Opciones principales

| Flag | Descripción | Por defecto |
| :--- | :--- | :--- |
| `--model` | Nombre del modelo en Ollama | `tamizcode-v2` *(usa `--model tamizcode`)* |
| `--no-context` / `--with-context` | Activa o desactiva resolución de imports locales | `--no-context` |
| `--with-bandit` / `--with-semgrep` | Añade hallazgos de Bandit / Semgrep al bloque determinista | Desactivado |
| `--fail-on` | Devuelve exit code `1` si hay hallazgos `>=` umbral (`none\|low\|medium\|high\|critical`) | `none` |
| `--format` | Formato de salida (`json`, `md`, `html`, `sarif`) | `json` |

---

## Resultados de validación real (TamizCode-4B `Q4_K_S` imatrix, 3.05 GB VRAM)

- **Benchmark real sin fuga de datos (`N=265`, 6 lenguajes) vs `Qwen3-4B Base (Q4_K_M)`:**
  - **JSON válido:** `73.96%` -> **`97.74%`** (`+23.8 pts`)
  - **CWE Macro-F1:** `10.62%` -> **`41.77%`** (`~4x`)
  - **Falsos Positivos (FPR):** `16.46%` -> **`14.56%`**
  - **Velocidad:** `~2.2x` más rápido (`~20 tok/s` en 4 GB VRAM)
  - **F1 por lenguaje:** C# `91.18%`, Python `85.00%`, TypeScript `69.57%`, JavaScript `63.64%`, Java `53.85%`, Go `50.00%`.
- **Apps reales nunca vistas en entrenamiento (OOD):**
  - **DVPWA (`aiohttp`, 49 unidades):** `100%` JSON válido (`49/49`), `0` parches sintácticamente rotos, detectó SQLi (`CWE-89`), MD5 (`CWE-327`), CSRF (`CWE-352`) + 7 hallazgos deterministas, con solo 1 falso positivo (degradado por el Gatekeeper como `noop_patch`).
  - **`we45/Vulnerable-Flask-App` (`Flask`, 20 unidades):** `19/20` JSON válidos (`1` función con JSON inválido), **`0%` falsos positivos en las 8 funciones sanas** (`8/8`) y detección de `11/11` vulnerabilidades reales con JSON válido (SQLi, SSTI `CWE-94`, `yaml.load` `CWE-502`, XXE `CWE-611`, MD5 -> `bcrypt`, JWT `verify=False`, IDOR y secretos hardcodeados).

---

## Limitaciones y alcance responsable

- **No sustituye** a una auditoría manual, pentesting ni herramientas SAST completas (Semgrep/CodeQL); está diseñado como **primera línea local privada (Shift-Left)**.
- El extractor AST/Tree-sitter soporta **Python, TypeScript, JavaScript, C#, Java y Go** (la resolución de contexto importado `--with-context` y Bandit aplican actualmente solo a Python; Semgrep cubre múltiples lenguajes).
- Los parches propuestos pasan por el **Gatekeeper** (`ready_for_review` / `manual_review` / `rejected`) y siempre deben revisarse antes de aplicarse en producción.

---

## Pruebas unitarias

```bash
python -m unittest discover -s tests -v
```
