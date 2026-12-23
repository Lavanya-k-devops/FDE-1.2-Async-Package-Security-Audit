# FDE Level 1.2: Dependency Security Audit with Live APIs

Checks whether the Python packages a project uses have known security problems, by calling the **live PyPI API** once per package. The same calls run three ways, so the times can be compared: one by one, with `asyncio`, and with a thread pool.

## Why this is useful

Before a release, a team needs to know whether any package it depends on is unsafe. A real project can have hundreds of packages, and checking them one by one is slow because almost all the time goes on waiting for the network. Tools such as `pip-audit` do this job in CI pipelines. This is a small version of that idea.

## Run it

Needs Python 3.10 or later and internet access. No API key or account is needed.

```bash
pip install -r requirements.txt
python src/main.py                # audit all 50 packages
python src/main.py --count 10     # audit only the first 10
python src/main.py --file path/to/requirements.txt   # audit your own project
python src/blocking_bug_demo.py   # hidden blocking call: find it and fix it
python -m pytest                  # tests, no internet needed
```

Your own file must use exact versions, such as `flask==2.0.1`. The output of `pip freeze` usually works.

## Result

From a real run on 23 December 2026 (full output in `results/report.txt`):

| Mode | Time | Speed-up | Successful calls | Threads |
|---|---|---|---|---|
| Sequential | 1.18 s | 1.0x | 50/50 | 1 |
| asyncio | 0.13 s | 9.4x | 50/50 | 1 |
| Thread pool | 0.11 s | 10.5x | 50/50 | 20 |

The audit found known problems in 34 of the 50 packages. The sample list has old versions on purpose. Times depend on your network, and the number of problems grows as new ones are published.

## How it works

1. `data/client_requirements.txt` lists 50 packages with exact versions.
2. For each one, the program calls `https://pypi.org/pypi/<name>/<version>/json`.
3. It reads the `vulnerabilities` part of the reply, merges duplicates and finds the version that fixes them.
4. It saves `results/report.txt` for people and `results/audit.json` for other programs.

| File | Job |
|---|---|
| `src/pypi_client.py` | Calls the API, retries, reads the reply |
| `src/runners.py` | The three ways to run the calls |
| `src/main.py` | Times the runs and writes the report |
| `src/blocking_bug_demo.py` | Shows a blocking call inside async code, and two fixes |
| `tests/test_audit.py` | Tests against a small local fake server |

## Syllabus topics

| Topic | Where |
|---|---|
| Event loop | `asyncio.run()` in `main.py` |
| Coroutines and tasks | `fetch_async()`, and `create_task()` with `gather()` in `run_concurrent()` |
| Async context managers | `async with` for the session, the semaphore and each response |
| Concurrency vs parallelism | The Threads column: asyncio does all 50 calls on 1 thread |
| ThreadPoolExecutor | `run_threads()` |

## Design choices

- **At most 20 calls at once.** A semaphore protects the API from a sudden flood of requests.
- **Retries only for temporary problems.** Timeouts, dropped connections, 429 and 5xx are tried up to 3 times. A 404 is not retried.
- **One failure does not stop the audit.** The package is listed as NOT CHECKED, and the program exits with code 1 so a pipeline notices.
- **Fair timing.** Each session makes one untimed round first, so every timed run starts with open connections and a warm cache.

## Limits

- It checks only the packages in the file, not the packages those depend on.
- "Fixed from version" is the lowest stable version that fixes every problem that has a published fix. Test the upgrade before using it.
