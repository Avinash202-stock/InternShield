# Contributing
1. Fork and create a branch: `git checkout -b feat/short-name`.
2. `pip install -r requirements-dev.txt`, then make changes. New detection rules need a test in `tests/test_detector.py` and a benign counter-example.
3. Run `ruff check src tests scripts && pytest -q` (must pass).
4. Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`), then open a PR describing the false-positive impact.
