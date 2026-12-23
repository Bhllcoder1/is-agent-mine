# Contributing

Report security problems in private, as [SECURITY.md](SECURITY.md) says. For other bugs, open an issue with the steps to repeat
them. For a new feature, open an issue before you write code. Never put a real key, credential or `.env` file in an issue.

## Set up and test

You need Python 3.10 or later.

```sh
python -m venv .venv
. .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest
```

Tests that need a database are skipped unless you set these variables. Use databases that you can throw away:

```sh
export IS_AGENT_MINE_TEST_REDIS_URL=redis://127.0.0.1:6379/0
export IS_AGENT_MINE_TEST_POSTGRES_URL=postgresql://test:throwaway@127.0.0.1:5432/test
```

The tests of the other clients are in the README of each folder in [clients](clients).

## Rules for a change

- Add a test that fails without your change.
- The core has no dependencies. Keep it that way.
- If you change the signature format, change [SECURITY.md](SECURITY.md), `python spec/generate.py` and all four clients together.
- Update the documents if behaviour changes. Use plain English and short sentences. Do not claim what you did not test.
