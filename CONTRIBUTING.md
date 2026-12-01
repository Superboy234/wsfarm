# Contributing to WSFarm

Thanks for your interest in improving WSFarm.

## Getting started

```bash
git clone https://github.com/Superboy234/wsfarm.git
cd wsfarm
bash install.sh
```

## Guidelines

- Keep changes focused and small; one concern per pull request.
- Match the existing code style (PEP 8, type hints where practical).
- Test against the live flow before opening a PR. Describe what you ran and the result.
- Do not commit secrets: `accounts.json`, `proxies.txt`, API keys, or `.env` files.
- Update the relevant README(s) if you change behavior, flags, or env vars.

## Reporting issues

Include:

- OS and Python version
- The exact command you ran
- Full error output (redact any keys or credentials)
- Whether you used a proxy and which captcha backend

## Pull requests

1. Fork and create a feature branch.
2. Make your change and verify it.
3. Open a PR with a clear description and the test evidence.

## License

By contributing you agree that your contributions are licensed under the MIT License.
