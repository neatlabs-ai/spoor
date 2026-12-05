# Contributing

Thanks for helping defenders. A few ground rules keep SPOOR safe for everyone:

1. **No outbound network calls.** Features that need the internet don't belong in SPOOR's core.
2. **Treat every log byte as hostile.** Render with `textContent`, never `innerHTML`. Keep the CSP strict.
3. **No real indicators or real people in tests or demos.** Use RFC 5737 ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and invented names.
4. **Every new detector** needs a test, an entry in `report.DETECTORS`, a row in the README table,
   a source citation (which alert or report it comes from), and a SIEM equivalent if practical.
5. Run `pytest` before opening a pull request.

Dev setup:

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,full]"
pytest
```
