# Contributing

## Ground rules

- **Never commit real email**, including your own. Test fixtures must be synthetic or fully
  redacted. Use `example.com`, `example.org`, `.example` and documentation IP ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **Stay offline and dependency-free** in the core library. Network checks (reputation,
  domain age) will live behind explicit opt-in options.
- **Every new check needs tests both ways**: a message it should flag, and ordinary mail
  it must not flag. If you're fixing a false positive, add it to the tests so it stays fixed.
- **Run the evaluation** (`scripts/evaluate.py`) before and after changing a check, and put
  both numbers in your pull request.

## Adding organisations to the brand list

`src/phishcheck/data/brands.json` drives look-alike and display-name checks. Local banks,
couriers, tax agencies and government services are the most useful additions.

- List only domains you can verify the organisation owns (check its official website).
- Don't list domains where anyone can get an address or page, such as `gmail.com` for
  Google or `onmicrosoft.com` for Microsoft.
- Keywords match whole words in a sender's display name. For a brand whose name is an
  everyday word, prefix the keyword with `=` so it only matches when it's the entire name
  (e.g. `"=chase"`).

## Development

```bash
pip install -e '.[test]'
```

```bash
pytest
```
