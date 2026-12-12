Checking a saved NSEC RDATA line helps identify invalid next names and type lists.

![Checks](https://github.com/bde-labs/nsec-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/nsec-rr-check nsec-rr-check samples/clean.txt
```

```text
next-name: nxt.example.
types: A
```

Alternatively, install with `pipx install git+https://github.com/bde-labs/nsec-rr-check` and run `nsec-rr-check samples/clean.txt`. From a checkout, run `python3 -B -m nsec_rr_check samples/clean.txt`.

## What it checks

The input is one saved NSEC RDATA line, optionally prefixed with `NSEC`. The command validates the next name and type tokens, reports reserved, private, and unassigned type numbers, and exits 1 for errors. Informational findings do not cause failure. Usage and unreadable paths exit 2.

## Scope and non-goals

This tool does not perform DNS queries, zone walking, canonical ordering, wildcard expansion, bitmap encoding, or NSEC3 processing. It does not parse owner names, TTLs, or classes.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` from the project directory.
