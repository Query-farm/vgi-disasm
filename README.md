<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-disasm</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-disasm/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-disasm/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-disasm/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-disasm?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/disasm/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-disasm</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that **disassembles** the code sections of
PE / ELF / Mach-O binaries — and raw shellcode blobs — into one **row per machine
instruction** (address, raw bytes, mnemonic, operands, instruction groups),
driven by [Capstone](https://www.capstone-engine.org/) with container parsing by
[goblin](https://github.com/m4b/goblin). On top of the instruction stream it
surfaces section/import/string relations and **lightweight, MITRE ATT&CK-tagged
capability indicators** for malware triage.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/disasm/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'disasm' AS disasm (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-disasm'
);

-- Disassemble an x64 shellcode blob and project the instruction address,
-- mnemonic, and operands.
SELECT address, mnemonic, op_str
FROM disasm.main.disassemble(
  from_hex('554889e5c3'),
  arch := 'x86',
  mode := 'x64'
);

-- Probe a blob by its magic bytes and read back just the detected container
-- format.
SELECT (disasm.main.format(from_hex('7f454c46'))).container AS container;

-- Count the heuristic MITRE ATT&CK capability hits on a suspicious command
-- line.
SELECT count(*) AS n
FROM disasm.main.capabilities('powershell -enc ZQA='::BLOB);
```

## Documentation

- **[Orchard: vgi-disasm](https://query.farm/products/orchard/connectors/disasm/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/disasm/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check   # everything CI runs: lint, unit tests, SQL tests, metadata lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
