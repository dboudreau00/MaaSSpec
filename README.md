# MaaSSpec

Provenance-first spectrometer for malware samples, sandbox reports, and public malware-feed records.
One input in, one spectrum out. Findings stay proposals until a person accepts them.

Built to sit beside [NocTORnal](https://github.com/dboudreau00/NocTORnal). NocTORnal keeps the case,
the graph, and the custody chain. MaaSSpec does not.

![Spectra list with feed records, samples, an archive, and a CAPE report](docs/images/01-spectra.png)

**0.3.2 is the framework.** The static scan, the spectrum schema, the CAPE normalizer (including CAPE's
own parser output), three public-feed adapters (MalwareBazaar, ThreatFox, UnpacMe), the NocTORnal ingest
client, a local web UI, and the family-plugin contract run. The only family module is a synthetic marker
used to prove that contract. It does not identify a real family.

## Install

Needs Python 3.12+. The web UI also needs Node 20+; without Node the installer still installs the command
line tool.

Windows (PowerShell):

```powershell
git clone https://github.com/dboudreau00/MaaSSpec.git
cd MaaSSpec
powershell -ExecutionPolicy Bypass -File install.ps1
```

Linux, macOS, or Git Bash:

```bash
git clone https://github.com/dboudreau00/MaaSSpec.git
cd MaaSSpec
./install.sh
```

The installer creates `.venv`, installs the package (`pydantic` is the only runtime dependency), builds the
web UI, and checks the result. It changes nothing outside the folder: no PATH edit, no administrator
rights. It is safe to run again. Options: `-NoUi` or `--no-ui` skips the UI build, `-Dev` or `--dev` also
installs `pytest` and `ruff` and runs the tests, `-Python` or `--python` picks the interpreter.

Then run MaaSSpec through the launcher: `.\maasspec.cmd serve` on Windows, `./maasspec.sh serve` elsewhere.

Command line only, without a clone: `pipx install git+https://github.com/dboudreau00/MaaSSpec`. That install
has no web UI, because the UI is built from the checkout.

## Screens

The screenshots use synthetic data.

### Spectra

The list at the top of this page: one row per spectrum, from local files and from feeds. Review marks
(Unreviewed, Reviewed, Skip) are kept in the browser only and are never sent.

![Add menu](docs/images/02-add-menu.png)

Add: open a spectra file, analyze a file (static, local), or import a saved feed export.

### Reading a spectrum

![CAPE report findings](docs/images/03-cape-report-findings.png)

A CAPE report. The family claim comes from CAPE's parser, and findings are grouped by type with
confidence, grade, and provenance. URLs and domains are defanged by default and are never links.

![A finding expanded](docs/images/04-finding-expanded.png)

A finding expanded: module, technique, confidence method, source, grade rationale, and selectors.

![Artifacts](docs/images/05-artifacts-unpacked-layers.png)

Artifacts: the submitted sample and its unpacked layer, as UnpacMe reported them. Nothing is fetched.

![Issues](docs/images/06-issues.png)

Issues: an archive member with an unsafe name is skipped and reported.

![A feed record](docs/images/07-feed-claim.png)

A feed record. Feed findings carry the claimed marker, and the banner says the sample was not fetched.

![Scan window notice](docs/images/08-scan-window-notice.png)

A file larger than the scan window: the hash covers the whole file, inspection covers 8 MiB.

![Raw JSON](docs/images/09-raw-json.png)

Raw JSON: the exact spectrum.

### Selectors

![Selectors](docs/images/10-selectors.png)

Every hash, host, and URL across the loaded spectra, and the spectra each one appears in.

### Feeds

![Feeds](docs/images/11-feeds.png)

One read-only query per card. Key state is shown by variable name, never by value. The command under each
card is the CLI equivalent.

![Feeds after a fetch](docs/images/12-feeds-fetched.png)

After a fetch: the size received, and Import.

### Send

![Send](docs/images/13-send-ready.png)

The destination comes from `MAASSPEC_NOCTORNAL_URL`. Each spectrum goes in its own request with its
analysis id as the Idempotency-Key.

![Sent](docs/images/14-send-accepted.png)

Sent: batch id and accepted, per spectrum.

![A rejection](docs/images/15-send-rejected.png)

A rejection stops the run. Rows after it are not sent.

![Resend](docs/images/16-send-resend-duplicates.png)

Sending the same spectra again is reported as duplicates, because a feed record's Idempotency-Key is
derived from the record.

### Themes and phones

![Light theme](docs/images/17-light-theme.png)

Light theme.

![Phone width](docs/images/18-phone.png)

Phone width.

## Not in this tree

- Sample execution, or a sandbox of our own.
- Live C2.
- Sample downloads or uploads. Feeds are queried for metadata only.
- Graph writes. The ingest client only `POST`s raw bytes to `/api/v1/ingest`.
- Extractor code. Custom extractors are CAPE parsers that run in CAPE; MaaSSpec reads what they produce.

## Layout

```text
install.ps1, install.sh           one-step install into .venv, with the UI build
maasspec.cmd, maasspec.sh         launchers for the installed .venv
schema/spectrum.schema.json       generated from the pydantic models
src/maasspec/models.py            the contract
src/maasspec/engine.py            hash, scan, run modules, seal findings; feed records
src/maasspec/net.py               the only outbound HTTP (allowlist, HTTPS, no redirects)
src/maasspec/modules/             static scan, CAPE normalizer and CAPE configs, example family
src/maasspec/feeds/               MalwareBazaar, ThreatFox, UnpacMe adapters
src/maasspec/ingest/noctornal.py  raw-bytes POST to NocTORnal
src/maasspec/stream.py            bounded input, JSON Lines spectrum streams
src/maasspec/serve.py             loopback web API for the UI
ui/design/                        exported design source (reference)
ui/app/                           the web UI (React, Vite, Tailwind)
docs/images/                      README screenshots
tests/                            synthetic fixtures only, no live calls
```

## Run by hand

The installer does this for you. Python 3.12+.

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\pip
.venv/bin/python -m maasspec analyze path/to/file --out spectrum.json
.venv/bin/python -m maasspec validate spectrum.json
.venv/bin/python -m pytest
```

`pydantic>=2.6` is the only runtime dependency.

## Public feeds

```bash
python -m maasspec feed list
```

| feed | queries | key |
|---|---|---|
| `malwarebazaar` | `recent`, `hash`, `tag`, `signature` | `MAASSPEC_ABUSECH_KEY` |
| `threatfox` | `recent`, `hash`, `malware`, `search` | `MAASSPEC_ABUSECH_KEY` |
| `unpacme` | `feed`, `results` (public, by unpack id) | none |

An abuse.ch Auth-Key is free from https://auth.abuse.ch/. Fetching is one read-only request per command,
so mind each service's fair-use terms. A fetch writes the raw response; an import turns a saved response
or export into one spectrum per record. Both read stdin and write stdout, so they pipe:

```bash
export MAASSPEC_ABUSECH_KEY=...
export MAASSPEC_NOCTORNAL_URL=http://127.0.0.1:8000
export MAASSPEC_INGEST_KEY=noct_sk_live_...

python -m maasspec feed fetch threatfox recent --days 1 \
  | python -m maasspec feed import threatfox - \
  | python -m maasspec ingest -
```

Save the middle steps when you want to review before posting:

```bash
python -m maasspec feed fetch malwarebazaar recent > mb.json
python -m maasspec feed import malwarebazaar mb.json --limit 200 --out mb.spectra.jsonl
python -m maasspec validate mb.spectra.jsonl
python -m maasspec ingest mb.spectra.jsonl
```

`feed import` also reads UnpacMe results JSON and the MalwareBazaar and ThreatFox exports you download
yourself. Re-importing the same export sends the same `Idempotency-Key` per record. Issue the NocTORnal
ingest key with the declared category `IOC_FEED`. Feed spectra are byte-stable (their timestamps are the
record's own, or a fixed epoch), so a re-import is an identical body under the same key.

On the NocTORnal side, when the operator sets `NOCTORNAL_MAASSPEC=on` the ingest parse step validates a
spectrum strictly against the same contract and files it in the ingest queue as category `IOC_FEED`;
invalid ones go to the dead letters. With the switch off, the default, a spectrum waits in the queue as
before. MaaSSpec never calls the parse endpoint. The `Idempotency-Key` is the `analysis_id`.
`maasspec_version` is the contract version (`0.1.0`) and does not follow the package version.

## CAPE reports

`analyze` reads a CAPE `report.json` (up to 128 MiB, and the console's upload takes the same): network, signatures, `detections` (or the older
`malfamily`), and the `CAPE` section that CAPE's configuration parsers fill. Write custom extractors as CAPE parsers (`custom/parsers/`
on the CAPE host); their `CAPE.configs` output becomes C2, key, and identifier findings capped at 0.6.
See `SPEC.md`.

## Web UI

A local review console: open or analyze spectra, read findings with their provenance and grade, pivot on
selectors, fetch and import feeds, and send spectra to NocTORnal. It runs on your machine only and does
not execute, download, or render a sample.

```bash
./maasspec.sh serve        # Windows: .\maasspec.cmd serve; prints http://127.0.0.1:8787/#t=<token>
```

The installer builds the UI. To build it by hand: `npm --prefix ui/app ci --ignore-scripts` (once, Node 20+),
then `npm --prefix ui/app run build`.

Open the printed URL. The token in the fragment is required for every API call and changes on each run.
Keys stay in the environment of the `serve` process (`MAASSPEC_ABUSECH_KEY`, `MAASSPEC_NOCTORNAL_URL`,
`MAASSPEC_INGEST_KEY`); the browser only learns whether each is set. Spectra live in the server's memory
for the session. Review marks live in the browser only.

## Next module

Copy `modules/example_family.py`. Return `DraftFinding` values and, if you are willing to claim a family,
a `FamilySummary`. Register the class in `engine.default_modules`. The example family is not on the default
pipeline: pass it to `analyze_path(modules=[...])` to run it. Keep fixtures synthetic, and read
`SPEC.md` before editing.

## License

AGPL-3.0-only. See `LICENSE` and `NOTICE`.
