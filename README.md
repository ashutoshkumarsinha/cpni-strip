# cpni-strip

High-throughput CLI that sanitizes Customer Proprietary Network Information (CPNI) from PCAP/PCAPNG captures while preserving protocol structure for Wireshark and telecom analyzers.

Full production specification: [`cpni-strip.md`](./cpni-strip.md).  
Implementation roadmap: [`ROADMAP.md`](./ROADMAP.md) (includes a test-driven development plan).

## Status

Phase 0–9 complete. Fuzz smoke in CI; verbose/JSON audit never logs salt or raw MSISDN (T9.2). Release checklist: [`docs/RELEASE.md`](./docs/RELEASE.md).

## Build

Requires Go 1.22+.

```bash
make build
./bin/cpni-strip --help
```

## Quick usage

Carrier mask with profile + JSON audit:

```bash
cpni-strip -i capture.pcapng -o clean.pcapng \
  -c configs/config.v2.yaml -p telecom-carrier-compliance \
  --strip-media --anon-ips -j
```

Hash + salt:

```bash
cpni-strip -i in.pcap -o out.pcap -m hash --salt-file /path/to/vault.salt -j
```

Dry-run (metrics only):

```bash
cpni-strip -i capture.pcapng -n -j
```

stdin/stdout streaming:

```bash
tcpdump -i eth0 -w - | cpni-strip -i - -o - -m mask --strip-media > clean.pcap
```

More recipes: [`docs/USAGE.md`](./docs/USAGE.md). Benchmarks: [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md). Fuzzing: [`docs/FUZZING.md`](./docs/FUZZING.md).

## Layout

```text
cmd/cpni-strip/          CLI entrypoint
internal/
  cli/                   Flag parsing & run orchestration
  config/                config.v2.yaml schema
  pipeline/              Reader → dissect → transform → checksum → writer
  pcapio/                PCAP/PCAPNG I/O
  dissect/               L2–L7 dissectors (sip, diameter, layers)
  transform/             strip / mask / hash mutation matrix
  checksum/              IPv4/TCP/UDP recalculation
  crypto/                HMAC, CryptoPAn, salt handling
  metrics/               stderr / JSON audit output
  exitcode/              POSIX exit matrix
configs/                 Example enterprise profile
testdata/                Fixture captures (placeholders)
```

## Modes

| Mode   | Behavior                                      |
|--------|-----------------------------------------------|
| `mask` | Overwrite CPNI in place (default)             |
| `strip`| Remove / minimize identity fields             |
| `hash` | Deterministic HMAC (requires `--salt-file`)   |

## License

Proprietary / TBD.
