# Fuzzing (Phase 9 / T9.1)

Native Go fuzz targets cover SIP text, Diameter AVP trees, and PCAP/PCAPNG
containers. Mutated inputs must never panic; under non-strict mode bad packets
are skipped or returned as errors.

## Targets

| Package | Function | Seeds |
|---|---|---|
| `internal/dissect/sip` | `FuzzSanitizeMessage`, `FuzzReassemblerFeed` | INVITE / REGISTER |
| `internal/dissect/diameter` | `FuzzSanitizeMessage`, `FuzzParseAVPs` | User-Name message |
| `internal/pcapio` | `FuzzOpenReaderBytes` | `testdata/*.pcap*` |

## Smoke (CI / PR)

```bash
make fuzz-smoke
# equivalent (one package at a time — required by go test -fuzz):
go test ./internal/dissect/sip/ -fuzz=FuzzSanitizeMessage -fuzztime=5s -run=^$
go test ./internal/dissect/diameter/ -fuzz=FuzzSanitizeMessage -fuzztime=5s -run=^$
go test ./internal/pcapio/ -fuzz=FuzzOpenReaderBytes -fuzztime=5s -run=^$
```

## Nightly (1 hour)

```bash
go test ./internal/dissect/sip/ -fuzz=FuzzSanitizeMessage -fuzztime=20m -run=^$
go test ./internal/dissect/diameter/ -fuzz=FuzzSanitizeMessage -fuzztime=20m -run=^$
go test ./internal/pcapio/ -fuzz=FuzzOpenReaderBytes -fuzztime=20m -run=^$
```

Or: `make fuzz-nightly` (60 minutes total across targets).

## Security note (T9.2)

Verbose logs and JSON metrics must never contain salt bytes or raw CPNI
(MSISDN / IMPU). See `TestExecute_VerboseNoSaltOrMSISDN`.
