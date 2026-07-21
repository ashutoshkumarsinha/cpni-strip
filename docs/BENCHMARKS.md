# Benchmarks (Phase 7)

Performance targets from [`cpni-strip.md`](../cpni-strip.md) §8 are **aspirational until v1.0**.
CI treats this gate as soft: benches may run and report, but regressions do not fail the build until
hardware baselines are locked for a release.

## Spec targets (reference hardware)

| Workload | Target |
|---|---|
| Mask mode, `--strip-media`, 8 workers | ≥ 2.5 Mpps or ≥ 3 Gbps |
| Hash mode + CryptoPAn IPs | ≥ 70% of mask-mode throughput |
| Peak RSS | ≤ `buffer_size_mb` + 256 MiB + (4 MiB × threads) |

## How to measure locally

```bash
# Microbench (synthetic SIP mask)
go test ./internal/pipeline/ -bench=BenchmarkPipeline -benchmem -count=3

# End-to-end on a fixture (hyperfine)
make build
hyperfine --warmup 1 \
  './bin/cpni-strip -i testdata/sip_invite_sdp.pcap -o /tmp/o.pcap -m mask -t 1 -q' \
  './bin/cpni-strip -i testdata/sip_invite_sdp.pcap -o /tmp/o.pcap -m mask -t 8 -q'
```

## Parallelism notes

- `-t 1` and `-t N` must produce bitwise-identical PCAP output (see T7.1).
- Reorder window defaults to `2 × threads × 1024` (`engine.reorder_window_packets`).
- Backpressure blocks the reader when the in-flight window is full (T7.2).

## Status

| Check | Status |
|---|---|
| T7.1 A/B SHA-256 | Required in CI |
| T7.2 reorder no-deadlock | Required in CI |
| Throughput vs §8 | Documented; fail-soft until v1.0 |
