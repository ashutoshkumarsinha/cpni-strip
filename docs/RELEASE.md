# Release checklist

## v0.1.0 (Phases 1–5 + fuzz smoke)

- [ ] `go test ./...` and `go vet ./...` green
- [ ] `make fuzz-smoke` green
- [ ] T9.2 security test green (no salt / MSISDN in verbose stderr)
- [ ] Fixtures under `testdata/` present for SIP, Diameter, RADIUS, GTP, media
- [ ] README / USAGE examples still accurate
- [ ] Tag: `git tag -a v0.1.0 -m "cpni-strip v0.1.0"` (push when ready)

## v0.2.0 (Phases 6–8)

- [ ] Strip/hash polish + parallel A/B (T6–T7) green
- [ ] JSON metrics schema + config strictness (T8) green

## v1.0.0

- [ ] Nightly fuzz 1h clean (T9.1)
- [ ] §8 perf within ±15% on reference hardware ([BENCHMARKS.md](./BENCHMARKS.md))
- [ ] Full fixture corpus + tshark assertions in CI
