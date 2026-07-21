# Implementation Roadmap

Phased plan to take the current Go scaffold to the production behavior defined in [`cpni-strip.md`](./cpni-strip.md). Each phase ends with mergeable, testable increments — prefer shipping vertical slices over unfinished breadth.

**Current state:** Phase 0–9 complete. Fuzz harnesses, session/reassembly LRU ceilings, T9.2 security pass. Ready for v0.1.0 tag (see [`docs/RELEASE.md`](./docs/RELEASE.md)).

---

## Principles

1. **Correctness before speed** — fail closed under `--strict`; never emit undecodable SIP/Diameter.
2. **Tests before code** — every behavior change starts as a failing test (see [Test-Driven Development Plan](#test-driven-development-plan)).
3. **Fixtures drive progress** — every protocol feature lands with a `testdata/` capture + `tshark` assertions.
4. **Length-preserving first** — mask/hash in place; length-changing strip only after checksum/length rewrite is solid.
5. **Single-thread golden path** — parallel workers only after bitwise-identical output vs single-thread is proven.

---

## Test-Driven Development Plan

All implementation work follows red → green → refactor. Spec sections in [`cpni-strip.md`](./cpni-strip.md) are the source of expected behavior; tests are the executable acceptance criteria.

### TDD loop (mandatory per change)

```text
1. RED     Write the smallest failing test that expresses one spec rule
2. GREEN   Implement only enough production code to pass that test
3. REFACTOR  Clean structure; keep tests green; no new behavior
4. COMMIT  One logical behavior per commit when possible
```

**Rules of engagement**

| Rule | Detail |
|---|---|
| No feature PR without a new/updated test | Reviewers reject “implementation-only” diffs |
| Red first in CI locally | Author must show the test failed before the fix (note in PR or use `t.Skip` → unskip pattern for WIP) |
| One assertion theme per test | Prefer many small tests over one megatest |
| Golden files are tests | Checked-in `.pcap` + expected `tshark` field dumps under `testdata/` |
| Refactor is free only while green | Performance work in Phase 7 still needs golden A/B tests first |

### Test pyramid

```text
                    ┌─────────────────┐
                    │  System / CLI   │  exit codes, -j metrics, pipes
                    │  (slow, few)    │
                ┌───┴─────────────────┴───┐
                │  Integration / fixtures │  real PCAPs → sanitize → tshark
                │  (medium)               │
            ┌───┴─────────────────────────┴───┐
            │  Unit (fast, many)              │  URI, AVP, checksum, transform
            └─────────────────────────────────┘
```

| Layer | Location | Tools | Runs in |
|---|---|---|---|
| Unit | `*_test.go` next to package | `go test`, table-driven | Every commit / CI |
| Integration | `internal/pipeline` + `testdata/*.pcap` | `go test`, `tshark` (optional tag) | CI + pre-merge |
| System/CLI | `cmd/cpni-strip` or `internal/cli` | `exec.Command` on built binary | CI |
| Fuzz | `Fuzz*` in dissect/pcapio | `go test -fuzz` | Nightly / Phase 9 |
| Bench | `Benchmark*` | `go test -bench` | Phase 7–8 |

Use build tag `tshark` for tests that shell out to Wireshark so laptop/CI without `tshark` still runs the unit suite:

```bash
go test ./...                  # always
go test -tags tshark ./...     # when tshark is installed
```

### Shared test helpers (build early — Phase 0)

Create `internal/testutil/` before Phase 1 feature work:

| Helper | Purpose |
|---|---|
| `LoadPCAP(t, path)` | Read fixture into `[]Packet` |
| `WriteTempPCAP(t, packets)` | Scratch output path |
| `RunStrip(t, args...)` | Invoke library `pipeline.Run` or CLI |
| `TsharkFields(t, pcap, fields...)` | Wrap `tshark -T fields -e ...` |
| `AssertNoMatch(t, pcap, pattern)` | Grep sanitized output for CPNI leftovers |
| `AssertChecksumsOK(t, pcap)` | Optional tshark checksum expert checks |
| `MustSalt(t)` | Fixed 32-byte test salt for hash determinism |

### Red-test backlog by phase

Write these tests **before** the corresponding implementation. Status: ☐ red / ☑ green.

#### Phase 0 — Scaffold hardening

| ID | Test (red first) | Package |
|---|---|---|
| T0.1 | Round-trip minimal PCAPNG EPB → bytes reopenable; CapLen preserved | `pcapio` ☑ |
| T0.2 | Unknown magic → exit code `3` | `cli` ☑ |
| T0.3 | Missing `--input` → exit code `1` | `cli` ☑ |
| T0.4 | Invalid `--mode` / bad YAML version → exit code `2` | `cli`, `config` ☑ |
| T0.5 | Writing to same path as input without `--in-place` → error | `cli` ☑ |
| T0.6 | SIGINT / cancel during write → exit `130`, output file absent (or `.partial` removed) | `cli` ☑ |

#### Phase 1 — SIP

| ID | Test (red first) | Asserts |
|---|---|---|
| T1.1 | Table: URI userinfo mask preserves `@host`, `tag`, `user=phone` | unit `sip` / `sipuri` ☑ |
| T1.2 | Display-name in quotes masked; brackets URI intact | unit ☑ |
| T1.3 | Compact `f:` / `t:` / `m:` rewritten | unit ☑ |
| T1.4 | `P-Asserted-Identity` + `History-Info` multi-URI | unit ☑ |
| T1.5 | Digest `username=` masked; `realm`/`nonce` unchanged | unit ☑ |
| T1.6 | SDP: `o=` user gone; `a=crypto` gone; `p=` stripped | unit / fixture ☑ |
| T1.7 | Fixture `sip_invite_sdp`: no `+1` / `sip:+` in From/To/PAI after mask | integration + tshark ☑ |
| T1.8 | TCP segmented INVITE: only complete message sanitized; Content-Length correct | integration ☑ |
| T1.9 | Hash mode + fixed salt: same userinfo → same digest across two packets | unit ☑ |
| T1.10 | `preserve_call_id: true` → Call-ID byte-identical | integration ☑ |

#### Phase 2 — Diameter

| ID | Test (red first) | Asserts |
|---|---|---|
| T2.1 | Parse AVP with Vendor flag + padding | unit `diameter` ☑ |
| T2.2 | Grouped Subscription-Id → child Data masked | unit ☑ |
| T2.3 | MSISDN TBCD nibbles → `0xF` fill; odd filler preserved | unit ☑ |
| T2.4 | User-Name NAI: local-part masked, realm preserved | unit ☑ |
| T2.5 | CK/IK/SIP-Authorization always zeroed even in mask profile | unit ☑ |
| T2.6 | Hop-by-Hop / End-to-End IDs unchanged | unit ☑ |
| T2.7 | Fixture Cx UAR/UAA: no cleartext IMPU/MSISDN; Message Length valid | integration + tshark ☑ |
| T2.8 | `allow_length_change: true` strip rewrites parent lengths | unit ☑ |

#### Phase 3 — Capture I/O

| ID | Test | Asserts |
|---|---|---|
| T3.1 | PCAPNG with DSB → output has zero DSB blocks | integration ☑ |
| T3.2 | NRB hostnames redacted/hashed per mode | integration ☑ |
| T3.3 | Comment with E.164 redacted when `--scan-comments` | unit/integration ☑ |
| T3.4 | `.gz` input inflates; `--compress gzip` output gunzips to valid PCAP | integration ☑ |
| T3.5 | stdin/stdout pipe round-trip (`-i - -o -`) | system ☑ |

#### Phase 4 — Media / anon / checksums

| ID | Test | Asserts |
|---|---|---|
| T4.1 | SDP offers port N → later UDP/N RTP truncated to header | integration ☑ |
| T4.2 | RTCP SDES CNAME zeroed; SR octet counts preserved | unit ☑ |
| T4.3 | CryptoPAn: same /24 → same anonymized /24; different hosts differ | unit ☑ |
| T4.4 | `preserve_subnets` leaves 10/8 untouched | unit ☑ |
| T4.5 | IPv6 UDP checksum valid after URI mask | integration ☑ |
| T4.6 | Fragment budget exceeded → warning metric; `--strict` → exit `4`/`5` | integration ☑ |

#### Phase 5 — RADIUS / GTP / ISUP

| ID | Test | Asserts |
|---|---|---|
| T5.1 | RADIUS User-Name / Calling-Station-Id stripped or masked | fixture ☑ |
| T5.2 | GTP Create Session IMSI/MSISDN masked; TEID identical | fixture ☑ |
| T5.3 | ISUP IAM called/calling party BCD masked; still Q.763-shaped | fixture ☑ |

#### Phase 6 — Modes / determinism

| ID | Test | Asserts |
|---|---|---|
| T6.1 | Strip SIP From → `sip:anonymous@…` when domain preserved | unit ☑ |
| T6.2 | `normalize_e164`: `+12025550199` and `12025550199` → same HMAC | unit ☑ |
| T6.3 | Verbose log contains no pre-image digits / salt bytes | system ☑ |
| T6.4 | Twin runs `-t 1` identical SHA-256 of output PCAP | integration ☑ |
| T6.5 | Re-sanitize output → sanitization counters all zero (idempotent) | integration ☑ |

#### Phase 7 — Parallelism

| ID | Test | Asserts |
|---|---|---|
| T7.1 | `-t 8` output SHA-256 == `-t 1` for every fixture in corpus | integration ☑ |
| T7.2 | Reorder window full → no deadlock (timeout test) | integration ☑ |
| T7.3 | Benchmark gate documented (fail soft until v1.0) | bench ☑ |

#### Phase 8–9 — Ops / fuzz

| ID | Test | Asserts |
|---|---|---|
| T8.1 | `-j` JSON unmarshals to `metrics.Report`; required keys present | system ☑ |
| T8.2 | Unknown `protocols.foo` key → exit `2` | config ☑ |
| T9.1 | Fuzz SIP / Diameter / PCAPNG: no panic for 1h nightly | fuzz ☑ |
| T9.2 | Security: `strings` on verbose stderr finds no salt / raw MSISDN from fixture | system ☑ |

### Definition of Done (per phase)

A phase is complete only when:

1. All red-test IDs for that phase are **green** in CI.
2. New fixtures listed in the phase are present under `testdata/` (or generated + checked in).
3. `go test ./...` passes; `go test -tags tshark ./...` passes in CI image with tshark.
4. Spec acceptance bullets for that phase are covered by at least one automated test ID above.
5. README/roadmap checkboxes updated.

### CI gates (enforce TDD)

```text
PR checks:
  fmt / vet / unit tests          required
  integration (testdata)          required once fixtures exist
  tshark assertions               required on protocol PRs (label: protocol)
  coverage delta                  warn if package coverage drops >2%

Nightly:
  fuzz (SIP, Diameter, pcapio)    30–60 min
  full corpus + parallel A/B      when Phase 7 starts
```

Suggested coverage floors (raise over time):

| Package | Floor after its phase |
|---|---|
| `dissect/sip`, `dissect/diameter` | 80% |
| `transform`, `checksum`, `crypto` | 75% |
| `pcapio`, `pipeline` | 70% |
| `cli` | 60% (table-driven exit codes) |

### Day-to-day workflow example (SIP userinfo mask)

1. Add `TestURIUserinfoMask_PreservesDomain` (empty implementation → fail).
2. Implement minimal `sipuri` mask → green.
3. Add fixture test `TestFixture_SIPInvite_NoE164InFrom` → fail.
4. Wire dissector + pipeline → green.
5. Refactor shared URI helper; keep both green.
6. Open PR listing test IDs T1.1, T1.7.

### Mapping: roadmap phase ↔ TDD entry criteria

| Phase | May start coding when | Blocked until |
|---|---|---|
| 0 | T0.1–T0.3 exist (failing OK) | — |
| 1 | `testutil` merged; T1.1 written | T0.* green |
| 2 | T2.1–T2.2 written; SIP URI helper green (T1.1) | Phase 1 core T1.1–T1.7 green |
| 3 | T3.1 written | T0.1 green |
| 4 | T4.1 / T4.3 written | Phase 1 SDP tests green |
| 5 | Per-protocol fixture + one unit red test each | Phases 1–2 green |
| 6 | T6.4 written | Hash unit tests green |
| 7 | T7.1 written (will fail on races) | T6.4 green |
| 8–9 | T8.1 / T9.1 harness exists | Corpus stable |

---

## Phase 0 — Hardening the scaffold (1–2 days) ✅

**Goal:** Reliable developer loop and capture round-trips.  
**TDD entry:** land `internal/testutil` + failing T0.1–T0.4 before fixes.  
**Status:** Complete — T0.1–T0.6 green; CI workflow added.

| Work item | Package | Done when |
|---|---|---|
| Fix PCAPNG EPB write padding / trailing block length | `pcapio` | **T0.1** green; Wireshark opens round-tripped traces |
| Signal handling (SIGINT → flush metrics, delete partial unless `--keep-partial`) | `cli` | **T0.6** green; exit `130` |
| `--in-place` refuse / atomic temp+rename | `cli`, `pcapio` | **T0.5** green |
| Classify exit codes end-to-end | `exitcode`, `cli` | **T0.2–T0.4** green |
| CI: `go test`, `go vet`, `gofmt` check | `.github/workflows` | Green on PR |

**Out of scope:** parallelism, new protocols.

---

## Phase 1 — SIP CPNI completeness (3–5 days) ✅

**Goal:** Spec §2.1 mask/hash on cleartext SIP over UDP (then TCP).  
**TDD entry:** T1.1–T1.3 red before URI helper code; T1.7 fixture test red before pipeline wiring.  
**Status:** Complete — T1.1–T1.10 green; fixtures in `testdata/`.

1. **URI engine** — shared `sipuri` helper: display-name, userinfo, `tel:`, preserve domain/params/tags.
2. **Header catalog** — all default headers in §2.1.3; compact forms; header folding unfold.
3. **Auth username** — Digest `username=` only; leave realm/nonce/response shape.
4. **SDP body** — strip `o=` user, `i=`, `p=`/`e=`, `a=crypto` / keys; optional `c=` with `--anon-ips`.
5. **Content-Length** rewrite after any body/header length change.
6. **TCP reassembly** — `Content-Length`–aware stream table with `max_reassembly_bytes` budget.

**Fixtures:** `sip_invite_sdp.pcap`, `sip_ims_register.pcap`, `sip_history_info_diversion.pcap`, `sip_tcp_segmented.pcap`.

**Acceptance:** T1.1–T1.10 green; `tshark` shows no residual `sip:+` / E.164 in scoped headers; dialog `tag` / `Call-ID` preserved when configured; checksums valid.

---

## Phase 2 — Diameter CPNI completeness (3–5 days) ✅

**Goal:** Spec §2.1a recursive AVP walk on TCP/SCTP port 3868.  
**TDD entry:** T2.1–T2.2 red before AVP codec; T2.7 red before declaring phase done.  
**Status:** Complete — T2.1–T2.8 green; fixtures in `testdata/`.

1. **AVP codec** — flags, vendor-id, 32-bit padding, Grouped recursion.
2. **Catalog** — User-Name, Subscription-Id/Data, Public-Identity, MSISDN (TBCD), S6a Subscription-Data, Terminal-Information.
3. **Auth vectors** — always zero CK/IK/`SIP-Authorization` (`strip_auth_vectors`).
4. **NAI realm preserve** — mask/hash local-part only when `preserve_nai_realm`.
5. **Length rewrite path** — optional `allow_length_change` + parent/message length fixups.
6. **Public-Identity** — reuse SIP URI engine from Phase 1.

**Fixtures:** `diameter_cx_uar_uaa.pcap`, `diameter_s6a_ulr_ula.pcap`, `diameter_with_auth_vectors.pcap`.

**Acceptance:** T2.1–T2.8 green; Diameter Message Length == padded AVP sum; Hop-by-Hop preserved; no cleartext MSISDN/IMPU in scoped AVPs.

---

## Phase 3 — Capture formats & streaming (2–3 days) ✅

**Goal:** Spec §1.3 production I/O.  
**TDD entry:** T3.1 red (DSB drop) before PCAPNG writer changes.  
**Status:** Complete — T3.1–T3.5 green; fixture `testdata/pcapng_with_secrets.pcapng`.

| Item | Notes |
|---|---|
| PCAPNG IDB snaplen override | `--snaplen` on write |
| Drop DSB always; drop NRB | metrics: `pcapng_secrets_blocks_dropped`, `pcapng_nrb_dropped` |
| Comment scanning (`--scan-comments`) | E.164 / URI patterns; `pcapng_comments_redacted` |
| `.gz` / `.zst` transparent read | `--compress` on write |
| Linux SLL / SLL2 / Raw IP linktypes | `layers` |
| stdin/stdout | `-i -` / `-o -` |

**Acceptance:** T3.1–T3.5 green; round-trip PCAPNG with secrets blocks absent; stdin/stdout pipe smoke test.

---

## Phase 4 — Media, IP/MAC anon, checksums (3–4 days) ✅

**Goal:** Spec §2.2, §3 (CryptoPAn), §6.1.  
**TDD entry:** T4.3 CryptoPAn property tests red before algorithm code; T4.1 red before RTP strip.  
**Status:** Complete — T4.1–T4.6 green; fixtures `rtp_g711.pcap`, `ipv4_fragments.pcap`.

1. **SDP→RTP port map** — session table + TTL + BYE eviction; `--strip-media` truncates after RTP header (+ extensions).
2. **RTCP SDES** — zero CNAME/NAME/EMAIL/PHONE; keep SR/RR.
3. **CryptoPAn** — real prefix-preserving IPv4/IPv6; `preserve_subnets` CIDR bypass.
4. **MAC anon** — `--anon-macs` / `--preserve-oui`.
5. **IPv6** — pseudo-header UDP/TCP checksums after length/address changes.
6. **IP fragment reassembly** — budgeted; skip/warn vs `--strict` → exit `5`.

**Acceptance:** T4.1–T4.6 green; media-heavy fixture loses payload bytes; anonymized IPs share prefixes per CryptoPAn tests; IPv6 UDP checksum correct.

---

## Phase 5 — Remaining telecom protocols (4–6 days) ✅

**Goal:** Spec §2.1b breadth for carrier handoff profiles.  
**TDD entry:** one red fixture test per protocol (T5.x) before dissector code.  
**Status:** Complete — T5.1–T5.3 green; fixtures `radius_access.pcap`, `gtp_create_session.pcap`, `isup_iam.pcap`.

| Protocol | Priority | Key fields |
|---|---|---|
| RADIUS | P1 | Attrs 1, 30, 31, 32 (in-place; length-preserving) |
| GTP-C | P1 | IMSI, MSISDN, IMEI; TEID / F-TEID preserved |
| ISUP/MTP | P2 | Party number params BCD (IAM called/calling) |
| MGCP/H.248 | P3 | Deferred |

**Acceptance:** T5.1–T5.3 green for shipped protocols.

---

## Phase 6 — Transform modes & crypto polish (2–3 days) ✅

**Goal:** Spec §3 production hashing.  
**TDD entry:** T6.2 + T6.4 red before strip/normalize work completes.  
**Status:** Complete — T6.1–T6.5 green.

1. Length-changing **strip** for SIP (`sip:anonymous@domain`) when `AllowLengthChange`.
2. E.164 normalization before hash (`normalize_e164`).
3. Salt file permissions warning / `--strict` fail; fingerprint-only logging.
4. Verbose mode: field kind + packet seq + post-image fingerprint — never pre-image.
5. Determinism + idempotent re-sanitize (mask mode).

**Acceptance:** T6.1–T6.5 green.

---

## Phase 7 — Parallel pipeline (3–5 days) ✅

**Goal:** Spec §1.1–1.2 performance without breaking determinism.  
**TDD entry:** T7.1 must exist and fail (or skip-with-issue) until A/B matches; no perf merge without it.  
**Status:** Complete — T7.1–T7.3 green; see [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md).

```text
Reader → ring buffer → N workers (dissect+transform) → reorder by seq → Writer
```

1. Channel-based jobs with in-flight backpressure (`reorder_window_packets`).
2. Reader owns session learning (SDP ports, fragments, SIP TCP feed); workers transform.
3. Golden A/B: `-t 8` vs `-t 1` identical SHA-256 (T7.1).
4. Microbench + hyperfine recipe documented; §8 targets fail-soft until v1.0.

**Acceptance:** T7.1–T7.3 green.

---

## Phase 8 — Compliance UX & ops (2–3 days) ✅

**TDD entry:** T8.1 schema test for JSON metrics before expanding counters.  
**Status:** Complete — T8.1–T8.2 green; see [`docs/USAGE.md`](./docs/USAGE.md).

| Item | Detail |
|---|---|
| Full JSON metrics §6.2 | Stable `sanitization_counts` / `warnings` keys (zero-filled) |
| `--dry-run` parity | Same sanitization metrics, no write (`bytes_written=0`) |
| Bench recipe | Documented in [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) |
| Config schema strictness | Unknown `protocols.*` keys → exit 2; unknown top-level → warning |
| README + usage examples | Carrier mask, hash+salt, pipe, dry-run |

**Acceptance:** T8.1–T8.2 green.

---

## Phase 9 — Hardening & release (ongoing / 1 week to v0.1) ✅

**Status:** Complete for v0.1 readiness — T9.1 harness + smoke, T9.2 green, memory ceilings in place.  
See [`docs/FUZZING.md`](./docs/FUZZING.md) and [`docs/RELEASE.md`](./docs/RELEASE.md).

1. Fuzz: SIP text, Diameter AVP trees, PCAPNG blocks (`go test -fuzz`) — **T9.1** ☑  
2. Property: re-run on sanitized file → zero new sanitization counts — **T6.5** ☑  
3. Memory ceilings: reassembly / session LRU eviction under load ☑  
4. Security pass: no salt/CPNI in logs — **T9.2** ☑  
5. Tag **v0.1.0** when Phases 1–4 + RADIUS/GTP + fuzz smoke are done (manual tag; checklist in RELEASE.md).  
6. Tag **v1.0.0** when §8 perf ±15% on reference hardware and full fixture corpus passes.

**Acceptance:** T9.1–T9.2 green; fuzz-smoke in CI.

---

## Suggested milestone tags

| Tag | Meaning |
|---|---|
| `v0.1.0-alpha` | Phase 1–2 (SIP + Diameter mask) usable on UDP/TCP lab captures; T1.* + T2.* green |
| `v0.1.0` | + PCAPNG/media/CryptoPAn/RADIUS/GTP; T3–T5 core green |
| `v0.2.0` | Parallel pipeline + strip mode length changes; T6–T7 green |
| `v1.0.0` | Spec-complete for declared profile set; perf gates met; T9 nightly clean |

---

## Dependency graph (simplified)

```text
Phase 0 ──► Phase 1 (SIP) ──► Phase 2 (Diameter)
                │                    │
                └────────┬───────────┘
                         ▼
              Phase 3 (I/O) + Phase 4 (media/anon)
                         │
                         ▼
                   Phase 5 (RADIUS/GTP/…)
                         │
                         ▼
                   Phase 6 (strip/hash polish)
                         │
                         ▼
                   Phase 7 (parallel)
                         │
                         ▼
                   Phase 8–9 (ops/release)
```

---

## Near-term recommendation (next 2 weeks)

1. ~~Phases 0–9~~ **done** (fuzz smoke + security).  
2. Tag **v0.1.0** when ready ([`docs/RELEASE.md`](./docs/RELEASE.md)).  
3. Continue nightly fuzz toward **v1.0.0** perf gates.

Track progress by flipping test IDs ☐ → ☑ in the [red-test backlog](#red-test-backlog-by-phase) (or mirroring IDs as GitHub issues).
