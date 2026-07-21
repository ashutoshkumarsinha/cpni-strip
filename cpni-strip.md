## Production Specification: `cpni-strip`

`cpni-strip` is a high-throughput, low-latency CLI tool engineered to ingest line-rate packet captures (PCAP/PCAPNG), parse nested telecom/IP stacks, and sanitize Customer Proprietary Network Information (CPNI) without destroying protocol structural integrity.

```text
[Raw PCAP/Stream] ──> [Zero-Copy Parser] ──> [Stateful Dissector] ──> [Transformation Engine] ──> [Checksum Recalculator] ──> [Sanitized PCAP]
```

### Purpose

Telecommunications carriers and vendors routinely share packet captures with vendors, labs, and regulators. Those captures often contain CPNI (subscriber telephone numbers, SIP URIs, Diameter subscription identities, calling/called party addresses, RADIUS identities, and related signaling). `cpni-strip` produces a structurally valid, analysis-friendly trace in which CPNI fields are stripped, masked, or deterministically hashed according to an explicit policy — with first-class sanitizers for **SIP** and **Diameter** messages.

### Goals

- Preserve protocol decodeability in Wireshark, `tshark`, and common telecom analyzers after sanitization.
- Process multi-gigabyte captures at near wire-rate on commodity x86_64 / aarch64 hardware.
- Support streaming I/O (`stdin`/`stdout` named pipes) for in-line pipeline use.
- Provide deterministic, auditable transformations suitable for compliance review.
- Fail closed under `--strict` when a layer cannot be verified or safely transformed.

### Non-Goals

- Full TLS/SRTP payload decryption (encrypted bodies are left opaque; only cleartext layers are sanitized).
- Interactive GUI analysis or packet editing.
- Guaranteeing semantic equivalence of media (RTP payloads may be dropped entirely).
- Acting as a general-purpose anonymizer for arbitrary application protocols outside the supported profile set.

---

## 1. Advanced Architecture & Pipeline Design

To process multi-gigabyte traces without hitting memory walls, the utility uses an asynchronous, zero-copy pipeline pattern implemented in Rust (relying on `nom` / `pcap-parser`) or Go (`gopacket` utilizing strict object pooling).

```text
                      ┌───────────────┐
                      │  Block Reader │ (Worker Pool Thread)
                      └───────┬───────┘
                              │ Zero-Copy Ring Buffer Slice
                              ▼
                      ┌───────────────┐
                      │ Layer Parsing │ (Worker Thread - Layers 2-4)
                      └───────┬───────┘
                              │
                              ▼
               ┌─────────────────────────────┐
               │ Stateful Protocol Dissector │ (Worker Thread - Layers 5-7)
               └──────────────┬──────────────┘
                              │
                              ▼
               ┌─────────────────────────────┐
               │    In-Place Transformer     │ (Mutation Matrix)
               └──────────────┬──────────────┘
                              │
                              ▼
               ┌─────────────────────────────┐
               │    Incremental Checksum     │ (Hardware accelerated)
               └──────────────┬──────────────┘
                              │
                              ▼
                      ┌───────────────┐
                      │ Ordered Writer│ (Single-threaded I/O Ring)
                      └───────────────┘
```

## 1.1 Concurrency Model

- Worker Pool Architecture: A master thread reads the packet stream into a lock-free ring buffer. Packet metadata and payload slices are distributed across a thread pool using a round-robin mechanism.
- Ordered Egress: To ensure the output packet order perfectly matches the input trace, chunks are assigned monotonically increasing sequence numbers and reordered in an egress queue before writing to disk.
- Backpressure: When the egress reorder window fills (default: `2 × threads × 1024` packets), the reader blocks rather than unbounded buffering.
- Affinity (optional): `--cpu-affinity` may pin worker threads to NUMA-local cores when available.

## 1.2 Zero-Copy Transformation Matrix

- In-Place Mutation: Modifications happen directly on the byte slice memory allocations mapped from the input block.
- Dynamic Resizing: When masking or stripping changes header sizes (e.g., shortening a SIP `From` URI), packet lengths (`CapLen` and `WireLen`) are mutated dynamically. Subsequent payload byte sequences are shifted using vectorized instructions (`memmove`).
- Copy-on-Grow: If a transform would expand a field beyond the original slice capacity (rare; hash mode with longer digests), the packet is copied into a growable arena buffer for that frame only.
- Length Invariants: After mutation, `CapLen ≤ WireLen` must hold. When payload is truncated, both are set to the new captured length unless `--preserve-wirelen` is set (records original on-wire size for forensics while writing truncated bytes).

## 1.3 Capture Format Support

| Format | Read | Write | Notes |
|---|---|---|---|
| Classic PCAP (libpcap) | Yes | Yes | Linktypes: Ethernet, Linux SLL/SLL2, Raw IP, Null/Loopback |
| PCAPNG | Yes | Yes | Preserves Interface Description Blocks; strips/redacts Secrets and Decryption Key blocks |
| Compressed input (`.gz`, `.zst`) | Yes | Optional | Transparent inflate on read; `--compress=zstd\|gzip` on write |

PCAPNG-specific rules:

- Interface Description Blocks (`idb`): Pass through unchanged (linktype, snaplen, name/description options).
- Name Resolution Blocks (`nrb`): Hostname/IP mappings are treated as CPNI and dropped or hashed per `--mode`.
- Decryption Secrets Blocks (`dsb`): Always dropped from output (contain TLS/SSH/Wi-Fi keys).
- Custom Options / Comments: Scanned for phone-number and URI patterns when `--scan-comments` is enabled (default: on).

## 1.4 Streaming & Memory Bounds

- Maximum in-flight memory ≈ `buffer_size_mb` + per-worker parse scratch (default scratch: 4 MiB × threads).
- Reassembly budgets (SIP-over-TCP, IP fragments) are capped via `engine.max_reassembly_bytes` (default: 64 MiB). Excess triggers skip-with-warning, or abort under `--strict`.
- Circular session tables (SDP↔RTP port maps, TCP stream IDs) use LRU eviction with configurable TTL (`engine.session_ttl_secs`, default: 300).

---

## 2. Deep Protocol Dissection & Sanitization Rules

The tool acts statefully across deep telecom layers. Simple regex manipulation is blocked to prevent data corruption or missing obfuscations in split packets.

### Transformation Modes (global fallback via `--mode`)

| Mode | Behavior | Length | Cross-trace correlation |
|---|---|---|---|
| `strip` | Remove field value / attribute entirely where protocol allows; otherwise overwrite with empty/minimal valid token | May shrink | None |
| `mask` | Overwrite sensitive octets with `mask_char` (default `X`) or nibble `0xF` for BCD | Preserved | None |
| `hash` | HMAC-SHA-256 (or SHA-256 + pepper) truncated/encoded to fit field constraints | Preserved when possible | Deterministic given same salt |

Per-protocol profile actions override the global mode.

## 2.0 Layers 2–3 (Link & Network)

- Ethernet / VLAN / QinQ: MAC addresses optionally anonymized via `--anon-macs` (locally administered bit set; OUI optionally preserved with `--preserve-oui`).
- MPLS: Labels passed through; no CPNI assumed in label stack.
- IPv4 / IPv6: Address anonymization via CryptoPAn when `--anon-ips` is set. Hop-by-hop / destination options are not rewritten unless they embed addresses already covered.
- IP Fragments: Fragments are reassembled within budget before L4+ sanitization; unreassembled fragments are emitted unchanged with a metric warning unless `--strict`.
- ICMP / ICMPv6: Embedded original datagrams are recursively sanitized with the same policy (one nesting level deep).

## 2.1 SIP Message CPNI Stripping (RFC 3261 / 3GPP IMS)

SIP messages are fully parsed as text (request-line / status-line, headers, body). CPNI is removed from identity-bearing headers, URI userinfo, and related IMS extensions while keeping dialog/routing structure intact for analysis.

### 2.1.1 Transport & Framing

- UDP: one SIP message per datagram (or first message if coalesced); trailing bytes ignored with a warning.
- TCP / SCTP / cleartext TLS: stream reassembly using `Content-Length` (mandatory for non-UDP). Messages spanning packets are sanitized only after a complete message is buffered within `max_reassembly_bytes`.
- Detection: first line matching `^(SIP/2\.0 |\S+ sip[s]?:)` (case-insensitive method / version). Ports 5060/5061 and dynamic SDP-signaled signaling ports are classified as SIP candidates.

### 2.1.2 URI & Identity Transform Rules

Applies to every `sip:`, `sips:`, and `tel:` URI in scoped headers and (optionally) the request URI.

| Component | Default action (`preserve_domain: true`) | `strip` mode | `mask` mode | `hash` mode |
|---|---|---|---|---|
| Userinfo (`user` / `telephone-subscriber` before `@`) | Sanitize | Remove userinfo; keep `@host` or bare host | Replace digits/alpha with `mask_char` | HMAC digest truncated to original userinfo length |
| `tel:` number | Sanitize | Empty/`anonymous` | Mask digits | Hash digits (E.164-normalized if enabled) |
| Host / domain / IP | Preserve | Preserve | Preserve | Preserve (unless `--anon-ips` rewrites literal IPs) |
| URI parameters (`user=phone`, `transport=`, `ttl=`) | Preserve | Preserve | Preserve | Preserve |
| Display name (`"Alice" <sip:...>`) | Sanitize | Remove display name | Mask display name | Hash display name |
| `tag=` dialog params | Preserve | Preserve | Preserve | Preserve |

Example (`mask`, `preserve_domain: true`):

```text
Before: From: "Alice" <sip:+12025550143@ims.example.com>;tag=a9B8
After:  From: "XXXXX" <sip:XXXXXXXXXXXX@ims.example.com>;tag=a9B8
```

Example (`strip`, `preserve_domain: true`):

```text
Before: To: <sip:+12025550999@10.0.1.5;user=phone>
After:  To: <sip:anonymous@10.0.1.5;user=phone>
```

### 2.1.3 Headers Subject to CPNI Sanitization

**Always in scope (default profile):**

| Header | CPNI content | Notes |
|---|---|---|
| Request-URI / `To` | Called party identity | Request-URI sanitized like `To` |
| `From` | Calling party identity + display name | Keep `tag` |
| `Contact` | Reachability URI userinfo | Keep `;expires`, `;+sip.instance` host portion; UUID in `+sip.instance` optionally hashed via `hash_instance_ids` |
| `P-Asserted-Identity` | Network-asserted caller ID | 3GPP / RFC 3325 — primary CPNI vector |
| `P-Preferred-Identity` | UE-preferred identity | |
| `P-Called-Party-ID` | Original called party | |
| `Remote-Party-ID` | Legacy asserted ID | |
| `History-Info` / `P-Served-User` | Diversion / served user URIs | Each hi-targeted URI sanitized |
| `Diversion` / `CC-Diversion` | Redirecting numbers | |
| `Identity` / `Identity-Info` | PASSporT / cert URIs that embed numbers | Strip signature body under `strip`; mask/hash compact form under other modes |
| `Authorization` / `Proxy-Authorization` | Digest `username=` (often IMPU/IMPI) | Sanitize `username`; leave `realm`, `nonce`, `response` shape intact (response becomes invalid — acceptable for sanitized traces) |
| `P-Associated-URI` | Registered public identities | Each URI in list sanitized |
| `P-Charge-Info` / `P-Charging-Vector` | Charging identifiers tied to subscriber | Sanitize `icid-value` only if `sanitize_charging: true` (default: false — keep for CDR correlation) |

**Optionally in scope (off by default):**

| Header | Flag / config | Rationale |
|---|---|---|
| `Call-ID` | `preserve_call_id: false` | Usually kept for dialog correlation across the trace |
| `Via` branch / received | `sanitize_via_userinfo: true` | Only if userinfo appears in Via URI (rare) |
| `Reply-To`, `Alert-Info`, `Call-Info`, `Error-Info` | `scan_info_headers: true` | URIs may embed numbers |
| `Geolocation` / `Geolocation-Routing` | `sanitize_geolocation: true` | Location is sensitive; often CPNI-adjacent |

**Body handling:**

- SDP parts: see §2.1.5.
- `application/pidf+xml`, `application/vnd.3gpp.*`, MSML/VXML: scan for E.164 / `sip:` / `tel:` and apply the same URI rules when `scan_bodies: true` (default: true).
- Multipart MIME: each part dissected independently; `Content-Length` rewritten after mutation.

### 2.1.4 SIP Structural Integrity After Strip

- After any length-changing transform, recompute message `Content-Length` and enclosing TCP segment / IP lengths / L4 checksums (§6.1).
- Do not break required headers: empty `From`/`To` are replaced with `sip:anonymous@anonymous.invalid` when strip would leave a missing URI.
- Compact header forms (`f:`, `t:`, `m:`, `i:`, `v:`) are recognized and rewritten in the same form as received.
- Header folding (CRLF + WSP) is unfolded for parse, re-folded only if the original line was folded and length still fits policy (`refold_headers`, default: false → emit single-line headers).

### 2.1.5 SDP in SIP Bodies (RFC 4566)

- Strip `o=` username (second field); preserve session-id / version / addr-type for correlation unless `--anon-ips`.
- Strip `i=` session information lines.
- Sanitize `p=` (phone) and `e=` (email) lines: remove under `strip`, mask/hash under other modes.
- Anonymize `c=` / media-level addresses when `--anon-ips`.
- Always strip `a=crypto`, `a=key-mgmt`, cleartext SRTP master keys, and `a=identity` assertions.

---

## 2.1a Diameter Message CPNI Stripping (RFC 6733 / 3GPP Cx·Sh·Rx·Gx·Gy·S6a·S6d·Swx)

Diameter is parsed as a binary Command Code + AVP tree (including Grouped AVPs). CPNI lives primarily in subscription, public/private identity, and MSISDN-related AVPs. The dissector walks nested Grouped AVPs recursively.

### 2.1a.1 Message Framing

- Native Diameter (TCP/SCTP port 3868) and Diameter-over-TLS cleartext captures.
- Validate Version=`1`, message length, and padding (AVPs padded to 32-bit boundaries). Malformed messages: skip + warn, or abort under `--strict`.
- Application-ID is recorded in metrics but does not gate sanitization — the same AVP code table applies across Cx, Sh, Rx, Gx, Gy, S6a, S6d, Swx, and base Accounting.

### 2.1a.2 CPNI AVP Catalog (default in-scope)

| AVP Name | Code | Vendor | Encoding | Transform notes |
|---|---|---|---|---|
| User-Name | 1 | IETF | UTF-8 (NAI / IMPI) | Mask/hash/strip local-part; optionally preserve realm after `@` (`preserve_nai_realm: true`) |
| Subscription-Id | 443 | IETF | Grouped | Recurse into child AVPs |
| Subscription-Id-Type | 450 | IETF | Enumerated | Preserve (needed to interpret Data) |
| Subscription-Id-Data | 444 | IETF | UTF-8 (MSISDN / IMSI / IMPU) | Primary CPNI — always sanitize |
| Public-Identity | 601 | 3GPP (10415) | UTF-8 SIP URI / tel URI | Apply SIP URI rules (§2.1.2) |
| MSISDN | 701 | 3GPP | TBCD / UTF-8 per app | Nibble-aware mask/hash |
| User-Identity | 700 | 3GPP | Grouped (Public-Identity / MSISDN) | Recurse |
| Wildcarded-Public-Identity | 634 | 3GPP | UTF-8 | Sanitize |
| Wildcarded-IMPU | 636 | 3GPP | UTF-8 | Sanitize |
| SIP-Auth-Data-Item | 612 | 3GPP | Grouped | Sanitize nested identities; **always strip** authentication vectors (see below) |
| Confidentiality-Key / Integrity-Key | 625 / 626 | 3GPP | OctetString | Always zeroed (not CPNI, but secret material) |
| SIP-Authorization | 608 | 3GPP | OctetString | Always strip/zero |
| Calling-Station-Id | 31 | IETF | UTF-8 | Sanitize |
| Called-Station-Id | 30 | IETF | UTF-8 | Sanitize |
| Framed-IP-Address / Framed-IPv6-Prefix | 8 / 97 | IETF | Address | Anonymize when `--anon-ips` |
| Subscription-Data | 1400 | 3GPP (S6a) | Grouped | Recurse; sanitize MSISDN / Nested identities |
| IMEI / IMEISV | — / vendor | 3GPP | TBCD | Sanitize when present in Equipment-Status / Terminal-Information groups |
| Location-Information / User-CSG-Information | various | 3GPP | Grouped | Sanitize if `sanitize_location: true` (default: true for carrier-compliance profile) |

### 2.1a.3 Diameter Transform Mechanics

- **`mask`:** Overwrite AVP Data octets in place with `mask_char` (UTF-8) or `0xFF`/`0xF` nibble fill (TBCD). AVP Length and flags unchanged → no Diameter header length rewrite.
- **`hash`:** Replace Data with truncated HMAC digest encoded to the original Data length (UTF-8 hex/base32 cropped; TBCD digit count preserved). Length unchanged.
- **`strip`:** Preferred for OctetString secrets (keys, SIP-Authorization). For identity AVPs, either (a) set Data to literal `anonymous` / zero-length where the application allows, and rewrite AVP Length + parent Grouped lengths + Diameter Message Length, or (b) fall back to in-place mask when length rewrite is disabled (`diameter.allow_length_change: false`, default: false for wire-stability).
- **Grouped AVPs:** Depth-first walk; after child length changes, recompute parent AVP lengths upward to the Diameter header.
- **Flags:** `M` (Mandatory) and `V` (Vendor) bits preserved. Vendor-ID left intact.
- **End-to-End / Hop-by-Hop IDs:** Preserved for transaction correlation.
- **Answer vs Request:** Same AVP policy on CER/CEA, AAR/AAA, SAR/SAA, UAR/UAA, MAR/MAA, ULR/ULA, CCR/CCA, ACR/ACA, etc.

### 2.1a.4 Diameter Integrity After Mutation

- Recalculate Diameter `Message Length` when any AVP length changes.
- Recalculate TCP/SCTP/IP lengths and L4 checksums (§6.1).
- Do not recompute Diameter security (TLS records remain opaque; cleartext Diameter has no mandatory checksum).
- Proxy-Info / Route-Record AVPs are preserved (topology) unless `sanitize_topology: true`.

### 2.1a.5 Worked Example

```text
AVP Subscription-Id (443) Grouped
  ├─ Subscription-Id-Type (450) = END_USER_E164 (0)
  └─ Subscription-Id-Data (444) = "12025550199"

mask → Subscription-Id-Data = "XXXXXXXXXXX"   (length preserved)
hash → Subscription-Id-Data = "a1c3e809f1b"  (truncated HMAC, same length)
strip (allow_length_change) → Data = "anonymous" + parent/message lengths rewritten
```

---

## 2.1b Other Layer 5/7 Telecom Protocols

- ISUP / SS7 (ITU-T Q.763): Binary offset parsing. Identifies parameters by parameter code.
    
    - _Rule:_ Calling Party Number (0x0A), Called Party Number (0x04), Optional Backward Call Indicators, Location Number, Generic Number, Redirecting Number, Original Called Number. Overwrites payload with fixed padding digits (`0xF` / filler) or hashed BCD under `hash` mode.
    
- RADIUS (RFC 2865 / 2866): Attributes 1 (User-Name), 31 (Calling-Station-Id), 32 (NAS-Identifier optional), 30 (Called-Station-Id) stripped/masked/hashed. Authenticator and Message-Authenticator recomputed when attributes change length and a shared secret is supplied via `crypto.radius_secret_path` (otherwise attribute values are overwritten in place to preserve packet length).
- GTP-C / GTP-U (3GPP TS 29.060 / 29.281): IMSI, MSISDN, IMEI Information Elements sanitized; TEIDs preserved by default for bearer correlation (`gtp.preserve_teid: true`).
- MGCP / Megaco (H.248): Endpoint names and observed events containing E.164 patterns masked.

## 2.2 Layer 4 Media Tracking

- Stateful RTP/RTCP Association: The tool parses SIP SDP sessions on the fly to dynamically compile an in-memory map of active UDP ports dynamically allocated for voice/video. Port maps expire with `session_ttl_secs` or on SIP `BYE`/`CANCEL` when correlated.
- RTP Handling: Drops all payload bytes following the fixed 12-byte RTP header (and extension headers if present) when `--strip-media` or profile `rtp.action: strip_payload`. Modifies `CapLen` to match the exact size of the isolated header. SSRC and sequence numbers are preserved for timeline analysis.
- SRTP: When payload is encrypted, `--strip-media` still truncates after the RTP header (+ extensions); master keys in SDP are stripped as above.
- RTCP Handling: Parses Compound RTCP packets. Explicitly zeros out SDES (Source Description) items including CNAME, NAME, EMAIL, and PHONE while maintaining Sender/Receiver Report statistics. APP packets with unknown names are zeroed.

## 2.3 Encoding & Normalization Rules

- E.164 detection: Leading `+`, national prefixes, and tel: URIs normalized before hash so `+12025550199` and `12025550199` (when profile `normalize_e164: true`) produce the same digest.
- BCD / TBCD (ISUP, GTP, Diameter MSISDN): Nibble-aware transform; filler nibble `0xF` preserved at end-of-digit.
- UTF-8 SIP headers & Diameter AVPs: Mask/hash operates on decoded code points, then re-encodes; invalid UTF-8 sequences are byte-masked.
- NAI / IMPI (`user@realm`): When `preserve_nai_realm: true`, only the local-part before `@` is sanitized (SIP userinfo and Diameter User-Name).
- Case folding: SIP header names matched case-insensitively; values hashed after optional RFC 3261 escaping unescape. Diameter AVP names in config are resolved case-insensitively to codes.

---

## 3. High-Performance Cryptographic Anonymization

When users select `--mode hash`, identities are masked but trace cross-correlation capabilities are preserved.

```text
Raw Field Value: "+12025550199" 
       │
       ▼
┌────────────────┐
│ HMAC-SHA-256   │ <── Pepper/Salt (Sourced via `--salt-file` or Ephemeral CSPRNG)
└──────┬─────────┘
       │
       ▼
Output Hex String: "a1c3e809f...b2" ──> Formatted to match original protocol length constraints
```

- Keyed Hashing: Prefer HMAC-SHA-256 with the salt as key. If salt file is absent and `--allow-ephemeral-salt` is set, a CSPRNG salt is generated per run and printed as a hex fingerprint to stderr (correlation across runs will not hold).
- Salt File Format: Raw 32+ bytes, or hex-encoded ASCII. Permissions must be `0600`/`0400` on Unix or the tool warns (fails under `--strict`).
- Truncation: Digests are truncated and base-encoded (hex or Crockford base32) to satisfy protocol length limits (e.g., ISUP BCD digit count, SIP userinfo max). Truncation length is profile-configurable (`truncate_to_length`).
- IP Anonymization (CryptoPAn Algorithm): Implements prefix-preserving IP anonymization for IPv4 and IPv6. If two original IPs share a `/24` (or configured prefix), their obfuscated variants will securely share an identical anonymized prefix. `preserve_subnets` lists CIDRs that pass through untransformed (e.g., RFC1918 lab ranges).
- Hardware Acceleration: Leverages runtime CPU detection to use native Intel `SHA-NI` or ARMv8 Crypto Extensions for wire-speed hashing.
- No Secret Leakage: Salt material, RADIUS secrets, and raw pre-image CPNI must never appear in verbose logs. Verbose mode emits only field type, packet number, and post-image fingerprint prefix (8 hex chars).

---

## 4. Advanced CLI Interface Spec

## Comprehensive Option Matrix

```bash
cpni-strip [FLAGS] [OPTIONS] --input <INPUT> --output <OUTPUT>
```

```shell
Flags:
  -s, --strip-media         Completely drop RTP/SRTP application payloads
      --anon-ips            Enable prefix-preserving IP address anonymization
      --anon-macs           Anonymize Ethernet MAC addresses
      --preserve-oui        With --anon-macs, keep the 3-byte OUI intact
      --preserve-wirelen    Keep original WireLen when CapLen shrinks
      --scan-comments       Redact phone/URI patterns in PCAPNG comments (default: true)
      --strict              Abort immediately if any packet checksum fails validation
                            or a mandatory transform cannot be applied
      --allow-ephemeral-salt  Permit CSPRNG salt when --salt-file is omitted (hash mode)
  -n, --dry-run             Parse and report metrics without writing an output capture
  -v, --verbose             Print per-packet transformation mapping details to stderr
  -j, --json                Format stderr metrics output as a single-line JSON string
  -q, --quiet               Suppress non-error stderr (metrics still emitted with -j)
  -h, --help                Prints help information
  -V, --version             Print version, commit, and CPU feature flags

Options:
  -i, --input <FILE>        Path to input PCAP/PCAPNG. Supports '-' for stdin named pipes.
  -o, --output <FILE>       Path to output sanitized file. Supports '-' for stdout.
  -c, --config <FILE>       Path to specific validation yaml configuration.
  -m, --mode <STRATEGY>     Global fallback: 'strip', 'mask', or 'hash'. [default: mask]
  -p, --profile <NAME>      Select a named profile from the config file.
      --salt-file <FILE>    Path to 32-byte secret key file for deterministic hashing.
      --compress <ALG>      Output compression: 'none', 'gzip', or 'zstd'. [default: none]
  -t, --threads <NUM>       Target worker thread count. [default: logical core count]
      --snaplen <NUM>       Override output snapshot length (0 = preserve input).
```

### Usage Examples

```bash
# Compliance mask for carrier handoff
cpni-strip -i capture.pcapng -o clean.pcapng -c config.v2.yaml \
  -p telecom-carrier-compliance --strip-media --anon-ips -j

# Deterministic hash mode for multi-lab correlation
cpni-strip -i in.pcap -o out.pcap -m hash --salt-file /etc/cpni/vault.salt -t 16

# Streaming pipeline
tcpdump -i eth0 -w - | cpni-strip -i - -o - -m mask --strip-media | gzip > clean.pcap.gz
```

---

## 5. Enterprise Configuration Schema (`config.v2.yaml`)

```yaml
version: "2.0"
engine:
  threads: 8
  buffer_size_mb: 128
  fail_on_malformed: false
  max_reassembly_bytes: 67108864
  session_ttl_secs: 300
  reorder_window_packets: 16384

crypto:
  pepper_salt_path: "/etc/cpni/vault.salt"
  radius_secret_path: "/etc/cpni/radius.secret"  # optional; enables Message-Authenticator repair
  ip_anonymization:
    enabled: true
    preserve_subnets: [ "10.0.0.0/8", "192.168.1.0/24" ]
  mac_anonymization:
    enabled: false
    preserve_oui: true

profiles:
  - name: "telecom-carrier-compliance"
    normalize_e164: true
    protocols:
      sip:
        action: "mask"
        mask_char: "X"
        preserve_domain: true
        preserve_call_id: true
        sanitize_charging: false
        hash_instance_ids: false
        scan_bodies: true
        scan_info_headers: true
        sanitize_geolocation: true
        sanitize_via_userinfo: false
        refold_headers: false
        target_headers:
          - From
          - To
          - Contact
          - P-Asserted-Identity
          - P-Preferred-Identity
          - P-Called-Party-ID
          - Remote-Party-ID
          - History-Info
          - P-Served-User
          - Diversion
          - P-Associated-URI
          - Authorization
          - Proxy-Authorization
          - Identity
      sdp:
        action: "strip"
        strip_keys: true
        strip_phone_email: true
      isup:
        action: "hash"
        truncate_to_length: 10
        parameter_codes: [ 0x04, 0x0A, 0x3E, 0xC0 ]
      diameter:
        action: "mask"
        mask_char: "X"
        allow_length_change: false
        preserve_nai_realm: true
        sanitize_location: true
        sanitize_topology: false
        strip_auth_vectors: true   # always zero CK/IK/SIP-Authorization
        # Explicit AVP allow-list (name or code). Grouped AVPs imply recursive child walk.
        avps:
          - User-Name              # 1
          - Subscription-Id        # 443 (grouped)
          - Subscription-Id-Data   # 444
          - Calling-Station-Id     # 31
          - Called-Station-Id      # 30
          - Public-Identity        # 601 / vendor 10415
          - MSISDN                 # 701 / vendor 10415
          - User-Identity          # 700 (grouped)
          - Wildcarded-Public-Identity
          - Wildcarded-IMPU
          - SIP-Auth-Data-Item     # nested identities + strip keys
          - Subscription-Data      # S6a grouped
          - Terminal-Information   # IMEI / IMEISV when present
      radius:
        action: "strip"
        attributes: [ 1, 31, 32 ] # User-Name, Calling-Station-ID, Called-Station-ID
      gtp:
        action: "mask"
        preserve_teid: true
        ie_types: [ "imsi", "msisdn", "imei" ]
      rtp:
        action: "strip_payload"
      rtcp:
        action: "sanitize_sdes"
```

Schema validation: unknown top-level keys are warnings; unknown keys under `protocols.*` are hard errors. `version` must be `"2.0"` or the tool exits with code `2`.

---

## 6. Verification, Recalculation, & Auditing

## 6.1 Checksum Recalculation Layer

Every time a packet's payload is shortened, masked, or mutated, lower-layer validation fields become invalid. `cpni-strip` recomputes the following before writing the packet to the output buffer:

- IPv4 Header: 16-bit one's complement sum.
- IPv6: No header checksum; upper-layer pseudo-header checksums updated when addresses or lengths change.
- TCP/UDP Checksums: Pseudo-header-backed checksum generation utilizing standard SIMD lanes vector optimizations (`AVX2` / `NEON`).
- ICMP / ICMPv6: Recalculated when embedded payloads change.
- Layer-2 FCS: Not recomputed (most captures omit FCS; if present and linktype includes it, FCS bytes are stripped or left as-is with a warning).

Under `--strict`, input packets with invalid L3/L4 checksums before transformation cause exit code `4` unless `engine.fail_on_malformed: false` and the packet is marked `skipped_bad_checksum` in metrics.

## 6.2 Compliance Auditing Output

To ensure mathematical accuracy and regulatory assurance, compliance metrics are piped cleanly to `stderr` or redirected to a log aggregation pipeline via standard outputs.

```json
{
  "timestamp": "2026-07-20T18:31:00Z",
  "tool_version": "2.0.0",
  "status": "SUCCESS",
  "input": { "path": "capture.pcapng", "format": "pcapng", "packets": 5210084 },
  "output": { "path": "clean.pcapng", "format": "pcapng" },
  "profile": "telecom-carrier-compliance",
  "mode": "mask",
  "metrics": {
    "packets_total": 5210084,
    "packets_transformed": 448211,
    "packets_skipped": 12,
    "bytes_read": 421930211,
    "bytes_written": 182390110,
    "sanitization_counts": {
      "sip_messages_parsed": 18440,
      "sip_uris_obfuscated": 12044,
      "sip_headers_touched": 15210,
      "sip_display_names_masked": 4022,
      "sip_auth_usernames_masked": 880,
      "sip_bodies_scanned": 9100,
      "diameter_messages_parsed": 6200,
      "diameter_avps_masked": 4410,
      "diameter_avps_stripped": 312,
      "diameter_auth_vectors_zeroed": 290,
      "diameter_grouped_walks": 2100,
      "isup_parameters_masked": 4012,
      "radius_attributes_dropped": 850,
      "gtp_ies_masked": 640,
      "rtp_payload_bytes_stripped": 239540101,
      "rtcp_sdes_zeroed": 1102,
      "ips_anonymized": 88210,
      "macs_anonymized": 0,
      "pcapng_secrets_blocks_dropped": 2
    },
    "warnings": {
      "reassembly_budget_exceeded": 3,
      "unreassembled_fragments": 9,
      "bad_input_checksums": 0
    }
  },
  "execution_duration_ms": 1892,
  "throughput_pps": 2753741,
  "salt_fingerprint": "a1c3e809f1b2c3d4"
}
```

`salt_fingerprint` is the first 16 hex chars of SHA-256(salt); never the salt itself.

## 6.3 Determinism Guarantees

Given identical input bytes, config, salt, thread-independent transforms, and stable profile settings, output PCAP bytes are bitwise identical across runs and hosts (aside from optional compression framing). Worker parallelism must not affect transform results—only scheduling of independent packets.

---

## 7. Error Handling & Exit Matrix

The CLI adheres to strict POSIX exit code design standards:

| Exit Code | Classification | Triggering Condition |
|---|---|---|
| `0` | Success | Execution completed; trace safely sanitized. |
| `1` | Runtime Error | IO failure, file permissions denied, missing inputs, write pipe broken. |
| `2` | Configuration Error | Target YAML file contains invalid schemas or bad tokens; unknown profile name. |
| `3` | Malformed Capture | Input file corrupt, or invalid magic bytes detected. |
| `4` | Compliance Violation | Under `--strict` mode, a packet layer could not be reliably verified or transformed. |
| `5` | Resource Limit | Reassembly/session/memory budgets exceeded under fail-closed policy. |
| `130` | Interrupted | SIGINT/SIGTERM; partial output is deleted unless `--keep-partial` is set. |

Signal handling: on SIGINT/SIGTERM, finish the current packet, flush metrics JSON, and remove incomplete output by default.

---

## 8. Performance Targets

Reference hardware: 16-core x86_64 (AVX2 + SHA-NI), NVMe source/dest, Ethernet-linktype SIP/RTP mix (~60% media by bytes).

| Scenario | Target |
|---|---|
| Mask mode, `--strip-media`, 8 workers | ≥ 2.5 Mpps or ≥ 3 Gbps (whichever bounds first) |
| Hash mode + CryptoPAn IPs | ≥ 70% of mask-mode throughput |
| Peak RSS | ≤ `buffer_size_mb` + 256 MiB + (4 MiB × threads) |
| Startup to first packet | ≤ 100 ms (excluding config/salt disk I/O) |

Implementations should ship a `cpni-strip bench` subcommand or documented `hyperfine` recipe against fixture traces in `testdata/`.

---

## 9. Security Considerations

- Treat input captures as sensitive until sanitization completes; prefer writing output to the same confidentiality tier.
- Never log pre-image CPNI, salt bytes, or RADIUS secrets.
- Refuse to write output onto the input path unless `--in-place` is explicitly set (atomic temp + rename).
- Clear growable arenas and session tables on exit (best-effort `memset` before free).
- Supply chain: reproducible builds; pin crypto dependencies; no network access required at runtime.

---

## 10. Testing & Acceptance Criteria

### 10.1 Fixture Corpus

- `testdata/sip_invite_sdp.pcap` — `From`/`To`/`P-Asserted-Identity` userinfo masked; display names masked; SDP `o=` / `p=` / keys stripped; checksums valid.
- `testdata/sip_tcp_segmented.pcap` — reassembly then sanitize; no partial-header corruption; `Content-Length` corrected.
- `testdata/sip_ims_register.pcap` — `P-Associated-URI`, `Authorization` username, `Contact` `+sip.instance` handled per profile.
- `testdata/sip_history_info_diversion.pcap` — every nested URI in `History-Info` / `Diversion` sanitized.
- `testdata/diameter_cx_uar_uaa.pcap` — Public-Identity / User-Name sanitized; Hop-by-Hop ID preserved; Wireshark Diameter decode succeeds.
- `testdata/diameter_s6a_ulr_ula.pcap` — Subscription-Data MSISDN / IMEI masked; grouped lengths consistent when `allow_length_change: true`.
- `testdata/diameter_with_auth_vectors.pcap` — CK/IK/SIP-Authorization zeroed; identity AVPs masked.
- `testdata/isup_iam.pcap` — BCD party numbers masked/hashed; message still Q.763-decodable.
- `testdata/rtp_g711.pcap` — with `--strip-media`, only RTP headers remain; RTCP SDES zeroed.
- `testdata/radius_access.pcap` — attributes removed/masked per profile.
- `testdata/gtp_create_session.pcap` — IMSI/MSISDN sanitized; TEID preserved.
- `testdata/pcapng_with_secrets.pcapng` — DSB blocks absent in output.
- `testdata/ipv4_fragments.pcap` — reassembled path sanitized; metrics record fragment handling.

### 10.2 Property Checks

- Output opens in Wireshark/`tshark` without dissectors aborting on sanitized frames.
- SIP: no residual E.164 / `sip:+` userinfo in scoped headers after mask/strip (asserted via `tshark -T fields` checks).
- Diameter: no residual cleartext MSISDN/IMPU in Subscription-Id-Data / Public-Identity after sanitize; Message Length equals sum of padded AVPs.
- Round-trip: `cpni-strip` on an already-sanitized file is a no-op (zero new sanitization counts) when using the same profile.
- Fuzz: mutated SIP/Diameter/ISUP/RADIUS payloads never panic; under non-strict mode, bad packets are skipped and counted.

### 10.3 Acceptance

A release candidate is accepted when all fixture tests pass, exit-code matrix is covered by integration tests, and performance targets in §8 are met on reference hardware (±15%).

---

## 11. Versioning & Compatibility

- CLI flag stability: flags in §4 are covered by semver MAJOR.MINOR; unknown flags are errors.
- Config `version: "2.0"` is the current schema; future `2.x` additions must be backward compatible; breaking schema changes bump to `3.0`.
- Output capture major format (PCAP vs PCAPNG) matches input unless `--output-format` is added in a future minor.

---

## 12. Implementation Notes (Informative)

- Preferred language: Rust (`pcap-parser`, `nom`, `ring`/`aws-lc-rs` for HMAC) for memory safety at zero-copy boundaries; Go is acceptable with explicit buffer pooling and bounds audits.
- Dissectors should share a common `FieldRef { packet_id, layer, offset, len, encoding }` so the transformation engine remains protocol-agnostic.
- Prefer incremental checksum updates when only a small field changes; fall back to full recompute on length shifts.
