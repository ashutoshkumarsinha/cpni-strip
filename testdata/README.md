# Fixture corpus (see cpni-strip.md §10.1)

## Present

| File | Purpose |
|---|---|
| `sip_invite_sdp.pcap` | INVITE + PAI + SDP — Phase 1 |
| `sip_ims_register.pcap` | REGISTER + Authorization — Phase 1 |
| `sip_history_info_diversion.pcap` | History-Info / Diversion — Phase 1 |
| `sip_tcp_segmented.pcap` | Split SIP payload — Phase 1 |
| `diameter_cx_uar_uaa.pcap` | Cx UAR User-Name + Public-Identity — Phase 2 |
| `diameter_s6a_ulr_ula.pcap` | S6a Subscription-Data / MSISDN — Phase 2 |
| `diameter_with_auth_vectors.pcap` | CK/IK auth vectors — Phase 2 |
| `pcapng_with_secrets.pcapng` | DSB block for drop tests — Phase 3 |
| `rtp_g711.pcap` | INVITE SDP + RTP payload — Phase 4 |
| `ipv4_fragments.pcap` | Fragment budget stress — Phase 4 |
| `radius_access.pcap` | Access-Request User-Name / Calling-Station-Id — Phase 5 |
| `gtp_create_session.pcap` | GTPv2 Create Session IMSI/MSISDN — Phase 5 |
| `isup_iam.pcap` | ISUP IAM called/calling party — Phase 5 |

Regenerate: Phase 1–2 fixture tests, `TestPCAPNG_DSBDropped`, `TestStripMedia|TestFragmentBudget`, and `go test ./internal/pipeline/ -run 'RADIUS|GTP|ISUP'`.

## Planned

- (none for Phase 5; MGCP/H.248 deferred)
