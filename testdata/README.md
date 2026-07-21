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

Regenerate: `go test ./internal/dissect/sip/ -run TestWritePhase1Fixtures`, `go test ./internal/dissect/diameter/ -run TestWritePhase2Fixtures`, and `go test ./internal/pcapio/ -run TestPCAPNG_DSBDropped` (writes secrets fixture).

## Planned

- `isup_iam.pcap`, `rtp_g711.pcap`, `radius_access.pcap`, `gtp_create_session.pcap`
- `ipv4_fragments.pcap`
