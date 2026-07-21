# cpni-strip usage examples

Man-page style recipes for common carrier workflows. Full flag reference: `cpni-strip --help`.
Schema and metrics: [`cpni-strip.md`](../cpni-strip.md) §5–§6.

## Carrier mask (profile + media + IP anon + JSON audit)

```bash
cpni-strip \
  -i capture.pcapng -o clean.pcapng \
  -c configs/config.v2.yaml -p telecom-carrier-compliance \
  --strip-media --anon-ips -j
```

JSON metrics land on **stderr** (single line). Redirect separately from the capture:

```bash
cpni-strip -i in.pcap -o out.pcap -m mask --strip-media -j 2> audit.jsonl
```

## Hash mode with salt

```bash
# salt file should be chmod 600 / 400
cpni-strip -i in.pcap -o out.pcap -m hash --salt-file /etc/cpni/vault.salt -j
```

Ephemeral lab-only salt (not for compliance archives):

```bash
cpni-strip -i in.pcap -o out.pcap -m hash --allow-ephemeral-salt -j
```

## Dry-run (metrics only, no output file)

```bash
cpni-strip -i capture.pcapng -n -j
```

Sanitization counters match a real write for the same input/config; `bytes_written` is `0`.

## Pipe (stdin → stdout)

```bash
tcpdump -i eth0 -w - | cpni-strip -i - -o - -m mask --strip-media > clean.pcap
```

## Parallel workers

```bash
cpni-strip -i in.pcap -o out.pcap -m mask -t 8 -q
```

`-t 1` and `-t N` produce identical PCAP bytes (see Phase 7 / [`BENCHMARKS.md`](./BENCHMARKS.md)).

## Config strictness

Unknown keys under `protocols.*` are hard errors (exit `2`). Unknown top-level keys warn and are ignored.

```bash
# exits 2 — protocols.foo is not a supported protocol section
cpni-strip -i in.pcap -o out.pcap -c bad.yaml
```

## In-place overwrite

```bash
cpni-strip -i capture.pcap -o capture.pcap --in-place -m mask
```
