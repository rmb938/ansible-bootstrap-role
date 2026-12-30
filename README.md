# ansible-bootstrap-role
Ansible Role to Bootstrap Servers

## Required variables

- `cloud_provider`, `cloud_region`: where the host runs, as in its hostname
  `<app>.<cloud_region>.<cloud_provider>.rmb938.me` (homelab: `hl`, `us-homelab1`). fluent-bit
  adds them to every record as `cloud.provider` / `cloud.region` and writes to the data stream
  `logs-fluentbit-<cloud_region>.<cloud_provider>` with `-` turned into `_`
  (homelab: `logs-fluentbit-us_homelab1.hl`). No defaults, so the role fails if they're unset.

## Tests

`tests/fluent-bit/run.py` runs the fluent-bit filters and `redact.lua` on sample records
(`tests/fluent-bit/*.json`) through a real fluent-bit and checks every output record, and that
no `FAKESECRET` gets through. CI runs it on every PR with fluent-bit from packages.fluentbit.io,
like the role. Locally, in the upstream container:

    tests/fluent-bit/run.py --podman cr.fluentbit.io/fluent/fluent-bit:5.2.2
