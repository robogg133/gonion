# Security policy

Gonion provides a pure-Go Tor client and onion-v3 service with authenticated
directory trust, explicit relay identity pins, persistent public guards, and
guard-scoped path-bias accounting.

## Reporting

Report suspected vulnerabilities privately rather than opening a public issue with
exploit details. Contact the maintainer through the repository owner's published
channel and include:

- affected files/symbols and a minimal reproduction,
- whether the issue requires a crafted peer/consensus/cache input,
- expected versus actual behavior.

Fixes are tracked with a public security note when a stable release notes entry is made.

## Scope and trust boundaries

- **Consensus/certificate hashes and pins are security-critical.** Never accept a
  consensus, certificate, or identity without explicit validation; reports about
  weakening of `/tor/server/authority.z` pinning, CERTS chain checks, authority
  quorum, descriptor digest or blinded-identity derivation have the highest priority.
- **Guard state (`path.GuardManager`) persistence is caller-owned.** A failed save
  poisons the manager by design; reports must account for that contract.
  `DefaultOptions()` supplies an in-memory manager whose snapshot is shared
  process-wide and lost on restart. Replace it with a durable, caller-owned
  manager. Clearing `Options.Guards` outside bridge mode fails closed.
- **Path-bias counters include the §7.2 END-echo probe.** §7.3 scaling, §7.4 rate
  tiers and `pb_dropguards=1` are implemented with offline tests.
- **Out-of-scope features** (IPv6 exits, multi-bridge selection, authorized onion
  services, congestion-control/PoW negotiation, multi-port routing, full ns
  hydration) fail closed by design and are not attack surface work requests.

Known limitations are summarized in
[`pkg/embed/README.md`](pkg/embed/README.md) and the current tests. The optional
log writer and `Stats` snapshot are privacy-safe by design: they carry failure
classes and counters, never private keys, cookies, descriptor plaintext, or
destination labels.
