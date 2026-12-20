# Performance baseline, hotspots and remaining gaps

Checkpoint: **2026-12-20**. These numbers were produced on the current checkout
(HEAD `6093080c7e4b` plus an uncommitted comment-only change in `stream.go`).
No public-network test was enabled. Results describe this tree only; rerun the
commands below before relying on them. They are microbenchmarks of isolated
components, **not** a claim about end-to-end Tor throughput, anonymity or
complete protocol compatibility.

Environment:

- `go version go1.27.5-X:nodwarf5 linux/amd64`, `GOOS/GOARCH=linux/amd64`,
  `GOAMD64=v1`, `GOEXPERIMENT=nodwarf5`
- `Intel(R) Core(TM) i5-5200U CPU @ 2.20GHz`, 4 usable threads
- All runs: `-benchmem -count=3 -benchtime=300ms`; values below are the mean of
  three runs. CPU profiles use `-benchtime=2s` with `-cpuprofile`.

## Summary: what actually costs time

| Rank | Area | Measured cost | Why it matters |
| --- | --- | --- | --- |
| 1 | Per-stream receive buffer | 15.9 ms and 68.1 MB per 256 streams (≈266 KB/stream) | `ringbuffer.New(256 KiB)` is 98.5% of allocated bytes; GC zeroing and scanning dominate the profile. This is the largest avoidable allocation in the stream path. |
| 2 | Relay-cell crypto per hop | 8.4 µs round trip, 3.8 KB, 17 allocs per cell pair | SHA-1 digest state handling is 51% of the profile; single-digit MB/s per hop after MAC/digest bookkeeping. |
| 3 | Path selection | 54–68 µs and 124–153 KB per selection | Selection walks and clones a full consensus snapshot; GC scanning is ~20% of the profile. |
| 4 | Consensus hydration | 185 µs and 309 KB for the 6-relay test fixture | `Ports` is an 8 KiB bitmap per relay; signature checks and cloning scale with network size. |
| 5 | Descriptor encode/decode | 2.6–2.7 ms, 146–183 KB each | Curve25519 field arithmetic dominates; on publish/fetch, not on every packet. |
| 6 | CERTS verification | 465 µs per full set (199 µs for the connection check) | Ed25519 plus RSA verification on every new channel. |
| 7 | Live throughput | **Not measured** | Both live benchmarks unconditionally skip; there is no sustained-throughput baseline. |

The hot code is mostly cryptographic verification and Go GC/allocation work,
not the wire parsers. Cell framing itself is sub-microsecond.

## Benchmark results

### Cells, relay crypto and streams (root package)

| Benchmark | Time/op | Throughput | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: | ---: |
| `BenchmarkBaseCellRoundTripCreateFast` | 698 ns | — | 728 | 6 |
| `BenchmarkBaseCellMarshalCreateFast` | 1.1 µs | — | 1336 | 6 |
| `BenchmarkRelayDataCellEncodeDecode` | 837 ns | 585–603 MB/s | 1840 | 5 |
| `BenchmarkRelayCellCoderRoundTrip509` | 8.4 µs | 59–62 MB/s | 3778 | 17 |
| `BenchmarkRelayCellCoderMarshal509` | 4.0 µs | 119–130 MB/s | 1770 | 9 |
| `BenchmarkStreamCopy64KiB` | 11.3 µs | 5.4–6.4 GB/s | 0 | 0 |
| `BenchmarkStreamWriteThroughput` | 2.7 µs | 184–189 MB/s | 688 | 4 |
| `BenchmarkManyStreamsSetup` | 15.9 ms | — | 68,122,624 | 5632 |
| `BenchmarkConsensusRefresh` | skipped | — | — | — |
| `BenchmarkLiveDialLatency`, `BenchmarkLiveThroughput` | skipped | — | — | — |

`BenchmarkStreamCopy64KiB` bypasses flow control and measures only the ring
buffer to `Reader` copy; it is not an end-to-end number. `StreamWriteThroughput`
uses a draining fake link and exercises the send window and write acknowledgement.

### Circuit crypto (`pkg/crypto`)

| Benchmark | Time/op | Throughput | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: | ---: |
| `BenchmarkParseIdentityVSigningCert` | 525 ns | — | 640 | 4 |
| `BenchmarkVerifyRelayCertificates` | 464.6 µs | — | 6208 | 67 |
| `BenchmarkVerifyConnection` | 199.4 µs | — | 0 | 0 |
| `BenchmarkDeriveKeysCreateFast` | 2.8 µs | — | 488 | 9 |
| `BenchmarkRunningValuesXORKeyStream509` | 342 ns | ~1.49 GB/s | 0 | 0 |
| `BenchmarkRunningValuesWrite509` | 1.6 µs | ~317 MB/s | 0 | 0 |
| `BenchmarkRunningValuesCheckDigestUnrecognized` | 2.1 µs | ~237 MB/s | 120 | 2 |
| `BenchmarkRunningValuesCheckDigestRecognized` | 3.2 µs | ~161 MB/s | 1336 | 7 |
| `BenchmarkHSRunningValuesXORKeyStream509` | 453 ns | ~1.11 GB/s | 0 | 0 |
| `BenchmarkHSRunningValuesWrite509` | 2.4 µs | ~206 MB/s | 0 | 0 |

### Directory and path selection

| Benchmark | Time/op | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkParseConsensus` (`pkg/common`, 6 relays) | 96.2 µs | 217,153 | 156 |
| `BenchmarkOwnAuthenticatedHydration` (`pkg/common`) | 185.2 µs | 308,528 | 254 |
| `BenchmarkConsensusClone` (`pkg/common`) | 42.1 µs | 122,576 | 30 |
| `BenchmarkConsensusParameter` (`pkg/common`) | 7 ns | 0 | 0 |
| `BenchmarkFormatConsensus` (`pkg/common`) | 99.4 µs | 219,200 | 157 |
| `BenchmarkParseMicrodescriptor` (`pkg/common`) | 16.3 µs | 9984 | 29 |
| `BenchmarkSelectRandomCircuit` (`pkg/path`) | 66.8 µs | 153,281 | 79 |
| `BenchmarkSelectRandomCircuitLongLive` (`pkg/path`) | 58.9 µs | 124,312 | 69 |
| `BenchmarkSelectHSRelayIntro` (`pkg/path`) | 53.9 µs | 133,096 | 52 |
| `BenchmarkGuardManagerSelect` (`pkg/path`) | 67.7 µs | 133,642 | 50 |

The consensus fixtures are small (six relays) and signed offline by
`internal/testutil`. A live consensus has orders of magnitude more relays, so
these figures are lower bounds for bootstrap cost, not production estimates.

### Onion descriptors (`pkg/hs/desc`)

| Benchmark | Time/op | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkDescriptorEncode` | 2.73 ms | 183,042 | 321 |
| `BenchmarkDescriptorDecode` | 2.60 ms | 145,880 | 200 |
| `BenchmarkDescriptorParseOuter` | 616.6 µs | 108,624 | 38 |

## CPU-profile observations

- `BenchmarkRelayCellCoderRoundTrip509`: `crypto/sha1.(*digest).Write` is 51.2%
  cumulative; `crypto/sha1.blockGeneric` alone is 41.7% flat, `CheckDigest`
  25.5% cumulative and `RunningValues.Write` 23.4% cumulative. This CPU has
  AVX2 but not SHA-NI, so SHA-1 uses the AVX2 path for large chunks and the
  generic block for the tail. `CheckDigest` marshals and restores hash state on
  every cell to implement the "update digest only when recognized" rule.
- `BenchmarkManyStreamsSetup`: 98.5% of allocated bytes come from
  `ringbuffer.New`; CPU time is `memclrNoHeapPointers` (21.8%),
  `scanblock` (14.6%) and `madvise` (5.7%). A 256 KiB zeroed buffer per stream
  is the direct cause.
- `BenchmarkDescriptorEncode`/`Decode`: `filippo.io/edwards25519` field
  multiplication and squaring account for roughly 35–38% flat; the FIPS-140
  Ed25519 implementation adds another 11–13%.
- `BenchmarkVerifyRelayCertificates`: FIPS-140 Ed25519 field multiplication is
  31.1% flat and RSA big-integer multiplication 11.7%.
- `BenchmarkOwnAuthenticatedHydration`: `Ports.turnOnAllPorts` is 6.3% flat;
  GC tracing of the cloned relay structs adds ~20%. Each `Ports` value is
  `[65536/8]byte` (8 KiB), so hydration allocates one bitmap per relay.
- `BenchmarkSelectRandomCircuit`: `Selector.selectRelay` is 7.8% flat; the
  rest is mostly allocation, GC scanning and clearing of consensus copies.

Profiles with more than 100% of wall time are normal: parallel GC workers
contribute samples concurrently.

## Performance work worth doing, in order

1. **Size or pool the per-stream buffer.** `STREAM_BUFFER_SIZE` is 256 KiB and
   is allocated for every stream, including short-lived ones. A smaller
   initial buffer that grows to the flow-control window, or a bounded pool,
   would cut the largest allocation without touching wire behavior. Re-measure
   SENDME accounting and deadline behavior after any change.
2. **Reduce per-cell digest work.** The digest snapshot in `CheckDigest` costs
   1336 B and 7 allocations per recognized cell. Explore a cheaper snapshot
   mechanism that preserves the strict "only recognized cells update the
   digest" rule; use the existing digest-rollback tests as the gate.
3. **Avoid full consensus copies on selection.** Path selection allocates
   124–153 KB per call. Pass immutable views or precomputed weighted indexes
   instead of cloning for each query, while keeping the authenticated snapshot
   immutable to callers.
4. **Represent port policies compactly.** An 8 KiB bitmap per relay is
   expensive at public-network scale. An interval representation with a
   bounded number of ranges would reduce memory and GC pressure; parsing must
   keep rejecting malformed ranges.
5. **Add the missing live harness.** `BenchmarkLiveDialLatency` and
   `BenchmarkLiveThroughput` skip unconditionally. Implement opt-in versions
   with an explicit caller-owned guard and authenticated consensus, and record
   sustained throughput, latency and memory under both direct and bridge
   configurations. Until then, do not quote end-to-end throughput numbers.
6. **Lower priority:** descriptor Ed25519 and CERTS verification are dominated
   by third-party/stdlib field arithmetic; changing them risks protocol
   errors for little benefit on the current publish/fetch cadence.

## Completeness review: reconciled items and remaining gaps

### Documentation and test state reconciled in this pass

- `DefaultOptions()` supplies an in-memory guard manager backed by a
  package-level `atomic.Value`. The API comment and `pkg/embed/README.md` now
  state this explicitly and recommend replacing `Options.Guards` with a
  durable, caller-owned `path.NewGuardManager`. Clearing it outside bridge mode
  still fails closed with `path.ErrGuardPersistence`; the embed tests now
  assert both behaviors.
- `pkg/storage/storages/tor` no longer reads the ignored
  `internal/tests/consensus*.txt` files. Both consensus flavors are generated
  locally from signed `internal/testutil` documents, so the round-trip,
  atomic-rename and cache-rejection tests are deterministic from a fresh
  checkout and no longer panic on a missing fixture.
- Stale `docs/BENCHMARKS.md` references were replaced by this root file.
- `README.md`, `SECURITY.md` and `pkg/hs/IMPLEMENTATION_STATUS.md` now report
  the §7.2 END-echo probe and `pb_dropguards=1` as implemented with offline
  tests, while keeping the current-C Tor interoperability caveat explicit.

### Unsupported surface (fail closed by design)

- Normal `ns` server-descriptor hydration; embedded bootstrap uses the
  authenticated microdesc consensus plus matching microdescriptors.
- Bridge-aware persistent guard state instances and directory-purpose one-hop
  guard state; bridge mode is one caller-pinned bridge outside the guard
  manager.
- IPv6 exit streams, high-level client authorization for onion services,
  congestion-control/PoW negotiation and multi-port service routing. The
  lower-level descriptor codec can encode authorized descriptors; that is not
  the same as embedded Dial support.

### Validation still required

- An independent human security audit; no anonymity, censorship-resistance or
  full torspec-compatibility claim is supported by these benchmarks.
- Controlled Chutney coverage of refresh, rollover, republish, restart
  anti-rollback and maintenance backoff; the topology and opt-in CI job exist
  but are not part of the default suite.
- Current C Tor interoperability. The recorded reference peer is C Tor
  0.4.8.10, older than current recommended protocol capabilities.
- Broader parser fuzzing, modern CERTS-chain negative fixtures, and the
  sustained-throughput and live Dial measurements described above.
- Public-network tests remain opt-in and are not availability guarantees.

## Validation of the current checkout

| Command | Result |
| --- | --- |
| `go vet ./...` | pass |
| `go test ./...` | pass after the test/documentation reconciliation above |
| `go test -race ./...` | pass after the same reconciliation; no data-race report |

These results cover the offline default suite only. Opt-in public-network and
Chutney tests remain outside the default validation commands.

## How to reproduce

```sh
# All offline benchmarks, three samples each.
go test -run '^$' -bench . -benchmem -count=3 -benchtime=300ms .
go test -run '^$' -bench . -benchmem -count=3 -benchtime=300ms ./pkg/crypto
go test -run '^$' -bench . -benchmem -count=3 -benchtime=300ms ./pkg/common
go test -run '^$' -bench . -benchmem -count=3 -benchtime=300ms ./pkg/path
go test -run '^$' -bench . -benchmem -count=3 -benchtime=300ms ./pkg/hs/desc

# Example CPU profile.
go test -run '^$' -bench '^BenchmarkRelayCellCoderRoundTrip509$' \
  -benchtime=2s -cpuprofile cpu.out .
go tool pprof -top -nodecount=15 cpu.out

# Validation.
go test ./...
go vet ./...
go test -race ./...
```

Protocol source of truth remains the local `torspec` documents, with `tor-source`
used only to resolve ambiguity. No benchmark here replaces a specification
vector, a negative test or interoperability evidence.
