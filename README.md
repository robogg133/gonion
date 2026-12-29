# Gonion

![Gonion](icon.png)

**Pure-Go Tor client and onion-v3 service, built for embedding.**

No CGO, native bindings, `libtor`, external Tor daemon, or local SOCKS proxy.

## Quick start

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/robogg133/gonion/pkg/embed"
)

func main() {
	ctx := context.Background()
	client, err := embed.New(ctx, embed.DefaultOptions(ctx))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	resp, err := client.HTTPClient().Get("https://example.com/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}
```

`DefaultOptions()` supplies the bootstrap and traffic dialers plus an in-memory
guard manager. For persistent guard state across restarts, replace
`Options.Guards` with a durable `path.NewGuardManager`. Callers own storage,
onion identities, and revision persistence.

For a complete application with explicit networking policy and guard-state
persistence, see [`examples/embed`](examples/embed/README.md).

## Features

- **Embedded networking:** `net.Conn` via `DialContext` (`tcp`/`tcp4`), an
  `http.Client` backed by Tor, and a genuine `net.Listener` for onion-v3
  services — no local listening socket or loopback forwarding.
- **OR/TLS and circuits:** link negotiation, relay CERTS authentication with
  explicit identity pins, ntor circuits, per-hop cryptography, SENDME flow
  control, deadlines, and pooled circuit reuse with per-connection ceilings.
- **Directory trust:** authenticated microdesc consensus download, authority
  quorum verification, digest-checked hydration, atomic cache replacement,
  refresh, and connection-owned recovery after channel loss.
- **Persistent guards:** consensus-weighted selection with families, subnet
  diversity, port policies, and caller-owned guard state shared across exit and
  onion circuits.
- **Onion services v3:** address/checksum validation, key blinding, HS-ntor,
  signed and encrypted descriptors, introduction/rendezvous, SRV/period
  rollover, and durable revision anti-rollback.
- **Bridges and transports:** one caller-pinned bridge for bootstrap and all
  traffic, with meek, webtunnel, Snowflake, and obfs4 transport adapters.
- **Observability:** optional privacy-safe `Log` writer and `Stats` snapshot
  exposing failure classes and counters without destination labels.

## Scope

| Supported | Not implemented (fails closed) |
| --- | --- |
| TCP/IPv4 exit Dial and onion-v3 Dial/Listen | IPv6 exit streams |
| Direct networking or one caller-pinned bridge | Multi-bridge guard selection |
| Public onion services with caller-owned identity | Client-authorized onion services |
| Microdesc consensus + matching microdescriptors | Full `ns` server-descriptor hydration |
| §7.2 END-echo / §7.3 / §7.4 path-bias accounting | Congestion-control / PoW negotiation |
| One virtual port per listener | Multi-port service routing |

## Documentation

| Guide | Contents |
| --- | --- |
| [Embedding guide](pkg/embed/README.md) | Options, dialers, persistent guards, bridges, listener lifecycle, cache contract |
| [Runnable examples](examples/embed/README.md) | Exit, onion Dial, onion Listen commands |
| [Snowflake bridge example](examples/embed/snowflake/README.md) | End-to-end pinned Snowflake configuration |
| [Transport examples](examples/embed/transport/README.md) | obfs4, meek, Snowflake, and WebTunnel bootstrap commands |
| [Security policy](SECURITY.md) | Reporting and trust boundaries |
| [Contributor guide](AGENTS.md) | Implementation rules and validation expectations |
| [Vendored guard specification](torspec/guard-spec/README.md) | Local reference copy of the Tor guard specification |

## Architecture

| Area | Responsibility |
| --- | --- |
| Root `conn*.go` | OR/TLS handshake, relay authentication, cell I/O and connection lifetime |
| Root `circuit*.go` | Circuit construction, relay encryption/control, routing and service-side acceptance |
| Root `stream*.go` | Tor-backed `net.Conn`, buffering, deadlines, flow control and close behavior |
| `pkg/cells`, `pkg/lspec` | Bounded wire encoding/decoding for link/relay cells and link specifiers |
| `pkg/crypto`, `internal/hops`, `internal/window` | Ordinary circuit crypto, per-hop state and flow-control accounting |
| `pkg/common`, `pkg/parsers` | Directory models, consensus signature/quorum verification, text/JSON/microdescriptor parsing |
| Root `bootstraping.go`, `helpers.go` | Directory download, hash-checked hydration and consensus refresh |
| `pkg/storage` | Caller-selected in-memory or on-disk public directory caches |
| `pkg/path` | Weighted relay selection, family/identity/subnet constraints, persistent guard manager (`pkg/path/guards.go`) |
| `pkg/hs/onion`, `pkg/hs/crypto`, `pkg/hs/desc` | Onion address checks, key blinding, HS-ntor, signed/encrypted descriptors |
| `pkg/hs`, `pkg/hs/capi` | Client/service orchestration and integration with real circuits |
| `pkg/embed` | Application-facing Dial/HTTP/Listen APIs and resource ownership |
| `pkg/transports` | Transport adapters, independent of application network policy |
| `internal/tests` | Opt-in public-network and controlled-network interoperability tests |
| `torspec/guard-spec` | Vendored Tor guard specification (reference only, not a runtime dependency) |

Ordinary circuit state is kept separate from HS end-to-end AES-256/SHA3-256
state. Descriptor fetching and publication use directory streams on dedicated
circuits, and accepted service streams go directly to the application.

## Consensus formats

Embedded bootstrap uses the microdesc consensus plus matching microdescriptors;
neither signed consensus alone contains every relay key.

| File | Contents |
| --- | --- |
| `cached-consensus` | Original signed `ns` text |
| `cached-microdesc-consensus` | Original signed microdesc text |
| `gonion-consensus.json` | Hydrated Gonion snapshot with original signed and descriptor bytes, reverified before use |

See the [cache and ownership contract](pkg/embed/README.md#consensus-cache-and-download-flavors).

## Validation

```sh
go test ./...
go vet ./...
go test -race ./...
```

For local machines use `go test -short ./...`. The default suite is offline;
opt-in public-network and controlled Chutney tests are documented in the
[embedding guide](pkg/embed/README.md#runnable-examples-and-validation).

Protocol source of truth: [Tor specifications](https://spec.torproject.org/intro/index.html).
