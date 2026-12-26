# SeeDNS engineering constraints

Maintain one Go daemon, one container and one executable, including the dashboard. No Python runtime or mandatory sidecar. Public peer discovery without operator enrollment is the default. Keep a hermetic private mode. Preserve the Go/libp2p, Kademlia, GossipSub, QUIC/TCP, Pebble, miekg/dns and Prometheus architecture documented in ARCHITECTURE.md.

Peer identity is not DNS authority. Do not serve unverified public peer data to DNS clients. Keep browsing history and private zones out of public protocols. No open DNS recursion, public admin listeners or relay service by default.

Run gofmt, go test ./..., go vet ./... and the isolated integration tests before release. Document security limitations, network behavior and changes to configuration in English and Russian. Never commit generated keys, databases or binaries.

## Compatibility

Before 1.0.0, allow breaking changes when they improve the implementation. Avoid carrying compatibility layers solely to preserve earlier previews. Identify affected versions and document upgrade steps or any required reset in English and Russian. Never silently discard an existing identity or user configuration.

Starting with 1.0.0, maintain backward compatibility with all stable releases. Preserve DNS behavior, peer interoperability, existing configuration, CLI, public APIs, metrics, persistent state and container upgrades. Introduce changes additively, negotiate protocol capabilities and provide non-destructive migrations. Cover affected stable interfaces and mixed-version upgrades with regression tests before merging.
