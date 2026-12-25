# SeeDNS engineering constraints

Maintain one Go daemon, one container and one executable, including the dashboard. No Python runtime or mandatory sidecar. Public peer discovery without operator enrollment is the default. Keep a hermetic private mode. Preserve the Go/libp2p, Kademlia, GossipSub, QUIC/TCP, Pebble, miekg/dns and Prometheus architecture documented in ARCHITECTURE.md.

Peer identity is not DNS authority. Do not serve unverified public peer data to DNS clients. Keep browsing history and private zones out of public protocols. No open DNS recursion, public admin listeners or relay service by default.

Run gofmt, go test ./..., go vet ./... and the isolated integration tests before release. Document security limitations, network behavior and changes to configuration in English and Russian. Never commit generated keys, databases or binaries.
