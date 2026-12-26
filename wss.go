package main

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/libp2p/go-libp2p/p2p/transport/webtransport"
)

type WSS struct {
	Certificate string `yaml:"certificate"`
	Key         string `yaml:"key"`
}

// Override the stock transport list only when hosting a TLS listener.
// Dial-only clients retain libp2p's default WebSocket TLS verification.
func (c Config) wssOptions() ([]libp2p.Option, error) {
	listen := false
	for _, a := range c.Listen {
		if strings.HasSuffix(a, "/wss") || strings.HasSuffix(a, "/tls/ws") {
			listen = true
		}
	}
	if !listen && c.WSS == (WSS{}) {
		return nil, nil
	}
	if !listen || c.WSS.Key == "" || c.WSS.Certificate == "" {
		return nil, fmt.Errorf("WSS hosting requires a /tls/ws listener and wss.certificate and wss.key")
	}
	pair, err := tls.LoadX509KeyPair(c.WSS.Certificate, c.WSS.Key)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	return []libp2p.Option{
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(websocket.New, websocket.WithTLSConfig(cfg)),
		libp2p.Transport(libp2pwebtransport.New),
		libp2p.Transport(libp2pwebrtc.New),
	}, nil
}
