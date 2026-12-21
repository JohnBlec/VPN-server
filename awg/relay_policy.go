package device

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type relaySourcePolicy map[NoisePublicKey]map[netip.Addr]struct{}

func readRelaySourcePolicy(r io.Reader) (relaySourcePolicy, error) {
	var sources map[string][]netip.Addr
	reader := &io.LimitedReader{R: r, N: 4*1024*1024 + 1}
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(&sources); err != nil || sources == nil {
		return nil, errors.New("invalid relay source policy")
	}
	if decoder.Decode(new(any)) != io.EOF || reader.N == 0 {
		return nil, errors.New("unexpected data after relay source policy")
	}
	policy := make(relaySourcePolicy, len(sources))
	for encoded, addresses := range sources {
		rawKey, err := base64.StdEncoding.DecodeString(encoded)
		var key NoisePublicKey
		if err != nil || len(rawKey) != len(key) || addresses == nil {
			return nil, errors.New("invalid relay source policy entry")
		}
		copy(key[:], rawKey)
		allowed := make(map[netip.Addr]struct{}, len(addresses))
		for _, address := range addresses {
			if !address.IsValid() || address.Zone() != "" || !address.IsGlobalUnicast() {
				return nil, errors.New("invalid relay source address")
			}
			allowed[address.Unmap()] = struct{}{}
		}
		policy[key] = allowed
	}
	return policy, nil
}

func (device *Device) reloadRelaySourcePolicy() error {
	file, err := os.Open(os.Getenv("AEGIS_RELAY_POLICY_FILE"))
	if err != nil {
		return err
	}
	defer file.Close()
	policy, err := readRelaySourcePolicy(file)
	if err == nil {
		device.relaySources.Store(&policy)
	}
	return err
}

func (policy relaySourcePolicy) permits(key NoisePublicKey, address netip.Addr) bool {
	allowed, restricted := policy[key]
	if !restricted {
		return true
	}
	_, matches := allowed[address.Unmap()]
	return matches
}

func (peer *Peer) permitsRelayEndpoint(endpoint conn.Endpoint) bool {
	policy := peer.device.relaySources.Load()
	if policy == nil {
		return true
	}
	return (*policy).permits(peer.handshake.remoteStatic, endpoint.DstIP())
}
