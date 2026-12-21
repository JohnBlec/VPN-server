package device

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestAegisRelaySourcePolicy(t *testing.T) {
	restricted, blocked, other := NoisePublicKey{1}, NoisePublicKey{2}, NoisePublicKey{3}
	policy, err := readRelaySourcePolicy(strings.NewReader(fmt.Sprintf(
		`{"%s":["8.8.8.8"],"%s":[]}`,
		base64.StdEncoding.EncodeToString(restricted[:]), base64.StdEncoding.EncodeToString(blocked[:]),
	)))
	if err != nil {
		t.Fatal(err)
	}
	relay, otherRelay, client := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")
	if !policy.permits(restricted, relay) || !policy.permits(restricted, netip.MustParseAddr("::ffff:8.8.8.8")) ||
		policy.permits(restricted, otherRelay) || policy.permits(restricted, client) ||
		policy.permits(blocked, relay) || !policy.permits(other, client) {
		t.Fatal("relay source policy does not isolate restricted peers")
	}
	for _, invalid := range []string{"null", `{} {}`, `{"bad-key":["8.8.8.8"]}`} {
		if _, err := readRelaySourcePolicy(strings.NewReader(invalid)); err == nil {
			t.Errorf("accepted invalid policy %q", invalid)
		}
	}
}

func TestAegisRelayPolicyOnEstablishedTunnel(t *testing.T) {
	pair := genTestPair(t, true)
	pair.Send(t, Ping, nil)
	server, client := pair[0], pair[1]
	key := client.dev.staticIdentity.publicKey
	filename := filepath.Join(t.TempDir(), "relay.json")
	t.Setenv("AEGIS_RELAY_POLICY_FILE", filename)
	if err := os.WriteFile(filename, []byte(fmt.Sprintf(`{"%s":["8.8.8.8"]}`,
		base64.StdEncoding.EncodeToString(key[:]))), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.dev.IpcSet("aegis_relay_policy=reload\n"); err != nil {
		t.Fatal(err)
	}
	checkBlocked := func(from, to testPeer) {
		t.Helper()
		from.tun.Outbound <- tuntest.Ping(to.ip, from.ip)
		select {
		case <-to.tun.Inbound:
			t.Fatal("established tunnel carried traffic from a disallowed endpoint")
		case <-time.After(300 * time.Millisecond):
		}
	}
	checkBlocked(client, server)
	checkBlocked(server, client)
	// Loopback represents the authorised relay in this local transport test.
	relay := netip.MustParseAddr("127.0.0.1")
	allowed := relaySourcePolicy{key: {relay: {}}}
	server.dev.relaySources.Store(&allowed)
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
}
