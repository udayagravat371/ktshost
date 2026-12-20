package tunnel

import "testing"

func TestParseTCPURL(t *testing.T) {
	host, port, ok := ParseTCPURL("tcp://xokjz-104-28-209-158.run.pinggy-free.link:44003")
	if !ok || host != "xokjz-104-28-209-158.run.pinggy-free.link" || port != 44003 {
		t.Fatalf("got (%q, %d, %v)", host, port, ok)
	}

	host, port, ok = ParseTCPURL("Forwarding tcp://[2001:db8::1]:22222 -> localhost:2222")
	if !ok || host != "2001:db8::1" || port != 22222 {
		t.Fatalf("ipv6 got (%q, %d, %v)", host, port, ok)
	}

	if _, _, ok := ParseTCPURL("https://example.com"); ok {
		t.Fatal("expected https URL to be ignored")
	}
}
