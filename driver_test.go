package main

import (
	"context"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func testConfig(port int) map[string]any {
	return map[string]any{"source_id": "fixture", "sender_ip": "127.0.0.1", "port": port, "list_id": 1, "fields": []any{map[string]any{"name": "counter", "type": "DINT"}, map[string]any{"name": "ready", "type": "BOOL"}}}
}
func TestPacket(t *testing.T) {
	c, e := parseConfig(testConfig(1202))
	if e != nil {
		t.Fatal(e)
	}
	b, e := hex.DecodeString("002d5333000000000100000002001900010000002a00000001")
	if e != nil {
		t.Fatal(e)
	}
	v, e := parsePacket(c, b)
	if e != nil || v["counter"] != int32(42) || v["ready"] != true {
		t.Fatalf("%v %v", v, e)
	}
	for _, i := range []int{0, 8, 10, 12, 14, 18} {
		q := append([]byte(nil), b...)
		q[i]++
		if _, e = parsePacket(c, q); e == nil {
			t.Fatalf("invalid byte %d accepted", i)
		}
	}
}
func TestUDP(t *testing.T) {
	l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	p := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	b, _ := hex.DecodeString("002d5333000000000100000002001900010000002a00000001")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		c, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
		if e != nil {
			return
		}
		defer c.Close()
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				c.Write(b)
			}
		}
	}()
	out, e := Collect(ctx, testConfig(p))
	if e != nil || out["nvl"]["counter"] != int32(42) {
		t.Fatalf("%v %v", out, e)
	}
}
