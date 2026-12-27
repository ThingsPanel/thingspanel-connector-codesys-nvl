package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var le = binary.LittleEndian
var widths = map[string]int{"BOOL": 1, "SINT": 1, "USINT": 1, "INT": 2, "UINT": 2, "DINT": 4, "UDINT": 4, "LINT": 8, "ULINT": 8, "REAL": 4, "LREAL": 8}
var validName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,79}$")

type field struct {
	Name, Type string
	Width      int
}
type nvlConfig struct {
	port, list int
	source     net.IP
	fields     []field
	timeout    time.Duration
}

func Schema() map[string]any {
	return map[string]any{"type": "object", "title": "CODESYS V3 Network Variables (UDP)", "required": []string{"source_id", "sender_ip", "list_id", "fields"}, "properties": map[string]any{
		"source_id": map[string]any{"type": "string"}, "sender_ip": map[string]any{"type": "string", "title": "Authorized PLC source IP"},
		"port": map[string]any{"type": "integer", "default": 1202, "minimum": 1024, "maximum": 65535}, "list_id": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
		"timeout_ms": map[string]any{"type": "integer", "default": 2000, "minimum": 100, "maximum": 5000},
		"fields":     map[string]any{"type": "array", "title": "Sender's variable declaration order", "minItems": 1, "maxItems": 128, "items": map[string]any{"type": "object", "required": []string{"name", "type"}, "properties": map[string]any{"name": map[string]any{"type": "string"}, "type": map[string]any{"type": "string", "enum": []string{"BOOL", "SINT", "USINT", "INT", "UINT", "DINT", "UDINT", "LINT", "ULINT", "REAL", "LREAL"}}}}},
	}}
}
func number(v any, d, lo, hi int) (int, error) {
	if v == nil {
		return d, nil
	}
	n, e := strconv.Atoi(fmt.Sprint(v))
	if e != nil || n < lo || n > hi {
		return 0, errors.New("integer out of range")
	}
	return n, nil
}
func parseConfig(cfg map[string]any) (nvlConfig, error) {
	var c nvlConfig
	if value(cfg, "source_id") == "" {
		return c, errors.New("source_id is required")
	}
	c.source = net.ParseIP(value(cfg, "sender_ip"))
	if c.source == nil || c.source.To4() == nil {
		return c, errors.New("literal IPv4 sender required")
	}
	var e error
	c.port, e = number(cfg["port"], 1202, 1024, 65535)
	if e != nil {
		return c, e
	}
	if cfg["list_id"] == nil {
		return c, errors.New("list ID required")
	}
	c.list, e = number(cfg["list_id"], 0, 1, 65535)
	if e != nil {
		return c, e
	}
	ms, e := number(cfg["timeout_ms"], 2000, 100, 5000)
	if e != nil {
		return c, e
	}
	c.timeout = time.Duration(ms) * time.Millisecond
	raw, ok := cfg["fields"].([]any)
	if !ok || len(raw) == 0 || len(raw) > 128 {
		return c, errors.New("1..128 fields required")
	}
	seen := map[string]bool{}
	total := 0
	for _, v := range raw {
		m, ok := v.(map[string]any)
		if !ok {
			return c, errors.New("field must be an object")
		}
		n, typ := value(m, "name"), strings.ToUpper(value(m, "type"))
		w := widths[typ]
		if !validName.MatchString(n) || n == "observed_at" || seen[n] || w == 0 {
			return c, errors.New("invalid field")
		}
		seen[n] = true
		total += w
		c.fields = append(c.fields, field{n, typ, w})
	}
	if total > 236 {
		return c, errors.New("single telegram payload limited to 236 bytes; fragmented lists unsupported")
	}
	return c, nil
}
func parsePacket(c nvlConfig, b []byte) (map[string]any, error) {
	if len(b) < 20 || len(b) > 256 || string(b[:4]) != "\x00\x2d\x53\x33" || le.Uint32(b[4:8]) != 0 || int(le.Uint16(b[8:10])) != c.list || le.Uint16(b[10:12]) != 0 || int(le.Uint16(b[12:14])) != len(c.fields) || int(le.Uint16(b[14:16])) != len(b) || b[18] != 0 || b[19] != 0 {
		return nil, errors.New("unsupported or invalid NVL header")
	}
	pos := 20
	out := map[string]any{}
	for _, f := range c.fields {
		if pos+f.Width > len(b) {
			return nil, errors.New("truncated telegram")
		}
		v, e := decode(f.Type, b[pos:pos+f.Width])
		if e != nil {
			return nil, e
		}
		out[f.Name] = v
		pos += f.Width
	}
	if pos != len(b) {
		return nil, errors.New("unexpected trailing bytes")
	}
	return out, nil
}
func decode(typ string, b []byte) (any, error) {
	switch typ {
	case "BOOL":
		if b[0] > 1 {
			return nil, errors.New("invalid BOOL")
		}
		return b[0] != 0, nil
	case "SINT":
		return int8(b[0]), nil
	case "USINT":
		return b[0], nil
	case "INT":
		return int16(le.Uint16(b)), nil
	case "UINT":
		return le.Uint16(b), nil
	case "DINT":
		return int32(le.Uint32(b)), nil
	case "UDINT":
		return le.Uint32(b), nil
	case "LINT":
		return int64(le.Uint64(b)), nil
	case "ULINT":
		return le.Uint64(b), nil
	case "REAL":
		v := math.Float32frombits(le.Uint32(b))
		if !math.IsNaN(float64(v)) && !math.IsInf(float64(v), 0) {
			return v, nil
		}
	case "LREAL":
		v := math.Float64frombits(le.Uint64(b))
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return v, nil
		}
	}
	return nil, errors.New("unsupported/nonfinite variable")
}
func receive(ctx context.Context, c nvlConfig) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: c.port})
	if e != nil {
		return nil, e
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(c.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if e = conn.SetReadDeadline(deadline); e != nil {
		return nil, e
	}
	b := make([]byte, 257)
	for {
		n, addr, e := conn.ReadFromUDP(b)
		if e != nil {
			return nil, e
		}
		if !addr.IP.Equal(c.source) {
			continue
		}
		v, e := parsePacket(c, b[:n])
		if e != nil {
			continue
		}
		v["observed_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		return v, nil
	}
}
func Collect(ctx context.Context, cfg map[string]any) (map[string]map[string]any, error) {
	c, e := parseConfig(cfg)
	if e != nil {
		return nil, e
	}
	v, e := receive(ctx, c)
	if e != nil {
		return nil, e
	}
	return map[string]map[string]any{"nvl": v}, nil
}
func Discover(ctx context.Context, cfg map[string]any) ([]Device, error) {
	if _, e := Collect(ctx, cfg); e != nil {
		return nil, e
	}
	return []Device{{ID: "nvl", Name: value(cfg, "source_id"), Description: "Configured cyclic NVL sender and list"}}, nil
}
