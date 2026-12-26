package lab

import (
	"bufio"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"strings"
	"time"
)

// MarkerFor returns the deterministic, harmless synthetic marker that the
// mock inference backend embeds in every streamed token for a tenant.
// Example: MARKER-TENANT-VICTIM-1a2b
func MarkerFor(tenant string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		default:
			return '-'
		}
	}, tenant)
	h := fnv.New32a()
	_, _ = h.Write([]byte(tenant))
	return fmt.Sprintf("MARKER-TENANT-%s-%04x", clean, h.Sum32()&0xffff)
}

type streamRequest struct {
	Tenant string `json:"tenant"`
	Prompt string `json:"prompt"`
}

// Backend is a mock multi-tenant LLM inference server speaking HTTP/1.1
// with keep-alive, mimicking a streaming predict endpoint. Each request is
// answered with an SSE-style chunked stream whose tokens carry the
// requesting tenant's marker. Connections are served sequentially, exactly
// like a real keep-alive origin: responses leave in request order.
type Backend struct {
	ln net.Listener
}

// StartBackend starts the mock backend on 127.0.0.1 with a random port.
func StartBackend() (*Backend, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &Backend{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.serveConn(c)
		}
	}()
	return b, nil
}

// Addr returns the backend's listen address.
func (b *Backend) Addr() string { return b.ln.Addr().String() }

// Close stops the backend listener.
func (b *Backend) Close() { _ = b.ln.Close() }

func (b *Backend) serveConn(c net.Conn) {
	defer closeQuietly(c)
	r := bufio.NewReader(c)
	for {
		block, err := readHeaderBlock(r)
		if err != nil {
			return
		}
		_, h := parseHeaders(block)

		// Well-behaved origin behaviour for Expect: 100-continue: ask the
		// sender to proceed before we read the body.
		if strings.Contains(strings.ToLower(h["expect"]), "100-continue") {
			if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				return
			}
		}

		body, err := readBody(r, h)
		if err != nil {
			return
		}

		var req streamRequest
		if err := json.Unmarshal(body, &req); err != nil || req.Tenant == "" {
			msg := `{"error":"invalid request body"}`
			if _, err := fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(msg), msg); err != nil {
				return
			}
			continue
		}

		marker := MarkerFor(req.Tenant)
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
			return
		}
		for i := 0; i < 5; i++ {
			tok := fmt.Sprintf("data: {\"tenant\":%q,\"seq\":%d,\"marker\":%q,\"prompt_echo\":%q,\"text\":\"tok-%d\"}\n\n",
				req.Tenant, i, marker, req.Prompt, i)
			if _, err := fmt.Fprintf(c, "%x\r\n%s\r\n", len(tok), tok); err != nil {
				return
			}
			time.Sleep(15 * time.Millisecond) // simulate token-by-token streaming
		}
		done := "data: [DONE]\n\n"
		if _, err := fmt.Fprintf(c, "%x\r\n%s\r\n0\r\n\r\n", len(done), done); err != nil {
			return
		}

		if strings.Contains(strings.ToLower(h["connection"]), "close") {
			return
		}
	}
}
