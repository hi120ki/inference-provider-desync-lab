package lab

import (
	"bufio"
	"io"
	"net"
	"strings"
	"time"
)

// ProxyMode selects the behaviour of the reverse proxy in front of the
// mock inference backend.
type ProxyMode int

const (
	// ModeVuln models the defect described in GCP-2025-059 /
	// CVE-2025-11915: the proxy answers "Expect: 100-continue" itself,
	// forwards the request headers to the backend over a pooled keep-alive
	// connection, and when the client body never arrives it declares the
	// client-side request finished WITHOUT draining the response that the
	// backend still produces for that request. The pooled connection is
	// returned with a response pending, so every subsequent response on
	// that connection is shifted by one request.
	ModeVuln ProxyMode = iota
	// ModeFixed handles Expect correctly: the backend's 100 Continue is
	// relayed to the client, the body is awaited before/while forwarding,
	// and any abnormal transaction causes the pooled connection to be
	// discarded instead of reused.
	ModeFixed
)

// bodyWait is how long the proxy waits for a request body after a
// 100-continue negotiation before treating the request as stalled.
const bodyWait = 700 * time.Millisecond

type backendConn struct {
	c net.Conn
	r *bufio.Reader
}

// Proxy is a reverse proxy with a small pool of reusable backend
// connections, modelling a shared streaming inference front-end.
type Proxy struct {
	ln          net.Listener
	backendAddr string
	mode        ProxyMode
	pool        chan *backendConn
}

// StartProxy starts a proxy on 127.0.0.1 with a random port.
func StartProxy(backendAddr string, mode ProxyMode) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		ln:          ln,
		backendAddr: backendAddr,
		mode:        mode,
		pool:        make(chan *backendConn, 4),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serveClient(c)
		}
	}()
	return p, nil
}

// Addr returns the proxy's listen address.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Close stops the proxy listener.
func (p *Proxy) Close() { _ = p.ln.Close() }

func (p *Proxy) getBackend() (*backendConn, error) {
	select {
	case bc := <-p.pool:
		return bc, nil
	default:
	}
	c, err := net.Dial("tcp", p.backendAddr)
	if err != nil {
		return nil, err
	}
	return &backendConn{c: c, r: bufio.NewReader(c)}, nil
}

func (p *Proxy) putBackend(bc *backendConn) {
	select {
	case p.pool <- bc:
	default:
		_ = bc.c.Close()
	}
}

func (p *Proxy) dropBackend(bc *backendConn) { _ = bc.c.Close() }

// serveClient handles exactly one request per client connection (the lab
// clients open a fresh connection per request, like separate tenants'
// calls arriving at a shared front-end).
func (p *Proxy) serveClient(client net.Conn) {
	defer closeQuietly(client)
	cr := bufio.NewReader(client)

	block, err := readHeaderBlock(cr)
	if err != nil {
		return
	}
	startLine, h := parseHeaders(block)
	cl, _ := headerInt(h, "content-length")
	hasExpect := strings.Contains(strings.ToLower(h["expect"]), "100-continue")

	bc, err := p.getBackend()
	if err != nil {
		return
	}

	if hasExpect {
		if p.mode == ModeVuln {
			p.handleExpectVuln(client, cr, bc, startLine, h, cl)
		} else {
			p.handleExpectFixed(client, cr, bc, block, cl)
		}
		return
	}

	// Normal request: forward headers verbatim, then the body, then relay
	// exactly one response.
	if _, err := io.WriteString(bc.c, block); err != nil {
		p.dropBackend(bc)
		return
	}
	if cl > 0 {
		if _, err := io.CopyN(bc.c, cr, cl); err != nil {
			p.dropBackend(bc)
			return
		}
	}
	if err := relayResponse(bc.r, client); err != nil {
		p.dropBackend(bc)
		return
	}
	p.putBackend(bc)
}

// handleExpectVuln implements the defective behaviour.
//
// The proxy answers 100 Continue itself and forwards the request to the
// backend with chunked framing (Expect and Content-Length stripped). If
// the client body stalls, the proxy gives up on the client-side request,
// terminates the backend-side request body so the backend still produces
// a response for it — and then returns the connection to the pool WITHOUT
// reading that response. The next requester on this connection receives
// the stale response, and the one after receives the previous requester's
// response: the off-by-one desync of GCP-2025-059.
func (p *Proxy) handleExpectVuln(client net.Conn, cr *bufio.Reader, bc *backendConn, startLine string, h map[string]string, cl int64) {
	// Defect 1: the proxy itself answers the expectation instead of
	// relaying the negotiation to the backend.
	_, _ = io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n")

	// Forward headers to the backend over the pooled connection, reframed
	// as chunked so the proxy can terminate the body later.
	var sb strings.Builder
	sb.WriteString(startLine)
	sb.WriteString("\r\n")
	for k, v := range h {
		switch k {
		case "expect", "content-length", "transfer-encoding", "connection":
			// stripped
		default:
			writeHeaderLine(&sb, k, v)
		}
	}
	sb.WriteString("transfer-encoding: chunked\r\n\r\n")
	if _, err := io.WriteString(bc.c, sb.String()); err != nil {
		p.dropBackend(bc)
		return
	}

	// Wait briefly for the body, forwarding whatever arrives as chunks.
	_ = client.SetReadDeadline(time.Now().Add(bodyWait))
	var sent int64
	stalled := false
	buf := make([]byte, 4096)
	for sent < cl {
		n, rerr := cr.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, err := io.WriteString(bc.c, hexLen(len(chunk))+"\r\n"); err != nil {
				p.dropBackend(bc)
				return
			}
			if _, err := bc.c.Write(chunk); err != nil {
				p.dropBackend(bc)
				return
			}
			if _, err := io.WriteString(bc.c, "\r\n"); err != nil {
				p.dropBackend(bc)
				return
			}
			sent += int64(n)
		}
		if rerr != nil {
			stalled = true
			break
		}
	}
	_ = client.SetReadDeadline(time.Time{})

	// Terminate the backend-side request body: the backend now produces a
	// response for this (empty/aborted) request.
	if _, err := io.WriteString(bc.c, "0\r\n\r\n"); err != nil {
		p.dropBackend(bc)
		return
	}

	if stalled {
		// Defect 2 (the core bug): the client-side request is declared
		// finished, but the pending backend response is NOT drained and
		// the connection goes back into the pool as if it were clean.
		_, _ = io.WriteString(client, "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n")
		p.putBackend(bc)
		return
	}

	// Body arrived in time: behave normally.
	if err := relayResponse(bc.r, client); err != nil {
		p.dropBackend(bc)
		return
	}
	p.putBackend(bc)
}

// handleExpectFixed implements the corrected behaviour: the Expect
// negotiation is relayed to the backend (which emits 100 Continue), the
// body is awaited and forwarded, and any stall aborts the transaction AND
// discards the backend connection so a possibly-pending response can
// never be delivered to a later requester.
func (p *Proxy) handleExpectFixed(client net.Conn, cr *bufio.Reader, bc *backendConn, block string, cl int64) {
	// Forward the request headers verbatim, including Expect.
	if _, err := io.WriteString(bc.c, block); err != nil {
		p.dropBackend(bc)
		return
	}

	// Relay the backend's interim 100 Continue to the client.
	interim, err := readHeaderBlock(bc.r)
	if err != nil {
		p.dropBackend(bc)
		return
	}
	if !strings.HasPrefix(interim, "HTTP/1.1 100") {
		// Unexpected: treat the block as the final response head.
		if _, err := io.WriteString(client, interim); err != nil {
			p.dropBackend(bc)
			return
		}
		_, h := parseHeaders(interim)
		if isChunked(h) {
			_ = relayChunked(bc.r, client)
		} else if n, ok := headerInt(h, "content-length"); ok && n > 0 {
			_, _ = io.CopyN(client, bc.r, n)
		}
		p.putBackend(bc)
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
		p.dropBackend(bc)
		return
	}

	// Forward the body as it arrives; abort on stall.
	_ = client.SetReadDeadline(time.Now().Add(2 * bodyWait))
	_, copyErr := io.CopyN(bc.c, cr, cl)
	_ = client.SetReadDeadline(time.Time{})
	if copyErr != nil {
		// Fix: never reuse a connection whose transaction state is
		// uncertain — a response for this request may still be produced.
		p.dropBackend(bc)
		return
	}

	if err := relayResponse(bc.r, client); err != nil {
		p.dropBackend(bc)
		return
	}
	p.putBackend(bc)
}

func hexLen(n int) string {
	const digits = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{digits[n%16]}, b...)
		n /= 16
	}
	return string(b)
}
