package lab

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strconv"
	"strings"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// DowngradeMode selects the behaviour of the HTTP/2 -> HTTP/1.1
// downgrade proxy.
type DowngradeMode int

const (
	// DowngradeVuln models the classic downgrade desync at the
	// HTTP/2 -> HTTP/1.1 translation boundary: the proxy copies the
	// client-supplied Content-Length header verbatim into the HTTP/1.1
	// request, but streams ALL body bytes received on the HTTP/2 stream
	// (whose end is defined by END_STREAM, not by Content-Length) onto
	// the pooled backend connection. If the client declares a smaller
	// Content-Length than the number of DATA bytes it actually sends,
	// the backend reads only the declared prefix as the request body
	// and parses the leftover bytes as the NEXT request on the shared
	// connection. The proxy relays only one response per client request,
	// so the phantom request's response stays pending on the pooled
	// connection and every later response shifts by one — the same
	// off-by-one misdelivery as the Expect scenario, produced by a
	// framing disagreement at the protocol-translation boundary.
	DowngradeVuln DowngradeMode = iota
	// DowngradeFixed normalises framing at the boundary: the proxy
	// buffers the whole HTTP/2 stream body, verifies it against the
	// declared Content-Length, and only then forwards the request to
	// the backend with a recomputed Content-Length. A request whose
	// framing is inconsistent is rejected at the boundary (400) and
	// never reaches a shared backend connection; any backend
	// transaction error discards the connection instead of pooling it.
	DowngradeFixed
)

// DowngradeProxy is an HTTP/2 (h2c, prior knowledge) front-end that
// translates each request to HTTP/1.1 and forwards it to the mock
// inference backend over a pool of shared keep-alive connections —
// the shape of a protocol-converting gateway in front of a streaming
// inference service.
//
// The HTTP/2 side is implemented at frame level with
// golang.org/x/net/http2 (vendored) because the translation boundary
// itself is the object under study: net/http's built-in HTTP/2 stack
// terminates and enforces framing internally, so the boundary
// behaviour modelled here cannot be expressed with it.
type DowngradeProxy struct {
	ln          net.Listener
	backendAddr string
	mode        DowngradeMode
	pool        chan *backendConn
}

// StartDowngradeProxy starts an h2c downgrade proxy on 127.0.0.1 with
// a random port.
func StartDowngradeProxy(backendAddr string, mode DowngradeMode) (*DowngradeProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &DowngradeProxy{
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
			go p.serveH2Conn(c)
		}
	}()
	return p, nil
}

// Addr returns the proxy's listen address.
func (p *DowngradeProxy) Addr() string { return p.ln.Addr().String() }

// Close stops the proxy listener.
func (p *DowngradeProxy) Close() { _ = p.ln.Close() }

func (p *DowngradeProxy) getBackend() (*backendConn, error) {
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

func (p *DowngradeProxy) putBackend(bc *backendConn) {
	select {
	case p.pool <- bc:
	default:
		_ = bc.c.Close()
	}
}

func (p *DowngradeProxy) dropBackend(bc *backendConn) { _ = bc.c.Close() }

// h2Request is one fully received HTTP/2 request stream: the decoded
// header fields plus the complete DATA payload (whose length is
// whatever the stream carried until END_STREAM — HTTP/2 frames the
// body by stream end, not by Content-Length).
type h2Request struct {
	streamID uint32
	method   string
	path     string
	// fields are the regular (non-pseudo) header fields, in order,
	// with lower-case names as decoded by HPACK.
	fields []hpack.HeaderField
	body   []byte
}

func (r *h2Request) header(name string) (string, bool) {
	for _, f := range r.fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}

// serveH2Conn handles one h2c client connection: connection preface,
// SETTINGS exchange, then requests served sequentially (the lab
// clients use one stream at a time per connection; the shared,
// security-relevant resource is the backend connection pool).
func (p *DowngradeProxy) serveH2Conn(c net.Conn) {
	defer closeQuietly(c)

	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil {
		return
	}
	if string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16384}); err != nil {
		return
	}

	for {
		req, err := readH2Request(fr)
		if err != nil || req == nil {
			return
		}
		if err := p.serveH2Request(fr, req); err != nil {
			return
		}
	}
}

// readH2Request reads frames until one complete request (HEADERS plus
// DATA up to END_STREAM) has been received. Control frames are handled
// inline. It returns (nil, nil) on a clean connection end (GOAWAY).
func readH2Request(fr *http2.Framer) (*h2Request, error) {
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return nil, err
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					return nil, err
				}
			}
		case *http2.PingFrame:
			if err := fr.WritePing(true, f.Data); err != nil {
				return nil, err
			}
		case *http2.GoAwayFrame:
			return nil, nil
		case *http2.MetaHeadersFrame:
			req := &h2Request{
				streamID: f.StreamID,
				method:   f.PseudoValue("method"),
				path:     f.PseudoValue("path"),
				fields:   f.RegularFields(),
			}
			if f.StreamEnded() {
				return req, nil
			}
			// Collect the stream body until END_STREAM.
			for {
				frame2, err := fr.ReadFrame()
				if err != nil {
					return nil, err
				}
				switch g := frame2.(type) {
				case *http2.DataFrame:
					if g.StreamID != req.streamID {
						continue
					}
					req.body = append(req.body, g.Data()...)
					if g.StreamEnded() {
						return req, nil
					}
				case *http2.SettingsFrame:
					if !g.IsAck() {
						if err := fr.WriteSettingsAck(); err != nil {
							return nil, err
						}
					}
				case *http2.PingFrame:
					if err := fr.WritePing(true, g.Data); err != nil {
						return nil, err
					}
				case *http2.RSTStreamFrame:
					if g.StreamID == req.streamID {
						return nil, io.ErrUnexpectedEOF
					}
				default:
					// WINDOW_UPDATE and anything else: not needed for
					// the lab's small bodies; ignore.
				}
			}
		default:
			// WINDOW_UPDATE etc. between requests: ignore.
		}
	}
}

// serveH2Request performs the HTTP/2 -> HTTP/1.1 translation for one
// request and writes the response back as HTTP/2 frames.
func (p *DowngradeProxy) serveH2Request(fr *http2.Framer, req *h2Request) error {
	declaredCL, hasCL := int64(-1), false
	if v, ok := req.header("content-length"); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			declaredCL, hasCL = n, true
		}
	}

	if p.mode == DowngradeFixed && hasCL && declaredCL != int64(len(req.body)) {
		// Fix (boundary normalisation): the HTTP/2 stream's actual
		// body disagrees with the declared Content-Length. Reject the
		// request here, at the translation boundary. It never reaches
		// a shared backend connection, so no phantom request and no
		// pending response can be left behind.
		return writeH2Response(fr, req.streamID, 400, "application/json",
			[]byte(`{"error":"content-length does not match HTTP/2 stream body"}`))
	}

	bc, err := p.getBackend()
	if err != nil {
		return writeH2Response(fr, req.streamID, 502, "text/plain", []byte("backend unavailable"))
	}

	// Translate to HTTP/1.1.
	var sb strings.Builder
	path := req.path
	if path == "" {
		path = "/v1/stream"
	}
	sb.WriteString(req.method)
	sb.WriteByte(' ')
	sb.WriteString(path)
	sb.WriteString(" HTTP/1.1\r\n")
	authority := "lab"
	for _, f := range req.fields {
		if f.Name == "host" {
			authority = f.Value
		}
	}
	writeHeaderLine(&sb, "host", authority)
	for _, f := range req.fields {
		switch f.Name {
		case "host", "content-length", "transfer-encoding", "connection", "te", "keep-alive":
			// hop-by-hop / framing headers are re-emitted below
		default:
			writeHeaderLine(&sb, f.Name, f.Value)
		}
	}
	switch p.mode {
	case DowngradeVuln:
		// Defect: the client-declared Content-Length is copied
		// verbatim, while the body written below is the full HTTP/2
		// stream payload. When the two disagree, the backend consumes
		// only the declared prefix and the leftover bytes are parsed
		// as the next request on this pooled connection.
		if hasCL {
			writeHeaderLine(&sb, "content-length", strconv.FormatInt(declaredCL, 10))
		} else {
			writeHeaderLine(&sb, "content-length", strconv.Itoa(len(req.body)))
		}
	case DowngradeFixed:
		// Fix: framing is recomputed from the body actually received,
		// never trusted from the client's declaration (which was
		// already verified above).
		writeHeaderLine(&sb, "content-length", strconv.Itoa(len(req.body)))
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(bc.c, sb.String()); err != nil {
		p.dropBackend(bc)
		return nil
	}
	if len(req.body) > 0 {
		if _, err := bc.c.Write(req.body); err != nil {
			p.dropBackend(bc)
			return nil
		}
	}

	// Relay exactly one response. (In vuln mode, if a phantom request
	// was smuggled onto the connection, its response stays queued on
	// the pooled connection — that is the desync.)
	status, respHeaders, respBody, err := readFullResponse(bc.r)
	if err != nil {
		p.dropBackend(bc)
		return nil
	}
	p.putBackend(bc)

	return writeH2Response(fr, req.streamID, status, respHeaders["content-type"], respBody)
}

// readFullResponse reads one complete HTTP/1.1 response (status line,
// headers, body per its framing) from the backend connection.
func readFullResponse(r *bufio.Reader) (int, map[string]string, []byte, error) {
	block, err := readHeaderBlock(r)
	if err != nil {
		return 0, nil, nil, err
	}
	startLine, h := parseHeaders(block)
	parts := strings.SplitN(startLine, " ", 3)
	if len(parts) < 2 {
		return 0, nil, nil, io.ErrUnexpectedEOF
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, nil, err
	}
	body, err := readBody(r, h)
	if err != nil {
		return 0, nil, nil, err
	}
	return status, h, body, nil
}

// writeH2Response writes one HTTP/2 response (HEADERS + DATA frames)
// for the given stream.
func writeH2Response(fr *http2.Framer, streamID uint32, status int, contentType string, body []byte) error {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	if err := enc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)}); err != nil {
		return err
	}
	if contentType != "" {
		if err := enc.WriteField(hpack.HeaderField{Name: "content-type", Value: contentType}); err != nil {
			return err
		}
	}
	if err := enc.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))}); err != nil {
		return err
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: buf.Bytes(),
		EndHeaders:    true,
		EndStream:     len(body) == 0,
	}); err != nil {
		return err
	}
	for off := 0; off < len(body); {
		n := 16384
		if rem := len(body) - off; rem < n {
			n = rem
		}
		if err := fr.WriteData(streamID, off+n == len(body), body[off:off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}
