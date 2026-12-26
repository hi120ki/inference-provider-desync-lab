package lab

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func closeQuietly(c io.Closer) {
	_ = c.Close()
}

// readHeaderBlock reads an HTTP/1.1 start-line plus headers, up to and
// including the terminating blank line, and returns the raw block.
func readHeaderBlock(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		line, err := r.ReadString('\n')
		sb.WriteString(line)
		if err != nil {
			return sb.String(), err
		}
		if line == "\r\n" {
			return sb.String(), nil
		}
	}
}

func writeHeaderLine(sb *strings.Builder, name, value string) {
	sb.WriteString(name)
	sb.WriteString(": ")
	sb.WriteString(value)
	sb.WriteString("\r\n")
}

// parseHeaders parses a raw header block (start line + headers) into a
// lower-cased header map. The start line is returned separately.
func parseHeaders(block string) (string, map[string]string) {
	lines := strings.Split(block, "\r\n")
	start := ""
	h := make(map[string]string)
	for i, ln := range lines {
		if i == 0 {
			start = ln
			continue
		}
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		h[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return start, h
}

func headerInt(h map[string]string, name string) (int64, bool) {
	v, ok := h[name]
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func isChunked(h map[string]string) bool {
	return strings.Contains(strings.ToLower(h["transfer-encoding"]), "chunked")
}

// relayChunked copies a chunked body from r to w verbatim (raw chunk-size
// lines, chunk data and trailers), returning after the terminal chunk and
// trailer section have been consumed.
func relayChunked(r *bufio.Reader, w io.Writer) error {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
		sizeStr := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
		size, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil {
			return fmt.Errorf("bad chunk size %q: %w", line, err)
		}
		if size == 0 {
			// Trailer section: lines until a blank line.
			for {
				tl, err := r.ReadString('\n')
				if err != nil {
					return err
				}
				if _, err := io.WriteString(w, tl); err != nil {
					return err
				}
				if tl == "\r\n" {
					return nil
				}
			}
		}
		if _, err := io.CopyN(w, r, size+2); err != nil { // data + CRLF
			return err
		}
	}
}

// readChunkedBody reads a chunked request/response body and returns the
// reassembled payload.
func readChunkedBody(r *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return out, err
		}
		sizeStr := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
		size, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil {
			return out, fmt.Errorf("bad chunk size %q: %w", line, err)
		}
		if size == 0 {
			for {
				tl, err := r.ReadString('\n')
				if err != nil {
					return out, err
				}
				if tl == "\r\n" {
					return out, nil
				}
			}
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return out, err
		}
		out = append(out, buf[:size]...)
	}
}

// readBody reads a message body according to its framing headers.
func readBody(r *bufio.Reader, h map[string]string) ([]byte, error) {
	if isChunked(h) {
		return readChunkedBody(r)
	}
	if n, ok := headerInt(h, "content-length"); ok {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	return nil, nil
}

// relayResponse reads exactly one HTTP response from br and writes it
// verbatim to w. It understands Content-Length and chunked framing.
func relayResponse(br *bufio.Reader, w io.Writer) error {
	block, err := readHeaderBlock(br)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, block); err != nil {
		return err
	}
	_, h := parseHeaders(block)
	switch {
	case isChunked(h):
		return relayChunked(br, w)
	default:
		if n, ok := headerInt(h, "content-length"); ok && n > 0 {
			_, err := io.CopyN(w, br, n)
			return err
		}
		return nil
	}
}
