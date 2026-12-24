package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"time"
)

const (
	// maxIdlePerServer covers the most threads the intruder runs.
	maxIdlePerServer = 128
	idleTimeout      = 60 * time.Second
	// maxResponseHead bounds a response's status line and headers.
	maxResponseHead = 10 << 20
)

// wireConn is a Sender's connection to a server.
type wireConn struct {
	net.Conn
	key string // scheme://host:port
	src *headReader
	br  *bufio.Reader
	// untouched reports that nothing has been received for the last request.
	untouched bool
	// parked delivers what ended the wait of an idle connection.
	parked chan error
}

// connect opens a connection, with TLS for https.
func (s *Sender) connect(ctx context.Context, scheme, addr string) (*wireConn, error) {
	conn, err := s.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if scheme == "https" {
		cfg := s.tls.Clone()
		cfg.ServerName = hostOnly(addr)
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	src := &headReader{r: conn, left: -1}
	return &wireConn{Conn: conn, key: scheme + "://" + addr, src: src, br: bufio.NewReader(src)}, nil
}

// past is a deadline that ends a pending read or write at once.
var past = time.Unix(1, 0)

// roundTrip writes a request and reads the response to it, until ctx ends.
func (c *wireConn) roundTrip(ctx context.Context, m *rawMessage) (*http.Response, []byte, error) {
	_ = c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(past) })
	defer stop()

	c.untouched = true
	written := make(chan error, 1)
	if len(m.raw) <= 32<<10 {
		_, err := c.Write(m.raw)
		written <- err
	} else {
		// A server may answer before it has read everything, and then stop
		// reading.
		go func() {
			_, err := c.Write(m.raw)
			written <- err
		}()
	}
	c.src.left = maxResponseHead
	if _, err := c.br.Peek(1); err != nil {
		select {
		case werr := <-written:
			if werr != nil {
				err = werr
			}
		default:
		}
		return nil, nil, err
	}
	c.untouched = false

	req := &http.Request{Method: m.method}
	resp, err := http.ReadResponse(c.br, req)
	for err == nil && resp.StatusCode/100 == 1 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp, err = http.ReadResponse(c.br, req) // informational; the answer follows
	}
	c.src.left = -1
	if err != nil {
		return nil, nil, err
	}
	body, err := captureBody(&resp.Body)
	if err != nil {
		return resp, body, err
	}
	select {
	case werr := <-written:
		if werr != nil {
			resp.Close = true
		}
	default:
		resp.Close = true // it answered without reading the whole request
	}
	if !stop() {
		resp.Close = true // ctx ended just now, and its deadline applies to c
	}
	return resp, body, nil
}

// park keeps a connection for the next request to the same server. Until then
// it is watched, so one the server closes isn't used, and doesn't linger.
func (s *Sender) park(c *wireConn) {
	c.parked = make(chan error, 1)
	_ = c.SetDeadline(time.Now().Add(idleTimeout))
	s.mu.Lock()
	if s.closed || len(s.idle[c.key]) >= maxIdlePerServer {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	s.idle[c.key] = append(s.idle[c.key], c)
	s.mu.Unlock()
	go func() {
		_, err := c.br.Peek(1)
		if s.forget(c) {
			_ = c.Close()
		}
		c.parked <- err
	}()
}

// forget removes an idle connection from the pool. It reports false if it had
// already been taken.
func (s *Sender) forget(c *wireConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	conns := s.idle[c.key]
	for i := range conns {
		if conns[i] == c {
			s.idle[c.key] = append(conns[:i], conns[i+1:]...)
			return true
		}
	}
	return false
}

// take returns an idle connection to a server that is still open, or nil.
func (s *Sender) take(key string) *wireConn {
	for {
		s.mu.Lock()
		conns := s.idle[key]
		if len(conns) == 0 {
			s.mu.Unlock()
			return nil
		}
		c := conns[len(conns)-1]
		s.idle[key] = conns[:len(conns)-1]
		s.mu.Unlock()
		_ = c.SetReadDeadline(past)
		if err := <-c.parked; errors.Is(err, os.ErrDeadlineExceeded) {
			return c
		}
		_ = c.Close() // closed by the server, or it sent something unasked
	}
}
