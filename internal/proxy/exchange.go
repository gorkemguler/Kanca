package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httptrace"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// outgoing is a request on its way upstream: as it is sent, and as it is
// shown. The two always describe the same message.
type outgoing struct {
	req    *http.Request
	target string // the request target, exactly as it was sent or typed
	raw    []byte
	body   []byte // the end of raw
	// truncated reports that body is only the beginning, with the rest still
	// to come from req.Body.
	truncated bool
}

// newOutgoing buffers req's body and serialises it. On error, what could be
// read is still returned, to be recorded.
func newOutgoing(req *http.Request, target string) (*outgoing, error) {
	body, err := captureBody(&req.Body)
	o := &outgoing{req: req, target: target, truncated: errors.Is(err, errBodyTooLarge)}
	o.raw = requestWithTarget(req, target, body)
	o.body = o.raw[len(o.raw)-len(body):]
	if o.truncated {
		return o, nil
	}
	// The complete body is at hand: announce its size, and let the transport
	// send it again if the server had just closed an idle connection.
	req.Body = bufferedBody(o.body)
	req.GetBody = func() (io.ReadCloser, error) { return bufferedBody(o.body), nil }
	req.ContentLength = int64(len(o.body))
	req.TransferEncoding = nil
	return o, err
}

// edit returns the request that raw describes. A body too large to be shown in
// full isn't edited: it keeps coming from the client.
func (o *outgoing) edit(raw []byte, scheme, authority string) (*outgoing, error) {
	req, target, err := parseRawRequest(raw, scheme, authority)
	if err != nil {
		return nil, err
	}
	if !o.truncated {
		return newOutgoing(req, target)
	}
	req.Body, req.ContentLength, req.TransferEncoding = o.req.Body, o.req.ContentLength, o.req.TransferEncoding
	e := &outgoing{req: req, target: target, truncated: true}
	e.raw = requestWithTarget(req, target, o.body)
	e.body = e.raw[len(e.raw)-len(o.body):]
	return e, nil
}

// build returns the request to hand to the transport.
func (o *outgoing) build(ctx context.Context, scheme, authority string) *http.Request {
	out := o.req.Clone(ctx)
	out.RequestURI = ""
	out.URL = exactURL(scheme, authority, o.target)
	out.Close = false // the client's wish, for its own connection
	upgrade := isWebSocketUpgrade(out.Header)
	stripHopByHop(out.Header)
	if upgrade {
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", "websocket")
	}
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header["User-Agent"] = nil // or net/http would add its own
	}
	return out
}

func (o *outgoing) message() Message {
	return newMessage(o.raw, len(o.body), o.req.Header.Clone(), o.req.ContentLength, o.truncated)
}

// exchange proxies one request to scheme://authority: rules and interception
// may change it on the way, and the response is relayed as it arrives. It
// reports whether the client's connection can carry on.
func (s *session) exchange(req *http.Request, target, scheme, authority string) bool {
	p := s.p
	host := hostOnly(authority)
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()

	LimitAcceptEncoding(req.Header)
	if isWebSocketUpgrade(req.Header) {
		// Compressed frames couldn't be shown. Not offering extensions keeps
		// the server from using any.
		req.Header.Del("Sec-WebSocket-Extensions")
	}
	if req.ContentLength != 0 && req.ProtoAtLeast(1, 1) && headerHasToken(req.Header, "Expect", "100-continue") {
		// The body is read before the server is asked, so say yes for it.
		if _, err := io.WriteString(s.conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false
		}
	}

	rec := &recorder{flow: Flow{ID: nextFlowID(), Scheme: scheme, Host: authority, Started: time.Now()}}
	if p.hostInScope(host) {
		rec.emit = p.emit
	}
	out, err := newOutgoing(req, target)
	rec.request(out)
	if err != nil {
		rec.fail("request body: " + err.Error())
		s.closing = true
		return s.respond(req, http.StatusBadRequest, "Kanca couldn't read the request body: "+err.Error())
	}
	// When the client leaves, a held request has no use anymore. One that is on
	// its way still reaches the server in full, as it would without Kanca.
	var holding atomic.Bool
	sent, once := make(chan struct{}), sync.Once{}
	if out.truncated {
		// Wait for the client to finish, so what follows on the connection is
		// the next request.
		defer out.req.Body.Close()
	} else {
		s.watch(func() {
			if !holding.Load() {
				select {
				case <-sent:
				case <-ctx.Done():
				case <-time.After(10 * time.Second):
				}
			}
			cancel()
		})
	}

	if rewrite := p.rewriter(DirectionRequest, host); rewrite != nil {
		if raw := rewrite(out.raw); !bytes.Equal(raw, out.raw) {
			if edited, err := out.edit(raw, scheme, authority); err == nil {
				out = edited
				rec.request(out)
			}
		}
	}
	holding.Store(true)
	held := p.interceptor.hold(ctx, rec.flow.ID, DirectionRequest, authority, out.req.Method, rec.flow.URL, out.raw)
	holding.Store(false)
	if held.Decision == DecisionDrop {
		return s.dropped(ctx, rec, req, "request")
	}
	if held.EditedRaw != nil {
		edited, err := out.edit(held.EditedRaw, scheme, authority)
		if err != nil {
			// Sending the original instead would pass for the edited one.
			rec.fail("the edited request can't be sent: " + err.Error())
			return s.respond(req, http.StatusBadGateway, "Kanca can't send the edited request: "+err.Error())
		}
		out = edited
		rec.request(out)
	}

	rec.begin()
	resp, err := s.transport.RoundTrip(out.build(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { once.Do(func() { close(sent) }) },
	}), scheme, authority))
	if err != nil {
		if ctx.Err() != nil {
			rec.fail("the client closed the connection before a response arrived")
			return false
		}
		rec.fail(err.Error())
		return s.respond(req, failureStatus(err), unreachable(authority, err))
	}
	defer resp.Body.Close()
	resp.Request = out.req

	if resp.StatusCode == http.StatusSwitchingProtocols {
		rec.response(resp)
		rec.finish(false)
		s.bridge(resp, authority, rec)
		return false
	}
	resp, ok := s.editResponse(ctx, rec, resp, authority)
	if !ok {
		return s.dropped(ctx, rec, req, "response")
	}
	return s.relay(ctx, req, resp, rec) && !s.closing
}

// dropped ends an exchange whose request or response the user dropped, or whose
// client left while it was held.
func (s *session) dropped(ctx context.Context, rec *recorder, req *http.Request, what string) bool {
	if ctx.Err() != nil {
		rec.fail("the client closed the connection while the " + what + " was held in Intercept")
		return false
	}
	rec.fail(what + " dropped in Intercept")
	// An answer, rather than a closed connection, keeps browsers from trying
	// again on their own.
	return s.respond(req, http.StatusForbidden, "This "+what+" was dropped in Kanca.")
}

// editResponse lets the rules and the user change a response before the client
// gets it. That takes the complete body, so one that is too large, or an event
// stream that never ends, passes as it is. It reports false if the response was
// dropped.
func (s *session) editResponse(ctx context.Context, rec *recorder, resp *http.Response, authority string) (*http.Response, bool) {
	p := s.p
	rewrite := p.rewriter(DirectionResponse, hostOnly(authority))
	if rewrite == nil && !p.interceptor.holds(DirectionResponse, authority) || isEventStream(resp.Header) {
		return resp, true
	}
	body, err := captureBody(&resp.Body)
	if errors.Is(err, errBodyTooLarge) {
		return resp, true
	}
	if err != nil {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), failingReader{err}))
		return resp, true
	}

	// Rules and people work on text, so unpack a compressed body for them. If
	// nothing changes, the client still gets the original.
	shown := resp
	if decoded, enc, whole := decodeBody(resp.Header, body); enc != "" && whole {
		plain := *resp
		plain.Header = resp.Header.Clone()
		plain.Header.Del("Content-Encoding")
		shown, body = &plain, decoded
	}
	original := responseToRaw(shown, body)
	raw := original
	if rewrite != nil {
		raw = rewrite(raw)
	}
	waited := time.Now()
	held := p.interceptor.hold(ctx, rec.flow.ID, DirectionResponse, authority, resp.Request.Method, rec.flow.URL, raw)
	rec.pause(time.Since(waited))
	if held.Decision == DecisionDrop {
		return nil, false
	}
	if held.EditedRaw != nil {
		raw = held.EditedRaw
	}
	if bytes.Equal(raw, original) {
		return resp, true
	}
	edited, err := rawToResponse(raw, resp.Request)
	if err != nil {
		return resp, true
	}
	return edited, true
}

// failingReader reports a read error, after what was read before it.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// isEventStream reports whether a response is made of server-sent events.
func isEventStream(h http.Header) bool {
	t, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return t == "text/event-stream"
}

// relay sends a response to the client as it arrives, while recording it. The
// flow is reported before the client can see the end of the response, so
// whoever waits for that finds it in the history.
func (s *session) relay(ctx context.Context, req *http.Request, resp *http.Response, rec *recorder) bool {
	defer resp.Body.Close()
	rec.response(resp)
	if resp.ContentLength == 0 || resp.Body == http.NoBody {
		rec.finish(false)
		_, err := s.startReply(req, resp)
		return err == nil
	}
	reply, err := s.startReply(req, resp)
	if err != nil {
		rec.finish(true)
		return false
	}
	buf := relayBuffers.Get().(*[]byte)
	defer relayBuffers.Put(buf)
	for {
		n, rerr := resp.Body.Read(replyData(*buf))
		rec.write(replyData(*buf)[:n])
		switch {
		case rerr == io.EOF:
			rec.finish(false)
		case rerr != nil && ctx.Err() != nil:
			rec.finish(true) // the client left
			return false
		case rerr != nil:
			// End the connection without ending the response, so the client can
			// tell that it isn't complete either.
			rec.fail("response body: " + rerr.Error())
			return false
		}
		if n > 0 {
			if err := reply.send(*buf, n); err != nil {
				rec.finish(true)
				return false
			}
		}
		if rerr == io.EOF {
			return reply.end() == nil
		}
	}
}

// progressAfter is how long a transaction may run before it is reported while
// still in progress. The interval then doubles, up to a minute.
var progressAfter = 2 * time.Second

// recorder builds the Flow of a transaction and reports it: once, when it is
// over, and before that if it takes long.
type recorder struct {
	emit func(*Flow) // nil if the host isn't recorded

	mu     sync.Mutex
	flow   Flow
	resp   *http.Response
	body   []byte
	cut    bool // body isn't the whole response
	sent   time.Time
	paused time.Duration
	timer  *time.Timer
	every  time.Duration
	fresh  bool // there is something that wasn't reported yet
	done   bool
}

// request sets the request side. It is called again when the request changes.
func (r *recorder) request(o *outgoing) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := &r.flow
	f.Method, f.Path = o.req.Method, o.target
	f.URL = f.Scheme + "://" + f.Host + o.target
	f.Request = o.message()
}

// begin starts the clock when the request is sent.
func (r *recorder) begin() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = time.Now()
	if r.emit != nil {
		r.fresh, r.every = true, progressAfter
		r.timer = time.AfterFunc(r.every, r.progress)
	}
}

// pause takes time that a response was held off the transaction's duration.
func (r *recorder) pause(d time.Duration) {
	r.mu.Lock()
	r.paused += d
	r.mu.Unlock()
}

// response sets the response's status and headers.
func (r *recorder) response(resp *http.Response) {
	r.mu.Lock()
	r.resp, r.fresh = resp, true
	r.mu.Unlock()
}

// write adds to the response body.
func (r *recorder) write(b []byte) {
	if r.emit == nil || len(b) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if room := maxBodyBytes - len(r.body); len(b) > room {
		b, r.cut = b[:room], true
	}
	r.body = append(r.body, b...)
	r.fresh = true
}

// progress reports a transaction that is still running.
func (r *recorder) progress() {
	defer recoverCallback()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return
	}
	if r.fresh {
		r.fresh = false
		f := r.snapshot()
		f.InProgress = true
		r.emit(f)
	}
	r.every = min(2*r.every, time.Minute)
	r.timer.Reset(r.every)
}

// recoverCallback keeps a panic in a callback that runs on a goroutine of its
// own from ending the app.
func recoverCallback() {
	if r := recover(); r != nil {
		log.Printf("proxy: panic reporting a transaction: %v\n%s", r, debug.Stack())
	}
}

// finish reports the completed transaction. cut says that the client left
// before the response was complete.
func (r *recorder) finish(cut bool) { r.report("", cut) }

// fail reports a transaction that ended with an error.
func (r *recorder) fail(msg string) { r.report(msg, false) }

func (r *recorder) report(msg string, cut bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return
	}
	r.done = true
	if r.timer != nil {
		r.timer.Stop()
	}
	if r.emit == nil {
		return
	}
	r.cut = r.cut || cut
	r.flow.Error = msg
	r.emit(r.snapshot())
	r.body = nil
}

// snapshot returns the Flow as it is now. What it holds isn't modified later:
// the body only grows, past the end of the part it covers.
func (r *recorder) snapshot() *Flow {
	f := r.flow
	if !r.sent.IsZero() {
		f.Duration = (time.Since(r.sent) - r.paused).Milliseconds()
	}
	if r.resp != nil {
		f.StatusCode = r.resp.StatusCode
		f.Response = newMessage(responseToRaw(r.resp, r.body), len(r.body), r.resp.Header, r.resp.ContentLength, r.cut)
	}
	return &f
}
