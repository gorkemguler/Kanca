package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// RunStdioBridge connects a stdio-only MCP client (such as Claude Desktop) to
// the running Kanca endpoint: each newline-delimited JSON-RPC message on in is
// POSTed to the endpoint and any reply is written to out. The endpoint address
// and token come from the config in dir, so the client config holds no secret.
//
// Clients start the bridge once, when they start themselves, and drop it for
// good if that fails. So while Kanca isn't running the bridge completes the
// handshake on its own, and says what to do when a tool is used.
func RunStdioBridge(dir, version string, in io.Reader, out io.Writer) error {
	client := &http.Client{Timeout: 5 * time.Minute} // active scans can take a while
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		reply := forward(client, dir, version, line)
		if reply == nil {
			continue
		}
		if _, err := out.Write(append(bytes.TrimSpace(reply), '\n')); err != nil {
			return err
		}
	}
	return sc.Err()
}

// forward sends one message and returns the reply, or nil for notifications.
// If Kanca can't be reached, the reply says why.
func forward(client *http.Client, dir, version string, msg []byte) []byte {
	fail := func(format string, a ...any) []byte {
		return offline(version, msg, fmt.Sprintf(format, a...))
	}

	cfg, err := LoadConfig(dir)
	if err != nil {
		return fail("can't read Kanca's AI settings: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, cfg.URL(), bytes.NewReader(msg))
	if err != nil {
		return fail("%v", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return fail("Kanca isn't running, or its AI access is off. Ask the user to open Kanca and turn on AI access in the AI Assistant tab (or run kanca -mcp), then try again. (%v)", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	switch {
	case resp.StatusCode == http.StatusAccepted:
		return nil
	case resp.StatusCode != http.StatusOK:
		return fail("Kanca refused the request: %s %s", resp.Status, bytes.TrimSpace(body))
	}
	return body
}

// offline replies to a message that couldn't be delivered. What doesn't depend
// on Kanca's state is answered as usual; using a tool fails with the reason.
func offline(version string, msg []byte, reason string) []byte {
	var req rpcRequest
	if json.Unmarshal(msg, &req) != nil || len(req.ID) == 0 || string(req.ID) == "null" {
		return nil
	}
	switch req.Method {
	case "initialize", "ping", "tools/list":
		reply, _ := NewServer(Deps{Version: version}, func() Options { return Options{} }).HandleMessage(msg)
		return reply
	case "tools/call":
		return encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: errorResult("%s", reason)})
	}
	return encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{-32000, reason}})
}
