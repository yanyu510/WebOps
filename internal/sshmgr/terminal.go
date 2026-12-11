package sshmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"webops/internal/model"
)

type TerminalClientMsg struct {
	Type string `json:"type"` // input, resize, ping
	Data string `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

func (m *Manager) ServeTerminal(ctx context.Context, host *model.Host, ws *websocket.Conn, initCols, initRows int) error {
	return m.ServeTerminalCommand(ctx, host, ws, initCols, initRows, "", "")
}

// ServeTerminalCommand opens an interactive PTY WebSocket session on the host.
// If startCmd is empty, an interactive login shell is started; otherwise startCmd is launched directly in the PTY.
func (m *Manager) ServeTerminalCommand(ctx context.Context, host *model.Host, ws *websocket.Conn, initCols, initRows int, startCmd string, banner string) error {
	if initCols <= 0 {
		initCols = 100
	}
	if initRows <= 0 {
		initRows = 30
	}

	var writeMu sync.Mutex
	writeText := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ws.WriteMessage(websocket.TextMessage, b)
	}
	writeBinary := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ws.WriteMessage(websocket.BinaryMessage, b)
	}

	if banner != "" {
		_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[36m[WebOps] %s\x1b[0m\r\n", banner)))
	} else {
		_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[36m[WebOps] Connecting to %s@%s:%d...\x1b[0m\r\n", host.Username, host.Host, host.Port)))
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	client, err := m.GetClient(dialCtx, host)
	cancel()
	if err != nil {
		_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[31m[WebOps] Connection failed: %v\x1b[0m\r\n", err)))
		return err
	}

	sess, err := client.NewSession()
	if err != nil {
		m.Invalidate(host.ID)
		dialCtx2, cancel2 := context.WithTimeout(ctx, 15*time.Second)
		client, err = m.GetClient(dialCtx2, host)
		cancel2()
		if err != nil {
			_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[31m[WebOps] Reconnect failed: %v\x1b[0m\r\n", err)))
			return err
		}
		sess, err = client.NewSession()
		if err != nil {
			_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[31m[WebOps] New session failed: %v\x1b[0m\r\n", err)))
			return err
		}
	}
	defer sess.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", initRows, initCols, modes); err != nil {
		_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[31m[WebOps] Request PTY failed: %v\x1b[0m\r\n", err)))
		return err
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return err
	}

	if startCmd != "" {
		if err := sess.Start(startCmd); err != nil {
			_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[31m[WebOps] Start CLI session failed: %v\x1b[0m\r\n", err)))
			return err
		}
	} else {
		if err := sess.Shell(); err != nil {
			_ = writeBinary([]byte(fmt.Sprintf("\r\n\x1b[31m[WebOps] Start shell failed: %v\x1b[0m\r\n", err)))
			return err
		}
	}

	done := make(chan struct{})
	var closeOnce sync.Once
	signalDone := func() {
		closeOnce.Do(func() { close(done) })
	}

	// Copy SSH stdout -> WebSocket
	pump := func(r io.Reader) {
		buf := make([]byte, 8192)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				if werr := writeBinary(buf[:n]); werr != nil {
					signalDone()
					return
				}
			}
			if rerr != nil {
				signalDone()
				return
			}
		}
	}
	go pump(stdout)
	go pump(stderr)

	// Wait for SSH session exit
	go func() {
		_ = sess.Wait()
		signalDone()
	}()

	// Read WebSocket messages -> SSH stdin / window resize
	go func() {
		defer signalDone()
		for {
			msgType, payload, rerr := ws.ReadMessage()
			if rerr != nil {
				return
			}
			if msgType == websocket.BinaryMessage {
				if _, werr := stdin.Write(payload); werr != nil {
					return
				}
				continue
			}
			var msg TerminalClientMsg
			if err := json.Unmarshal(payload, &msg); err != nil {
				// Fallback: treat raw text as terminal input
				if _, werr := stdin.Write(payload); werr != nil {
					return
				}
				continue
			}
			switch msg.Type {
			case "input":
				if _, werr := stdin.Write([]byte(msg.Data)); werr != nil {
					return
				}
			case "resize":
				if msg.Cols > 0 && msg.Rows > 0 {
					_ = sess.WindowChange(msg.Rows, msg.Cols)
				}
			case "ping":
				_ = writeText([]byte(`{"type":"pong"}`))
			}
		}
	}()

	select {
	case <-ctx.Done():
	case <-done:
	}

	_ = writeBinary([]byte("\r\n\x1b[33m[WebOps] Session closed.\x1b[0m\r\n"))
	return nil
}
