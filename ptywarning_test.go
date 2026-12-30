//go:build unix

package ssh

import (
	"bytes"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const ptyOutputLost = "pty output did not reach the client"

func TestPtySessionEndsWithoutAWarning(t *testing.T) {
	logs := captureLogs(t)

	srv := &Server{
		Handler: func(s Session) {
			pty, _, _ := s.Pty()

			cmd := printDone()
			if err := pty.Start(cmd, WithJobControl()); err != nil {
				t.Errorf("start: %v", err)

				return
			}

			_ = cmd.Wait()
		},
	}
	if err := AllocatePty()(srv); err != nil {
		t.Fatal(err)
	}

	session, _, cleanup := newTestSession(t, srv, nil)
	defer cleanup()

	if err := session.RequestPty("xterm", 40, 80, nil); err != nil {
		t.Skipf("cannot allocate a pty here: %v", err)
	}

	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	out, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(out), "done") {
		t.Fatalf("client saw %q, want it to contain %q", out, "done")
	}

	if got := logs.String(); strings.Contains(got, ptyOutputLost) {
		t.Fatalf("a session whose output all arrived logged %q", got)
	}
}

func TestPtyOutputTheClientNeverSawIsWarnedAbout(t *testing.T) {
	logs := captureLogs(t)

	warned := make(chan struct{})
	release := sync.OnceFunc(func() { close(warned) })

	srv := &Server{
		Handler: func(s Session) {
			pty, _, _ := s.Pty()

			cmd := exec.Command("/bin/sh", "-c", "while :; do echo output; done")
			if err := pty.Start(cmd, WithJobControl()); err != nil {
				t.Errorf("start: %v", err)

				return
			}

			<-warned

			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		},
	}
	if err := AllocatePty()(srv); err != nil {
		t.Fatal(err)
	}

	session, _, cleanup := newTestSession(t, srv, nil)
	defer cleanup()
	defer release()

	if err := session.RequestPty("xterm", 40, 80, nil); err != nil {
		t.Skipf("cannot allocate a pty here: %v", err)
	}

	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	if err := session.Close(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), ptyOutputLost) {
		if time.Now().After(deadline) {
			t.Fatal("the client left with output unread and nothing was logged")
		}

		time.Sleep(10 * time.Millisecond)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()

	logs := &lockedBuffer{}
	previous := slog.Default()

	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	return logs
}
