package ssh

import (
	"bytes"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func agentRelayRunning() bool {
	stacks := make([]byte, 1<<20)
	n := runtime.Stack(stacks, true)
	return bytes.Contains(stacks[:n], []byte("ssh.ForwardAgentConnections.func"))
}

func TestForwardAgentConnectionsEndsTheRelayWhenTheConnectionEnds(t *testing.T) {
	program := make(chan net.Conn, 1)
	session, client, cleanup := newTestSession(t, &Server{
		Handler: func(s Session) {
			l, err := NewAgentListener()
			if err != nil {
				t.Error(err)
				return
			}
			defer l.Close()

			go ForwardAgentConnections(l, s)

			conn, err := net.Dial("unix", l.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			program <- conn

			<-s.Context().Done()
		},
	}, nil)
	defer cleanup()

	agentChannels := client.HandleChannelOpen(agentChannelType)
	go func() {
		for newChannel := range agentChannels {
			channel, reqs, err := newChannel.Accept()
			if err != nil {
				continue
			}
			go gossh.DiscardRequests(reqs)
			go io.Copy(io.Discard, channel) //nolint:errcheck
		}
	}()

	if err := agent.RequestAgentForwarding(session); err != nil {
		t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}

	var conn net.Conn
	select {
	case conn = <-program:
	case <-time.After(5 * time.Second):
		t.Fatal("the program never reached the agent socket")
	}
	defer conn.Close()

	started := time.Now().Add(5 * time.Second)
	for !agentRelayRunning() {
		if time.Now().After(started) {
			t.Fatal("the agent relay never started")
		}
		time.Sleep(10 * time.Millisecond)
	}

	client.Close()

	deadline := time.Now().Add(5 * time.Second)
	for agentRelayRunning() {
		if time.Now().After(deadline) {
			t.Fatal("the agent relay outlived the connection while the program held its socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
