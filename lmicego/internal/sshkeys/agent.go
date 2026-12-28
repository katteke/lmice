package sshkeys

import (
	"errors"
	"io"

	"golang.org/x/crypto/ssh/agent"
)

// ErrNoAgent is returned when no ssh-agent answers.
var ErrNoAgent = errors.New("no ssh-agent is running")

// DialAgent connects to the running ssh-agent: the OpenSSH agent's named
// pipe on Windows, else the socket in SSH_AUTH_SOCK.
func DialAgent() (io.ReadWriteCloser, error) { return dialAgent() }

// AgentClient is the agent protocol over rw. Use one client for every key
// added over one connection: a second client on the same connection can
// miss the first one's buffered replies.
func AgentClient(rw io.ReadWriter) agent.ExtendedAgent { return agent.NewClient(rw) }

// AddToAgent adds the plain key to the agent, with its comment. The agent
// holds it in memory only, until it stops.
func AddToAgent(client agent.Agent, key any, comment string) error {
	return client.Add(agent.AddedKey{PrivateKey: key, Comment: comment})
}
