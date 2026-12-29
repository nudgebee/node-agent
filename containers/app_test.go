package containers

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGuessApplicationTypeNodejs(t *testing.T) {
	for _, exe := range []string{"/usr/bin/node", "/usr/bin/nodejs", "/usr/bin/node18", "/usr/bin/node-20", "/usr/bin/node-22.1", "/opt/nodejs-20"} {
		assert.Equal(t, "nodejs", guessApplicationTypeByExe(exe), exe)
		assert.Equal(t, "nodejs", guessApplicationTypeByCmdline([]byte(exe+"\x00server.js\x00")), exe)
	}
	for _, exe := range []string{"/usr/bin/node_exporter", "/usr/bin/node-problem-detector", "/usr/bin/node-", "/usr/bin/nodetool"} {
		assert.Empty(t, guessApplicationTypeByExe(exe), exe)
		assert.Empty(t, guessApplicationTypeByCmdline([]byte(exe+"\x00")), exe)
	}
}
