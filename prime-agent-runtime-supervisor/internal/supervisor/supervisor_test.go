package supervisor

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type eventFrame struct {
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

func startSupervisorTest(t *testing.T) (net.Conn, *bufio.Reader, <-chan error) {
	t.Helper()
	version, err := exec.Command("node", "--version").Output()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(version)), "v26.") {
		t.Skip("Node.js 26 is not installed")
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs(filepath.Join(workingDirectory, "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	runtimeDirectory := filepath.Join(root, "prime-agent-runtime-ts")
	socketPath := filepath.Join(t.TempDir(), "kernel.sock")
	done := make(chan error, 1)
	workingDir := t.TempDir()
	go func() {
		done <- Run(Config{SocketPath: socketPath, RuntimeDir: runtimeDirectory, WorkingDir: workingDir})
	}()
	var connection net.Conn
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		connection, err = net.Dial("unix", socketPath)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	ready := readEvent(t, connection, reader)
	if ready.Method != "kernel.event" || ready.Params["event"] != "ready" {
		t.Fatalf("unexpected ready frame: %#v", ready)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection, reader, done
}

func writeRequest(t *testing.T, connection net.Conn, request any) {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "kernel.request", "params": request})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write(append(encoded, '\n')); err != nil {
		t.Fatal(err)
	}
}

func readEvent(t *testing.T, connection net.Conn, reader *bufio.Reader) eventFrame {
	t.Helper()
	_ = connection.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var frame eventFrame
	if err := json.Unmarshal(line, &frame); err != nil {
		t.Fatal(err)
	}
	return frame
}

func stopSupervisor(t *testing.T, connection net.Conn, reader *bufio.Reader, done <-chan error) {
	t.Helper()
	writeRequest(t, connection, map[string]any{"type": "shutdown", "id": "stop"})
	for {
		frame := readEvent(t, connection, reader)
		if frame.Params["event"] == "done" && frame.Params["id"] == "stop" {
			break
		}
	}
	_ = connection.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not exit")
	}
}

func TestUnixSocketExecutesTypeScript(t *testing.T) {
	connection, reader, done := startSupervisorTest(t)
	writeRequest(t, connection, map[string]any{
		"type": "execute", "id": "go-test", "code": "const answer: number = 40; answer + 2",
	})
	gotResult := false
	gotDone := false
	for !gotDone {
		frame := readEvent(t, connection, reader)
		if frame.Params["event"] == "result" && strings.Contains(frame.Params["text"].(string), "42") {
			gotResult = true
		}
		if frame.Params["event"] == "done" && frame.Params["id"] == "go-test" {
			gotDone = true
		}
	}
	if !gotResult {
		t.Fatal("missing TypeScript result 42")
	}
	stopSupervisor(t, connection, reader, done)
}

func TestInterruptPreservesNodeWorkerForAwaitedCell(t *testing.T) {
	connection, reader, done := startSupervisorTest(t)
	writeRequest(t, connection, map[string]any{
		"type": "execute", "id": "wait",
		"code": "console.log('waiting-for-interrupt'); await new Promise(() => {})",
	})
	for {
		frame := readEvent(t, connection, reader)
		if frame.Params["event"] == "stdout" && frame.Params["id"] == "wait" &&
			strings.Contains(frame.Params["text"].(string), "waiting-for-interrupt") {
			break
		}
	}
	writeRequest(t, connection, map[string]any{"type": "interrupt", "id": "interrupt"})
	for {
		frame := readEvent(t, connection, reader)
		if frame.Params["event"] == "done" && frame.Params["id"] == "wait" {
			if frame.Params["status"] != "error" {
				t.Fatalf("expected interrupted cell error, got %#v", frame.Params)
			}
			break
		}
	}
	writeRequest(t, connection, map[string]any{"type": "execute", "id": "after", "code": "40 + 2"})
	gotResult := false
	gotDone := false
	for !gotDone {
		frame := readEvent(t, connection, reader)
		if frame.Params["event"] == "result" && frame.Params["id"] == "after" &&
			strings.Contains(frame.Params["text"].(string), "42") {
			gotResult = true
		}
		if frame.Params["event"] == "done" && frame.Params["id"] == "after" {
			gotDone = true
		}
	}
	if !gotResult {
		t.Fatal("Node worker did not resume after interrupt")
	}
	stopSupervisor(t, connection, reader, done)
}
