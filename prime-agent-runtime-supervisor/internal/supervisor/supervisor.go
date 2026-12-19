package supervisor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const maxFrame = 32 * 1024 * 1024

type Config struct {
	SocketPath string
	RuntimeDir string
	WorkingDir string
	NodePath   string
}

type kernelRequest struct {
	Type string `json:"type"`
}

func Run(config Config) error {
	if config.SocketPath == "" || config.RuntimeDir == "" || config.WorkingDir == "" {
		return errors.New("socket, runtime directory and cwd required")
	}
	if !filepath.IsAbs(config.SocketPath) {
		return errors.New("socket path must be absolute")
	}
	kernelPath := filepath.Join(config.RuntimeDir, "src", "kernel.ts")
	if info, err := os.Stat(kernelPath); err != nil || info.IsDir() {
		return fmt.Errorf("TypeScript kernel missing from %s", config.RuntimeDir)
	}
	if err := os.MkdirAll(filepath.Dir(config.SocketPath), 0700); err != nil {
		return err
	}
	_ = os.Remove(config.SocketPath)
	listener, err := net.Listen("unix", config.SocketPath)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(config.SocketPath)
	if err := os.Chmod(config.SocketPath, 0600); err != nil {
		return err
	}

	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()

	node, err := resolveNode(config.NodePath)
	if err != nil {
		return err
	}
	if err := ensureDependencies(config.RuntimeDir); err != nil {
		return err
	}
	worker := exec.Command(node, kernelPath)
	worker.Dir = config.WorkingDir
	worker.Env = os.Environ()
	worker.Stderr = os.Stderr
	stdin, err := worker.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := worker.StdoutPipe()
	if err != nil {
		return err
	}
	if err := worker.Start(); err != nil {
		return err
	}

	var connectionMu sync.Mutex
	var workerMu sync.Mutex
	writeConnection := func(value any) error {
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		connectionMu.Lock()
		defer connectionMu.Unlock()
		_, err = conn.Write(append(encoded, '\n'))
		return err
	}
	writeWorker := func(frame json.RawMessage) error {
		if len(frame) == 0 || len(frame) > maxFrame {
			return errors.New("invalid kernel frame size")
		}
		workerMu.Lock()
		defer workerMu.Unlock()
		_, err := stdin.Write(append(frame, '\n'))
		return err
	}
	interruptWorker := func() error {
		if worker.Process == nil {
			return errors.New("Node worker has not started")
		}
		err := worker.Process.Signal(os.Interrupt)
		if errors.Is(err, os.ErrProcessDone) {
			return nil
		}
		return err
	}

	workerDone := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), maxFrame)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			if !json.Valid(line) {
				workerDone <- errors.New("kernel emitted invalid JSON")
				return
			}
			frame := append([]byte(nil), line...)
			if err := writeConnection(map[string]any{
				"jsonrpc": "2.0",
				"method":  "kernel.event",
				"params":  json.RawMessage(frame),
			}); err != nil {
				workerDone <- err
				return
			}
		}
		if err := scanner.Err(); err != nil {
			workerDone <- err
			return
		}
		workerDone <- io.EOF
	}()

	connectionDone := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 64*1024), maxFrame)
		for scanner.Scan() {
			var message map[string]json.RawMessage
			if err := json.Unmarshal(scanner.Bytes(), &message); err != nil {
				connectionDone <- err
				return
			}
			var version, method string
			_ = json.Unmarshal(message["jsonrpc"], &version)
			_ = json.Unmarshal(message["method"], &method)
			if version != "2.0" || method == "" {
				if err := writeError(conn, &connectionMu, message["id"], -32600, "invalid JSON-RPC request"); err != nil {
					connectionDone <- err
					return
				}
				continue
			}
			switch method {
			case "kernel.request":
				var request kernelRequest
				if err := json.Unmarshal(message["params"], &request); err != nil {
					connectionDone <- fmt.Errorf("invalid kernel request params: %w", err)
					return
				}
				if request.Type == "interrupt" {
					if err := interruptWorker(); err != nil {
						connectionDone <- fmt.Errorf("interrupt Node worker: %w", err)
						return
					}
					continue
				}
				if err := writeWorker(message["params"]); err != nil {
					connectionDone <- err
					return
				}
			case "kernel.ping":
				if len(message["id"]) > 0 {
					if err := writeConnection(map[string]any{
						"jsonrpc": "2.0",
						"id":      message["id"],
						"result":  map[string]string{"status": "ok"},
					}); err != nil {
						connectionDone <- err
						return
					}
				}
			default:
				if len(message["id"]) > 0 {
					if err := writeError(conn, &connectionMu, message["id"], -32601, "method not found"); err != nil {
						connectionDone <- err
						return
					}
				}
			}
		}
		if err := scanner.Err(); err != nil {
			connectionDone <- err
			return
		}
		connectionDone <- io.EOF
	}()

	select {
	case err := <-workerDone:
		_ = stdin.Close()
		_ = worker.Process.Kill()
		waitErr := worker.Wait()
		if errors.Is(err, io.EOF) && waitErr == nil {
			return nil
		}
		if waitErr != nil {
			return fmt.Errorf("worker stream %v: %w", err, waitErr)
		}
		return err
	case err := <-connectionDone:
		_ = stdin.Close()
		_ = worker.Process.Kill()
		_ = worker.Wait()
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
}

func resolveNode(value string) (string, error) {
	if value == "" {
		value = os.Getenv("PRIME_AGENT_NODE")
	}
	if value == "" {
		value = "node"
	}
	path, err := exec.LookPath(value)
	if err != nil {
		return "", fmt.Errorf("Node.js 26 required: %w", err)
	}
	versionOutput, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(versionOutput))
	if !strings.HasPrefix(version, "v26.") {
		return "", fmt.Errorf("Node.js 26 required, found %s", version)
	}
	return path, nil
}

func ensureDependencies(directory string) error {
	required := []string{
		filepath.Join(directory, "node_modules", "typescript", "package.json"),
		filepath.Join(directory, "node_modules", "@modelcontextprotocol", "client", "package.json"),
	}
	complete := true
	for _, path := range required {
		if _, err := os.Stat(path); err != nil {
			complete = false
			break
		}
	}
	if complete {
		return nil
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		return fmt.Errorf("npm unavailable: %w", err)
	}
	command := exec.Command(npm, "install", "--omit=dev", "--no-audit", "--no-fund")
	command.Dir = directory
	command.Stdout = os.Stderr
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("install TypeScript kernel dependencies: %w", err)
	}
	return nil
}

func writeError(connection net.Conn, mutex *sync.Mutex, id json.RawMessage, code int, message string) error {
	if len(id) == 0 {
		return nil
	}
	encoded, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": message},
	})
	if err != nil {
		return err
	}
	mutex.Lock()
	defer mutex.Unlock()
	_, err = connection.Write(append(encoded, '\n'))
	return err
}
