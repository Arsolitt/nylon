package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/encodeous/nylon/protocol"
)

func reloadTestResponse(topErr, message string) *protocol.IpcResponse {
	return &protocol.IpcResponse{
		Ok:    false,
		Error: topErr,
		Response: &protocol.IpcResponse_Reload{Reload: &protocol.ReloadResponse{
			Result:  protocol.ReloadResult_REJECTED,
			Message: message,
		}},
	}
}

func TestReloadFailureMessage(t *testing.T) {
	tests := []struct {
		name string
		resp *protocol.IpcResponse
		want string
	}{
		{
			name: "top-level error wins",
			resp: reloadTestResponse("boom", "invalid config"),
			want: "boom",
		},
		{
			name: "reload message fallback",
			resp: reloadTestResponse("", "invalid config"),
			want: "invalid config",
		},
		{
			name: "generic fallback",
			resp: reloadTestResponse("", ""),
			want: "reload rejected",
		},
		{
			name: "response without reload payload",
			resp: &protocol.IpcResponse{Ok: false},
			want: "reload rejected",
		},
		{
			name: "nil response",
			resp: nil,
			want: "reload rejected",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := reloadFailureMessage(tt.resp); got != tt.want {
				t.Errorf("reloadFailureMessage() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestReloadFailureHelperProcess is the child half of TestExitReloadFailure.
// It runs exitReloadFailure, which exits the process, so it must not be
// exercised through the normal in-process test flow.
func TestReloadFailureHelperProcess(t *testing.T) {
	mode := os.Getenv("NYLON_TEST_RELOAD_FAILURE")
	if mode == "" {
		t.Skip("helper process for TestExitReloadFailure")
	}
	var resp *protocol.IpcResponse
	jsonOut := true
	switch mode {
	case "json-error":
		resp = reloadTestResponse("boom", "ignored message")
	case "json-message":
		resp = reloadTestResponse("", "invalid config")
	case "json-generic":
		resp = reloadTestResponse("", "")
	case "text-error":
		resp = reloadTestResponse("boom", "")
		jsonOut = false
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	exitReloadFailure(resp, jsonOut)
	t.Fatal("exitReloadFailure returned")
}

func runReloadFailureHelper(t *testing.T, mode string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReloadFailureHelperProcess$")
	cmd.Env = append(os.Environ(), "NYLON_TEST_RELOAD_FAILURE="+mode)
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	if err == nil {
		t.Fatalf("helper %q exited 0, want exit code 1", mode)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("helper %q could not run: %v", mode, err)
	}
	return out.String(), errOut.String(), exitErr.ExitCode()
}

func TestExitReloadFailure(t *testing.T) {
	tests := []struct {
		name        string
		mode        string
		wantStderr  string
		wantJSON    bool
		wantError   string
		wantMessage string
	}{
		{
			name:        "json with top-level error",
			mode:        "json-error",
			wantStderr:  "Error: boom\n",
			wantJSON:    true,
			wantError:   "boom",
			wantMessage: "ignored message",
		},
		{
			name:        "json with reload message fallback",
			mode:        "json-message",
			wantStderr:  "Error: invalid config\n",
			wantJSON:    true,
			wantError:   "",
			wantMessage: "invalid config",
		},
		{
			name:        "json with generic fallback",
			mode:        "json-generic",
			wantStderr:  "Error: reload rejected\n",
			wantJSON:    true,
			wantError:   "",
			wantMessage: "",
		},
		{
			name:       "text only",
			mode:       "text-error",
			wantStderr: "Error: boom\n",
			wantJSON:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := runReloadFailureHelper(t, tt.mode)
			if code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if stderr != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr, tt.wantStderr)
			}
			if !tt.wantJSON {
				if stdout != "" {
					t.Errorf("stdout = %q, want empty without --json", stdout)
				}
				return
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout)
			}
			if got["ok"] != false {
				t.Errorf("json ok = %v, want false", got["ok"])
			}
			if got["error"] != tt.wantError {
				t.Errorf("json error = %v, want %q", got["error"], tt.wantError)
			}
			reload, ok := got["reload"].(map[string]any)
			if !ok {
				t.Fatalf("json response has no reload payload: %s", stdout)
			}
			if reload["message"] != tt.wantMessage {
				t.Errorf("json reload.message = %v, want %q", reload["message"], tt.wantMessage)
			}
		})
	}
}

func TestReloadCommandWiring(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"reload"})
	if err != nil {
		t.Fatalf("root command does not resolve reload: %v", err)
	}
	if cmd != reloadCmd {
		t.Fatalf("resolved command is %q, want reload", cmd.Name())
	}
	if reloadCmd.Run == nil {
		t.Fatal("reload command has no Run")
	}
	for _, name := range []string{"interface", "json"} {
		if reloadCmd.Flags().Lookup(name) == nil {
			t.Errorf("reload command is missing --%s", name)
		}
	}
}
