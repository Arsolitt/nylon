package cli

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

func writeOpenBundleFixture(t *testing.T, key state.NyPrivateKey) string {
	t.Helper()
	clientKey := state.GenerateKey()
	cfg := state.CentralCfg{
		Routers: make([]state.RouterCfg, 0),
		Clients: []state.ClientCfg{
			{NodeCfg: state.NodeCfg{
				Id:     "blah",
				PubKey: clientKey.Pubkey(),
				Prefixes: []state.PrefixHealthWrapper{
					{
						PrefixHealth: &state.StaticPrefixHealth{
							Prefix: netip.MustParsePrefix("10.0.0.1/32"),
						},
					},
				},
			}},
		},
		Graph: []string{
			"blah, blah",
			"a = blah",
			"b = a",
			"a, b",
		},
	}
	txt, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	bundle, err := state.BundleConfig(string(txt), key)
	if err != nil {
		t.Fatalf("bundle config: %v", err)
	}
	path := filepath.Join(t.TempDir(), "central.nybundle")
	if err := os.WriteFile(path, []byte(bundle), 0600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	return path
}

// runRootCmd executes the root command so cobra resolves the subcommand and
// applies its Args validator. Executing a child command directly would be
// redirected to the root command, which would silently accept the test args.
func runRootCmd(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer

	inputFlag := openCmd.Flags().Lookup("input")
	inputValue := inputFlag.Value.String()
	inputChanged := inputFlag.Changed
	origSilenceUsage := rootCmd.SilenceUsage
	origSilenceErrors := rootCmd.SilenceErrors

	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(args)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		rootCmd.SilenceUsage = origSilenceUsage
		rootCmd.SilenceErrors = origSilenceErrors
		if setErr := inputFlag.Value.Set(inputValue); setErr != nil {
			t.Errorf("restore --input flag: %v", setErr)
		}
		inputFlag.Changed = inputChanged
	})
	err = rootCmd.Execute()
	return out.String(), errOut.String(), err
}

func TestOpenWritesConfigToStdoutAndStatusToStderr(t *testing.T) {
	key := state.GenerateKey()
	bundlePath := writeOpenBundleFixture(t, key)
	pub, err := key.Pubkey().MarshalText()
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}

	stdout, stderr, err := runRootCmd(t, "open", "--input", bundlePath, string(pub))
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	if !strings.Contains(stderr, "Bundle is valid") {
		t.Errorf("status line missing from stderr: %q", stderr)
	}
	if strings.Contains(stdout, "Bundle is valid") {
		t.Errorf("status line leaked to stdout: %q", stdout)
	}
	var cfg state.CentralCfg
	if err := yaml.Unmarshal([]byte(stdout), &cfg); err != nil {
		t.Fatalf("stdout is not valid YAML: %v\n%s", err, stdout)
	}
	if len(cfg.Clients) != 1 || cfg.Clients[0].Id != "blah" {
		t.Errorf("unexpected config on stdout: %+v", cfg)
	}
}

func TestOpenRejectsMissingArgument(t *testing.T) {
	stdout, _, err := runRootCmd(t, "open")
	if err == nil {
		t.Fatal("open with no argument succeeded, want error")
	}
	if stdout != "" {
		t.Errorf("open wrote to stdout on argument error: %q", stdout)
	}
}

func TestSealRejectsPositionalArgument(t *testing.T) {
	stdout, _, err := runRootCmd(t, "seal", "central.yaml")
	if err == nil {
		t.Fatal("seal with positional argument succeeded, want error")
	}
	if !strings.Contains(err.Error(), "--config") {
		t.Errorf("seal error does not mention --config: %v", err)
	}
	if stdout != "" {
		t.Errorf("seal wrote to stdout on argument error: %q", stdout)
	}
}

// TestBundleErrorHelperProcess is the child half of TestBundleErrorsExitWithError.
// seal and open exit the process on failure, so the error paths cannot run
// in-process.
func TestBundleErrorHelperProcess(t *testing.T) {
	mode := os.Getenv("NYLON_TEST_BUNDLE_ERROR")
	if mode == "" {
		t.Skip("helper process for bundle error-path tests")
	}
	var args []string
	switch mode {
	case "seal-missing-config":
		args = []string{"seal", "--config", filepath.Join(t.TempDir(), "missing.yaml")}
	case "open-missing-input":
		pub, err := state.GenerateKey().Pubkey().MarshalText()
		if err != nil {
			t.Fatalf("marshal public key: %v", err)
		}
		args = []string{"open", "--input", filepath.Join(t.TempDir(), "missing.nybundle"), string(pub)}
	case "open-invalid-key":
		args = []string{"open", "not-a-key"}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	rootCmd.SetArgs(args)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("command returned error instead of exiting: %v", err)
	}
	t.Fatal("command returned without an error, want exit code 1")
}

func runBundleErrorHelper(t *testing.T, mode string) (output string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBundleErrorHelperProcess$")
	cmd.Env = append(os.Environ(), "NYLON_TEST_BUNDLE_ERROR="+mode)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("helper %q exited 0, want exit code 1", mode)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("helper %q could not run: %v", mode, err)
	}
	return string(out), exitErr.ExitCode()
}

func TestBundleErrorsExitWithError(t *testing.T) {
	tests := []struct {
		name   string
		mode   string
		wantIn string
	}{
		{name: "seal missing config", mode: "seal-missing-config", wantIn: "missing.yaml"},
		{name: "open missing input", mode: "open-missing-input", wantIn: "missing.nybundle"},
		{name: "open invalid public key", mode: "open-invalid-key", wantIn: "failed to decode public key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, code := runBundleErrorHelper(t, tt.mode)
			if code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if !strings.Contains(out, "Error:") {
				t.Errorf("output has no Error: line: %q", out)
			}
			if !strings.Contains(out, tt.wantIn) {
				t.Errorf("output does not mention %q: %q", tt.wantIn, out)
			}
			if strings.Contains(out, "panic:") {
				t.Errorf("output contains a panic: %q", out)
			}
		})
	}
}
