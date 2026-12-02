package cli

import (
	"fmt"
	"os"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/protocol"
	"github.com/spf13/cobra"
)

var reloadCmd = &cobra.Command{
	Use:     "reload",
	Short:   "Reload configuration without restart",
	GroupID: "ny",
	Run: func(cmd *cobra.Command, args []string) {
		itf, _ := cmd.Flags().GetString("interface")
		jsonOut, _ := cmd.Flags().GetBool("json")

		resp, err := core.SendIPCRequest(itf, &protocol.IpcRequest{
			Request: &protocol.IpcRequest_Reload{Reload: &protocol.ReloadRequest{}},
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		if !resp.Ok {
			exitReloadFailure(resp, jsonOut)
		}
		if jsonOut {
			printJSON(resp)
			return
		}
		r := resp.GetReload()
		fmt.Printf("Result: %s\n", r.Result.String())
		if r.Message != "" {
			fmt.Printf("Message: %s\n", r.Message)
		}
	},
}

// reloadFailureMessage selects the operator-facing message for a rejected
// reload response, preferring the top-level error and falling back to the
// reload payload's message before a generic one.
func reloadFailureMessage(resp *protocol.IpcResponse) string {
	msg := resp.GetError()
	if msg == "" {
		msg = resp.GetReload().GetMessage()
	}
	if msg == "" {
		msg = "reload rejected"
	}
	return msg
}

// exitReloadFailure reports a rejected reload and exits non-zero. When JSON
// output is requested the response is printed before the error line.
func exitReloadFailure(resp *protocol.IpcResponse, jsonOut bool) {
	msg := reloadFailureMessage(resp)
	if jsonOut {
		printJSON(resp)
	}
	fmt.Fprintln(os.Stderr, "Error:", msg)
	os.Exit(1)
}

func init() {
	rootCmd.AddCommand(reloadCmd)
	reloadCmd.Flags().StringP("interface", "i", "nylon", "Interface name")
	reloadCmd.Flags().Bool("json", false, "Output as JSON")
}
