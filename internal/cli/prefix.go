package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/protocol"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(newPrefixCommand(core.SendIPCRequest))
}

func newPrefixCommand(send func(string, *protocol.IpcRequest) (*protocol.IpcResponse, error)) *cobra.Command {
	prefix := &cobra.Command{
		Use: "prefix", GroupID: "ny",
		Short: "Inspect local prefix health and manage administrative withdrawal",
	}
	itf := prefix.PersistentFlags().StringP("interface", "i", "nylon", "Interface name")
	status := &cobra.Command{
		Use: "status", Args: cobra.NoArgs,
		Short: "Show health and advertisement state of local prefixes",
	}
	jsonOut := status.Flags().Bool("json", false, "Output as JSON")
	status.RunE = func(cmd *cobra.Command, args []string) error {
		resp, err := send(*itf, &protocol.IpcRequest{Request: &protocol.IpcRequest_PrefixStatus{PrefixStatus: &protocol.PrefixStatusRequest{}}})
		if err != nil {
			return err
		}
		if *jsonOut {
			printJSON(resp)
		}
		if !resp.Ok {
			return errors.New(resp.Error)
		}
		if resp.GetPrefixStatus() == nil {
			return errors.New("missing prefix status in daemon response")
		}
		if !*jsonOut {
			printPrefixHealth(palette(false), resp.GetPrefixStatus().PrefixHealth)
		}
		return nil
	}
	prefix.AddCommand(status)

	for _, action := range []protocol.PrefixMaintenanceRequest_Action{protocol.PrefixMaintenanceRequest_WITHDRAW, protocol.PrefixMaintenanceRequest_RESUME} {
		cmd := &cobra.Command{Args: cobra.ExactArgs(1)}
		var wait time.Duration
		if action == protocol.PrefixMaintenanceRequest_WITHDRAW {
			cmd.Use = "withdraw CIDR"
			cmd.Short = "Withdraw a local prefix until resume or daemon restart"
			cmd.Flags().DurationVar(&wait, "wait", 0, "Wait for local removal and update submission, not remote convergence (maximum 1h)")
		} else {
			cmd.Use = "resume CIDR"
			cmd.Short = "Clear administrative withdrawal without bypassing health checks"
		}
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			cidr, err := netip.ParsePrefix(args[0])
			if err != nil || cidr != cidr.Masked() {
				return errors.New("expected a network CIDR without host bits")
			}
			if cmd.Flags().Changed("wait") && (wait <= 0 || wait > core.MaxPrefixWait) {
				return errors.New("--wait must be positive and at most 1h")
			}
			resp, err := send(*itf, &protocol.IpcRequest{Request: &protocol.IpcRequest_PrefixMaintenance{
				PrefixMaintenance: &protocol.PrefixMaintenanceRequest{Prefix: cidr.String(), Action: action, WaitNs: int64(wait)},
			}})
			if err != nil {
				return err
			}
			if !resp.Ok {
				return errors.New(resp.Error)
			}
			if resp.GetPrefixMaintenance() == nil {
				return errors.New("missing prefix maintenance acknowledgment")
			}
			if action == protocol.PrefixMaintenanceRequest_WITHDRAW {
				fmt.Println(cidr, "administratively withdrawn locally")
			} else {
				fmt.Println(cidr, "administrative withdrawal cleared; health checks still apply")
			}
			return nil
		}
		prefix.AddCommand(cmd)
	}
	return prefix
}

func printPrefixHealth(p paletteValues, entries []*protocol.PrefixHealth) {
	fmt.Println(p.header("prefix health"))
	rows := make([][]string, 0, len(entries))
	for _, entry := range entries {
		admin, advertised := "automatic", "no"
		if entry.AdminWithdrawn {
			admin = "withdrawn"
		}
		if entry.Advertised {
			advertised = "yes"
		}
		rows = append(rows, []string{
			entry.Prefix, entry.Type, entry.Profile, entry.Status, admin, advertised,
			fmt.Sprint(entry.ConsecutiveFailures), fmt.Sprint(entry.ConsecutiveSuccesses),
			formatDurationNs(entry.DurationNs), entry.Reason, entry.AddressReason,
		})
	}
	printTable(p, 1, []string{"prefix", "check", "profile", "health", "admin", "advertised", "fail", "success", "last", "reason", "address"}, rows)
}
