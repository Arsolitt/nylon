package cli

import (
	"bytes"
	"fmt"
	"os"

	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
	"github.com/spf13/cobra"
)

var sealCmd = &cobra.Command{
	Use:   "seal",
	Short: "Bundles the provided central configuration, ready for distribution across nodes",
	Args: func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return fmt.Errorf("%w (pass the central config path with --config)", err)
		}
		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		cfgPath := cmd.Flag("config").Value.String()
		keyPath := cmd.Flag("key").Value.String()
		outPath := cmd.Flag("output").Value.String()
		cfgFile, err := os.ReadFile(cfgPath)
		if err != nil {
			exitWithError(err)
		}
		keyFile, err := os.ReadFile(keyPath)
		if err != nil {
			exitWithError(err)
		}
		key := &state.NyPrivateKey{}
		err = key.UnmarshalText(bytes.TrimSpace(keyFile))
		if err != nil {
			exitWithError(err)
		}
		bundle, err := state.BundleConfig(string(cfgFile), *key)
		if err != nil {
			exitWithError(err)
		}

		err = os.WriteFile(outPath, []byte(bundle), 0600)
		if err != nil {
			exitWithError(err)
		}
	},
	GroupID: "cfg",
}

var openCmd = &cobra.Command{
	Use:   "open [central public key]",
	Short: "Bundles provided bundle against the public key. Outputs the parsed configuration",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		pkey := &state.NyPublicKey{}
		err := pkey.UnmarshalText([]byte(args[0]))
		if err != nil {
			exitWithError(err)
		}

		inPath := cmd.Flag("input").Value.String()
		bundleStr, err := os.ReadFile(inPath)
		if err != nil {
			exitWithError(err)
		}
		config, err := state.UnbundleConfig(string(bundleStr), *pkey)
		if err != nil {
			exitWithError(err)
		}

		cfgYaml, err := yaml.Marshal(config)
		if err != nil {
			exitWithError(err)
		}

		_, err = fmt.Fprint(cmd.OutOrStdout(), string(cfgYaml))
		if err != nil {
			return
		}
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Bundle is valid")
	},
	GroupID: "cfg",
}

func init() {
	rootCmd.AddCommand(sealCmd)

	sealCmd.Flags().StringP("config", "c", DefaultConfigPath, "central config path")
	sealCmd.Flags().StringP("key", "k", DefaultKeyPath, "central key path")
	sealCmd.Flags().StringP("output", "o", DefaultBundlePath, "bundle output path")

	rootCmd.AddCommand(openCmd)
	openCmd.Flags().StringP("input", "i", DefaultBundlePath, "Path to bundle input file")
}
