package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/encodeous/nylon/internal/buildinfo"
	"github.com/encodeous/nylon/state"
	"github.com/spf13/cobra"
)

// exitWithError prints a CLI failure in the standard format and exits non-zero.
func exitWithError(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	os.Exit(1)
}

// readKey reads a key piped on stdin. ReadString reports io.EOF together with
// the final line when the input has no trailing newline, which is valid input.
func readKey(r io.Reader) (string, error) {
	ln, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(ln) <= 0) {
		return "", err
	}
	return ln, nil
}

var genKeyCmd = &cobra.Command{
	Use:   "genkey",
	Short: "Generates a new Nylon private key.",
	Run: func(cmd *cobra.Command, args []string) {
		privKey := state.GenerateKey()
		privKeyStr, err := privKey.MarshalText()
		if err != nil {
			exitWithError(err)
		}
		fmt.Println(string(privKeyStr))
	},
	GroupID: "init",
}

var pubKeyCmd = &cobra.Command{
	Use:   "pubkey",
	Short: "Derives the public key from a provided private key.",
	Run: func(cmd *cobra.Command, args []string) {
		ln, err := readKey(os.Stdin)
		if err != nil {
			exitWithError(err)
		}
		privKey := state.NyPrivateKey{}
		if err := privKey.UnmarshalText([]byte(ln)); err != nil {
			exitWithError(err)
		}
		pubKeyStr, err := privKey.Pubkey().MarshalText()
		if err != nil {
			exitWithError(err)
		}
		fmt.Println(string(pubKeyStr))
	},
	GroupID: "init",
}

var keyCmd = &cobra.Command{
	Use:   "key",
	Short: "Generates a new Nylon Keypair. Outputs Private Key to stdout, Public Key to Stderr.",
	Run: func(cmd *cobra.Command, args []string) {
		privKey := state.GenerateKey()
		privKeyStr, err := privKey.MarshalText()
		if err != nil {
			exitWithError(err)
		}
		fmt.Println(string(privKeyStr))
		pubKeyStr, err := privKey.Pubkey().MarshalText()
		if err != nil {
			exitWithError(err)
		}
		_, err = fmt.Fprintln(os.Stderr, string(pubKeyStr))
		if err != nil {
			exitWithError(err)
		}
	},
	GroupID: "init",
}

var versionCmd = &cobra.Command{
	Use:     "version",
	Aliases: []string{"v"},
	Short:   "Gets the nylon release version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(buildinfo.String())
	},
	GroupID: "ny",
}

func init() {
	// wireguard-style key generation
	rootCmd.AddCommand(genKeyCmd)
	rootCmd.AddCommand(pubKeyCmd)

	// combined key generation and pubkey derivation
	rootCmd.AddCommand(keyCmd)

	rootCmd.AddCommand(versionCmd)
}
