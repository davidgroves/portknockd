package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/davidgroves/portknockd/internal/client"
	"github.com/davidgroves/portknockd/internal/knock"
	"github.com/davidgroves/portknockd/internal/version"
	"github.com/spf13/cobra"
)

func main() {
	var configPath string

	root := &cobra.Command{
		Use:     "portknock",
		Short:   "TOTP-style port-knock client",
		Version: version.String(),
	}
	root.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	root.PersistentFlags().StringVarP(&configPath, "config", "c", "", "client config path (default: user config dir)")

	root.AddCommand(cmdKnock(&configPath))
	root.AddCommand(cmdShow(&configPath))
	root.AddCommand(cmdKeygen())
	root.AddCommand(cmdSecret())
	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print version details",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(version.Summary("portknock"))
		},
	})

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func resolveConfig(path *string) (string, error) {
	if path != nil && *path != "" {
		return *path, nil
	}
	return client.ConfigPath()
}

func loadProfile(configFlag *string, name string) (*client.Profile, error) {
	path, err := resolveConfig(configFlag)
	if err != nil {
		return nil, err
	}
	f, err := client.LoadProfiles(path)
	if err != nil {
		return nil, err
	}
	return f.Find(name)
}

func cmdKnock(configFlag *string) *cobra.Command {
	var offset int
	cmd := &cobra.Command{
		Use:   "knock <profile>",
		Short: "Send a knock sequence for a profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := loadProfile(configFlag, args[0])
			if err != nil {
				return err
			}
			secret, err := p.ResolveSecret()
			if err != nil {
				return err
			}
			params, err := p.Params()
			if err != nil {
				return err
			}
			now := time.Now()
			cur := knock.Step(now, params.Period)
			var step uint64
			switch {
			case offset < 0:
				if cur < uint64(-offset) {
					return fmt.Errorf("offset too negative")
				}
				step = cur - uint64(-offset)
			default:
				step = cur + uint64(offset)
			}
			seq, err := knock.Derive(secret, params, step)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "knocking %s step=%d ports=", p.Host, seq.Step)
			for i, k := range seq.Knocks {
				if i > 0 {
					fmt.Fprint(os.Stderr, ",")
				}
				fmt.Fprint(os.Stderr, k.Port)
			}
			fmt.Fprintln(os.Stderr)
			return client.Send(p.Host, seq, params, p.InterKnockDelay())
		},
	}
	cmd.Flags().IntVar(&offset, "offset", 0, "time-step offset (+1 next window, -1 previous)")
	return cmd
}

func cmdShow(configFlag *string) *cobra.Command {
	var offset int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "show <profile>",
		Short: "Print the current knock sequence",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := loadProfile(configFlag, args[0])
			if err != nil {
				return err
			}
			secret, err := p.ResolveSecret()
			if err != nil {
				return err
			}
			params, err := p.Params()
			if err != nil {
				return err
			}
			now := time.Now()
			cur := knock.Step(now, params.Period)
			var step uint64
			if offset < 0 {
				if cur < uint64(-offset) {
					return fmt.Errorf("offset too negative")
				}
				step = cur - uint64(-offset)
			} else {
				step = cur + uint64(offset)
			}
			seq, err := knock.Derive(secret, params, step)
			if err != nil {
				return err
			}
			remain := knock.Remaining(now, params.Period)
			ports := make([]string, len(seq.Knocks))
			for i, k := range seq.Knocks {
				ports[i] = fmt.Sprintf("%d", k.Port)
			}
			if asJSON {
				fmt.Printf(`{"step":%d,"ports":[%s],"remaining_seconds":%.0f,"protocol":%q}`,
					seq.Step, strings.Join(ports, ","), remain.Seconds(), params.Protocol)
				if params.Payload == knock.PayloadSigned {
					fmt.Print(`,"payloads":[`)
					for i, k := range seq.Knocks {
						if i > 0 {
							fmt.Print(",")
						}
						fmt.Printf("%q", hex.EncodeToString(k.Payload))
					}
					fmt.Print(`]`)
				}
				fmt.Println("}")
				return nil
			}
			fmt.Printf("step=%d remaining=%s protocol=%s ports=%s\n",
				seq.Step, remain.Round(time.Second), params.Protocol, strings.Join(ports, ","))
			if params.Payload == knock.PayloadSigned {
				for i, k := range seq.Knocks {
					fmt.Printf("  payload[%d]=%s\n", i, hex.EncodeToString(k.Payload))
				}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&offset, "offset", 0, "time-step offset")
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func cmdKeygen() *cobra.Command {
	return &cobra.Command{
		Use:   "keygen",
		Short: "Generate a new shared secret and config snippets",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := knock.GenerateSecret()
			if err != nil {
				return err
			}
			enc := knock.EncodeSecret(raw)
			fmt.Println("# Shared secret (store securely; do not commit)")
			fmt.Println(enc)
			fmt.Println()
			fmt.Println("# Daemon credential snippet")
			fmt.Println(`  [[sequence.credential]]`)
			fmt.Println(`  name = "device"`)
			fmt.Println(`  secret_file = "/etc/portknockd/secrets/device"`)
			fmt.Println()
			fmt.Println("# Write the secret file with:")
			fmt.Printf("#   echo %s | sudo tee /etc/portknockd/secrets/device >/dev/null\n", enc)
			fmt.Println()
			fmt.Println("# Client profile snippet")
			fmt.Println(`[[profile]]`)
			fmt.Println(`name = "myserver"`)
			fmt.Println(`host = "server.example.com"`)
			fmt.Println(`protocol = "udp"`)
			fmt.Println(`period = "30s"`)
			fmt.Println(`length = 4`)
			fmt.Println(`port_range = "1024-32767"`)
			fmt.Println(`payload = "none"`)
			fmt.Println(`secret_keyring = true`)
			fmt.Println()
			fmt.Println("# Then: portknock secret set myserver")
			fmt.Println("# and paste the secret when prompted, or:")
			fmt.Printf("#   printf '%%s' %s | portknock secret set myserver --stdin\n", enc)
			return nil
		},
	}
}

func cmdSecret() *cobra.Command {
	secret := &cobra.Command{
		Use:   "secret",
		Short: "Manage secrets in the OS keyring",
	}
	var stdin bool
	setCmd := &cobra.Command{
		Use:   "set <profile>",
		Short: "Store a secret in the OS keyring for a profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var s string
			if stdin {
				b, err := os.ReadFile("/dev/stdin")
				if err != nil {
					return err
				}
				s = strings.TrimSpace(string(b))
			} else {
				fmt.Fprint(os.Stderr, "secret: ")
				var line string
				if _, err := fmt.Scanln(&line); err != nil {
					return err
				}
				s = strings.TrimSpace(line)
			}
			return client.StoreSecret(args[0], s)
		},
	}
	setCmd.Flags().BoolVar(&stdin, "stdin", false, "read secret from stdin")
	secret.AddCommand(setCmd)
	return secret
}
