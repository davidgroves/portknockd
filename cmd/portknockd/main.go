package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/davidgroves/portknockd/internal/daemon"
	"github.com/davidgroves/portknockd/internal/version"
	"github.com/spf13/cobra"
)

func main() {
	var configPath string
	root := &cobra.Command{
		Use:     "portknockd",
		Short:   "TOTP-style port-knock daemon",
		Version: version.String(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return daemon.Run(daemon.Options{
				ConfigPath: configPath,
				Logger:     slog.New(slog.NewJSONHandler(os.Stdout, nil)),
			})
		},
	}
	root.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	root.Flags().StringVarP(&configPath, "config", "c", "/etc/portknockd/portknockd.toml", "path to TOML config")

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print version details",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(version.Summary("portknockd"))
		},
	})

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
