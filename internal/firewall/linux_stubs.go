//go:build !linux

package firewall

import (
	"fmt"

	"github.com/davidgroves/portknockd/internal/config"
)

func newNftables(cfg config.NftablesConfig, setNames []string) (Backend, error) {
	return nil, fmt.Errorf("nftables backend requires Linux")
}

func newIPSet(setNames []string) (Backend, error) {
	return nil, fmt.Errorf("ipset backend requires Linux")
}

func newFirewalld(setNames []string) (Backend, error) {
	return nil, fmt.Errorf("firewalld backend requires Linux")
}
