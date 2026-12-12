package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/davidgroves/portknockd/internal/capture"
	"github.com/davidgroves/portknockd/internal/config"
	"github.com/davidgroves/portknockd/internal/firewall"
	"github.com/davidgroves/portknockd/internal/tracker"
	"github.com/davidgroves/portknockd/internal/version"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Options controls daemon startup.
type Options struct {
	ConfigPath string
	Logger     *slog.Logger
}

// Run loads config and runs until SIGTERM/SIGINT.
func Run(opts Options) error {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	log := opts.Logger

	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	backend, err := firewall.New(cfg.Firewall, cfg.AllSetNames)
	if err != nil {
		return fmt.Errorf("firewall backend: %w", err)
	}
	defer backend.Close()

	if err := backend.Check(context.Background()); err != nil {
		log.Warn("firewall check failed at startup", "err", err)
	}

	trk := tracker.New(cfg, nil)
	capCfg := capture.Config{
		Interfaces:      cfg.Capture.Interfaces,
		AddressFamilies: cfg.Capture.AddressFamilies,
		Logger:          log,
	}
	cap, err := capture.Open(capCfg)
	if err != nil {
		return fmt.Errorf("capture: %w", err)
	}
	defer cap.Close()

	d := &runtime{
		log:        log,
		configPath: opts.ConfigPath,
		cfg:        cfg,
		backend:    backend,
		tracker:    trk,
		capture:    cap,
		ready:      atomic.Bool{},
	}
	d.ready.Store(true)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	var httpSrv *http.Server
	if cfg.HTTP.Listen != "" {
		httpSrv = d.httpServer(cfg.HTTP.Listen)
		go func() {
			log.Info("http listening", "addr", cfg.HTTP.Listen)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("http server", "err", err)
			}
		}()
	}

	// SIGHUP reload.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				if err := d.reload(); err != nil {
					log.Error("reload failed", "err", err)
				} else {
					log.Info("config reloaded")
				}
			}
		}
	}()

	vi := version.Current()
	log.Info("portknockd started",
		"version", vi.Version,
		"commit", vi.Commit,
		"sequences", len(cfg.Sequences),
		"backend", cfg.Firewall.Backend,
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- cap.Run(ctx, d.onPacket)
	}()

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errCh:
		if err != nil {
			return err
		}
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if httpSrv != nil {
		_ = httpSrv.Shutdown(shutdownCtx)
	}
	return nil
}

type runtime struct {
	log        *slog.Logger
	configPath string
	mu         sync.RWMutex
	cfg        *config.Loaded
	backend    firewall.Backend
	tracker    *tracker.Tracker
	capture    *capture.Capture
	ready      atomic.Bool

	accepts prometheus.Counter
	rejects prometheus.Counter
}

func (d *runtime) onPacket(pkt capture.Packet) {
	match, events := d.tracker.Handle(pkt)
	for _, ev := range events {
		switch ev.Type {
		case "accept":
			d.log.Info("knock accepted",
				"sequence", ev.Sequence,
				"credential", ev.Credential,
				"source", ev.Source.String(),
				"step", ev.Step,
			)
			if d.accepts != nil {
				d.accepts.Inc()
			}
		case "reject":
			d.log.Info("knock rejected",
				"sequence", ev.Sequence,
				"credential", ev.Credential,
				"source", ev.Source.String(),
				"reason", ev.Reason,
				"step", ev.Step,
			)
			if d.rejects != nil {
				d.rejects.Inc()
			}
		}
	}
	if match == nil {
		return
	}
	d.applyMatch(match)
}

func (d *runtime) applyMatch(m *tracker.Match) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	set := ""
	if m.Source.Is4() {
		set = m.SetV4
	} else if m.Source.Is6() {
		set = m.SetV6
	}
	if set == "" {
		d.log.Error("no set configured for address family",
			"source", m.Source.String(),
			"sequence", m.Sequence,
		)
		return
	}
	if err := d.backend.Allow(ctx, set, m.Source, m.AllowTTL); err != nil {
		d.log.Error("firewall allow failed",
			"err", err,
			"set", set,
			"source", m.Source.String(),
		)
		return
	}
	d.log.Info("firewall allow",
		"set", set,
		"source", m.Source.String(),
		"ttl", m.AllowTTL.String(),
		"sequence", m.Sequence,
		"credential", m.Credential,
	)
}

func (d *runtime) reload() error {
	cfg, err := config.Load(d.configPath)
	if err != nil {
		return err
	}
	if err := d.backend.Check(context.Background()); err != nil {
		d.log.Warn("firewall check after reload", "err", err)
	}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
	d.tracker.ReplaceConfig(cfg)
	return nil
}

func (d *runtime) httpServer(addr string) *http.Server {
	reg := prometheus.NewRegistry()
	d.accepts = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "portknockd_accepts_total",
		Help: "Successful knock sequences",
	})
	d.rejects = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "portknockd_rejects_total",
		Help: "Rejected knock sequences",
	})
	reg.MustRegister(d.accepts, d.rejects)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !d.ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		if err := d.backend.Check(context.Background()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return context.Background()
		},
	}
}

// Ensure netip used for docs/examples in this package.
var _ = netip.Addr{}
