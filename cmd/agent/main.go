package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/daemon"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

func main() {
	path := flag.String("config", "/etc/minging-agent/agent.json", "private configuration file")
	show := flag.Bool("version", false, "print version")
	check := flag.Bool("check-config", false, "validate configuration without starting services")
	status := flag.Bool("status", false, "verify a recent healthy controller acknowledgement")
	renew := flag.Bool("renew-offline", false, "renew cached offline window locally")
	upgrade := flag.Bool("upgrade-check", false, "process a queued signed release as root")
	flag.Parse()
	if *show {
		fmt.Println("Minging_Net_v2_agent " + version)
		return
	}
	c, e := daemon.Load(*path)
	if e != nil {
		slog.Error("configuration rejected", "error", e)
		os.Exit(1)
	}
	if *renew {
		if err := daemon.RenewOffline(c.StateDirectory); err != nil {
			slog.Error("离线续约失败", "error", err)
			os.Exit(1)
		}
		return
	}
	if *check {
		fmt.Println("configuration valid")
		return
	}
	if *status {
		if e := daemon.CheckStatus(c); e != nil {
			slog.Error("agent health check failed", "error", e)
			os.Exit(1)
		}
		fmt.Println("agent healthy")
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *upgrade {
		if err := daemon.CheckUpgrade(ctx, c, version); err != nil {
			slog.Error("agent upgrade failed", "error", err)
			os.Exit(1)
		}
		return
	}
	if e = daemon.Run(ctx, c, version); e != nil {
		slog.Error("agent stopped", "error", e)
		os.Exit(1)
	}
}
