package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// hardcoded paths
const (
	liveAgentPath = "/usr/bin/cilium-agent"
	liveBpfPath   = "/var/lib/cilium/bpf"
)

// by default reload signal is SIGUSR1
const reloadSignal = syscall.SIGUSR1

type reloadRegenerator interface {
	RegenerateAllEndpoints(regenMetadata *regeneration.ExternalRegenerationMetadata) *sync.WaitGroup
}

func (d *Daemon) startReloadSignalWatcher(ctx context.Context) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, reloadSignal)

	go func() {
		defer signal.Stop(sigCh)
		defer close(sigCh)

		for {
			select {
			case <-ctx.Done():
				log.Info("reload signal watcher: context cancelled, exiting")
				return
			case sig := <-sigCh:
				handleReloadSignal(sig, d.endpointManager)
			}
		}
	}()

	log.WithField("signal", reloadSignal).Info("IMA-driven reload signal watcher installed")
}

func handleReloadSignal(sig os.Signal, mgr reloadRegenerator) {
	if hasStagedFix(liveAgentPath, liveBpfPath) {
		log.WithField("signal", sig).Info("Staged fix detected on reload, attempting to re-exec new agent")
		if err := promoteStagedFix(liveAgentPath, liveBpfPath); err != nil {
			log.WithError(err).Error("Rename failed, attempting to continue")
		} else {
			args := append([]string(nil), os.Args...)
			env := os.Environ()
			_ = os.Stdout.Sync()
			_ = os.Stderr.Sync()
			time.Sleep(100 * time.Millisecond)

			if err := unix.Exec(liveAgentPath, args, env); err != nil {
				log.WithError(err).Error("cannot re-exec, stopping and restarting.")
				os.Exit(1)
			}
			return // unreachable on Exec success
		}
	}

	if mgr == nil {
		log.Warn("reload signal received before endpoint manager is ready; ignoring")
		return
	}
	meta := &regeneration.ExternalRegenerationMetadata{
		Reason:            "IMA-driven reload",
		RegenerationLevel: regeneration.RegenerateWithDatapath,
	}
	log.WithFields(logrus.Fields{
		"signal": sig,
	}).Info("IMA-driven reload triggered, regenerating all endpoint datapaths")

	wg := mgr.RegenerateAllEndpoints(meta)
	_ = wg
}

func hasStagedFix(liveAgent, liveBpf string) bool {
	return symlinkExists(liveAgent+".next") && symlinkExists(liveBpf+".next")
}

func symlinkExists(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSymlink != 0
}

func promoteStagedFix(liveAgent, liveBpf string) error {
	if err := os.Rename(liveAgent+".next", liveAgent); err != nil {
		return fmt.Errorf("rename agent .next -> live: %w", err)
	}
	if err := os.Rename(liveBpf+".next", liveBpf); err != nil {
		return fmt.Errorf("rename bpf .next -> live: %w", err)
	}
	return nil
}
