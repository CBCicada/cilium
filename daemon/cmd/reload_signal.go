// Copyright Authors of Cilium
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/cilium/cilium/pkg/endpoint/regeneration"
)

const reloadSignal = syscall.SIGUSR1

type reloadRegenerator interface {
	RegenerateAllEndpoints(regenMetadata *regeneration.ExternalRegenerationMetadata) *sync.WaitGroup
}

func (d *Daemon) startReloadSignalWatcher(ctx context.Context) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, reloadSignal)
	logger := d.logger

	go func() {
		defer signal.Stop(sigCh)
		defer close(sigCh)

		for {
			select {
			case <-ctx.Done():
				logger.Info("reload signal watcher: context cancelled, exiting")
				return
			case sig := <-sigCh:
				handleReloadSignal(logger, sig, d.endpointManager)
				if d.orchestrator != nil {
					logger.Info("exp_c: IMA-driven reload forcing datapath reinitialize")
					if err := d.orchestrator.ReinitializeForce(ctx); err != nil {
						logger.Warn("exp_c: forced datapath reinitialize failed", "error", err)
					}
				}
			}
		}
	}()

	logger.Info("exp_c: IMA-driven reload signal watcher installed", "signal", reloadSignal)
}

func handleReloadSignal(logger *slog.Logger, sig os.Signal, mgr reloadRegenerator) {
	if mgr == nil {
		if logger != nil {
			logger.Warn("reload signal received before endpoint manager is ready; ignoring")
		}
		return
	}
	meta := &regeneration.ExternalRegenerationMetadata{
		Reason:            "IMA-driven reload (exp_c)",
		RegenerationLevel: regeneration.RegenerateWithDatapath,
	}
	if logger != nil {
		logger.Info("exp_c: IMA-driven reload triggered", "signal", sig)
	}
	_ = mgr.RegenerateAllEndpoints(meta)
}
