// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpf

import (
	"sync"

	"github.com/cilium/ebpf/link"
)

type linkRetainer struct {
	mu    sync.Mutex
	links map[string]link.Link
}

var globalLinkRetainer = &linkRetainer{links: make(map[string]link.Link)}

func RetainLink(pin string, l link.Link) {
	globalLinkRetainer.mu.Lock()
	defer globalLinkRetainer.mu.Unlock()
	if existing, ok := globalLinkRetainer.links[pin]; ok && existing != l {
		_ = existing.Close()
	}
	globalLinkRetainer.links[pin] = l
}

func LinkRetainerCount() int {
	globalLinkRetainer.mu.Lock()
	defer globalLinkRetainer.mu.Unlock()
	return len(globalLinkRetainer.links)
}
