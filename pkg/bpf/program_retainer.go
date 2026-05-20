package bpf

import (
	"github.com/cilium/ebpf"
	"sync"
)

type retainedProgram struct {
	prog *ebpf.Program
}

type programRetainer struct {
	mu       sync.Mutex
	programs map[string]retainedProgram
}

var globalProgramRetainer = &programRetainer{
	programs: make(map[string]retainedProgram),
}

func RetainProgram(key string, p *ebpf.Program) error {
	if p == nil {
		return nil
	}
	clone, err := p.Clone()
	if err != nil {
		return err
	}

	globalProgramRetainer.mu.Lock()
	defer globalProgramRetainer.mu.Unlock()
	if existing, ok := globalProgramRetainer.programs[key]; ok && existing.prog != nil {
		_ = existing.prog.Close()
	}
	globalProgramRetainer.programs[key] = retainedProgram{prog: clone}
	return nil
}

func ProgramRetainerCount() int {
	globalProgramRetainer.mu.Lock()
	defer globalProgramRetainer.mu.Unlock()
	return len(globalProgramRetainer.programs)
}
