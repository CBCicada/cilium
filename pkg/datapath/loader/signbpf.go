package loader

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"github.com/cilium/ebpf"
)

// delegate to an external script that uses bpftool skel loader stuff.
// designed this way because assuming key is stored externally and not accessible by cilium
const (
	signBPFEnvScript  = "BPF_SIGN_SCRIPT"
	signBPFEnvKeyring = "BPF_SIGN_KEYRING_ID"
)

func maybeSigner() (func([]byte) ([]byte, error), int32) {
	script := os.Getenv(signBPFEnvScript)
	keyring := os.Getenv(signBPFEnvKeyring)
	if script == "" || keyring == "" {
		return nil, 0
	}
	kid, err := strconv.ParseInt(keyring, 10, 32)
	if err != nil {
		log.WithError(err).Warnf("invalid %s=%q; signing disabled",
			signBPFEnvKeyring, keyring)
		return nil, 0
	}
	return func(insns []byte) ([]byte, error) {
		return signViaExec(script, insns)
	}, int32(kid)
}

func signViaExec(script string, insns []byte) ([]byte, error) {
	cmd := exec.Command(script)
	cmd.Stdin = bytes.NewReader(insns)
	var out, errbuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errbuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sign-bpf exec failed (%w): %s",
			err, errbuf.String())
	}
	sig := out.Bytes()
	if len(sig) == 0 {
		return nil, fmt.Errorf("sign-bpf returned empty signature; stderr=%q",
			errbuf.String())
	}
	return sig, nil
}

func applyBPFSigner(opts *ebpf.CollectionOptions) {
	signer, kid := maybeSigner()
	if signer == nil {
		return
	}
	opts.Programs.Signer = signer
	opts.Programs.KeyringID = kid
}

func init() {
	script := os.Getenv(signBPFEnvScript)
	keyring := os.Getenv(signBPFEnvKeyring)
	if script == "" || keyring == "" {
		return
	}
	kid, err := strconv.ParseInt(keyring, 10, 32)
	if err != nil {
		return
	}
	ebpf.SetDefaultSigner(func(insns []byte) ([]byte, error) {
		return signViaExec(script, insns)
	}, int32(kid))
}
