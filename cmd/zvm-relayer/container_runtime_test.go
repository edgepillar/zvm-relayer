package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNonRootRelayerContainer(t *testing.T) {
	image := os.Getenv("ZVM_RELAYER_CONTAINER_IMAGE")
	if image == "" {
		t.Skip("requires the declared Relayer container job")
	}
	if user := relayerDocker(t, "image", "inspect", "--format", "{{.Config.User}}", image); user != "10001:10001" {
		t.Fatal("image does not declare the service user")
	}
	f := newDurablePublicationFixture(t, "acknowledged")
	config := writeRecoveryConfig(t)
	if err := os.Chmod(config, 0644); err != nil {
		t.Fatal("could not set the synthetic config permissions")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := exec.CommandContext(ctx, "sudo", "-n", "chown", "10001:10001", f.signerFile).Run()
	cancel()
	if err != nil {
		t.Fatal("could not stage the synthetic signer for the service user")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	volume := relayerDocker(t, "volume", "create")
	t.Cleanup(func() { relayerDocker(t, "volume", "rm", volume) })
	container := relayerDocker(t, "run", "--detach", "--pull=never",
		"--network=host", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--mount", "type=volume,source="+volume+",target=/relayer-data",
		"--mount", "type=bind,source="+config+",target=/run/rollup.json,readonly",
		"--mount", "type=bind,source="+f.signerFile+",target=/run/relayer-signers,readonly",
		image, "relayer", "-config=/run/rollup.json", "-signer-file=/run/relayer-signers",
		"-admission-store=/relayer-data/admissions", "-l1="+f.server.URL, "-eth="+f.base.eth.URL,
		"-listen="+address, "-footprint=false", "-max-wait=1ms", "-recovery-timeout=5s")
	t.Cleanup(func() { relayerDocker(t, "rm", "--force", container) })
	url := "http://" + address
	recoveryHTTPStatus(t, url+"/health", 200)
	if readonly := relayerDocker(t, "inspect", "--format", "{{.HostConfig.ReadonlyRootfs}}", container); readonly != "true" {
		t.Fatal("runtime root filesystem was writable")
	}
	relayerDocker(t, "exec", container, "awk", `
		$1 == "Uid:" { uid = ($2 == 10001 && $3 == 10001) }
		$1 == "Gid:" { gid = ($2 == 10001 && $3 == 10001) }
		$1 == "CapEff:" { capabilities = ($2 ~ /^0+$/) }
		$1 == "NoNewPrivs:" { no_new_privileges = ($2 == 1) }
		END { exit !(uid && gid && capabilities && no_new_privileges) }
	`, "/proc/1/status")
	if hash := submitRecoveryTransaction(t, url, f.base.raw); hash != f.base.hash {
		t.Fatal("container acknowledged a different transaction")
	}
	before := waitForDurablePublication(t, url).AdmissionStorage
	if !before.Healthy || before.RetainedRecords != 1 || before.RetainedRawBytes != len(f.base.raw) {
		t.Fatal("fresh admission volume did not retain the transaction")
	}

	previousStart := relayerDocker(t, "inspect", "--format", "{{.State.StartedAt}}", container)
	relayerDocker(t, "stop", "--time", "10", container)
	if state := relayerDocker(t, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", container); state != "exited 0" {
		t.Fatalf("SIGTERM did not finish the service cleanly: %s", state)
	}
	relayerDocker(t, "start", container)
	if start := relayerDocker(t, "inspect", "--format", "{{.State.StartedAt}}", container); start == previousStart {
		t.Fatal("container start time did not change")
	}
	recoveryHTTPStatus(t, url+"/health", 200)
	after := waitForDurablePublication(t, url)
	if after.RecoveryStatus != "complete" || after.AdmissionStorage != before {
		t.Fatal("container did not reopen the retained admission state")
	}
	if hash := submitRecoveryTransaction(t, url, f.base.raw); hash != f.base.hash {
		t.Fatal("reopened container lost the original transaction identity")
	}
	f.mu.Lock()
	attempts, verified, quotes := f.attempts, f.verified, f.plasmaQuotes
	f.mu.Unlock()
	if attempts != 1 || verified != 1 || quotes != 1 || f.base.writes.Load() != 0 {
		t.Fatal("operator container did not preserve one signed publication")
	}
	t.Logf("Verified UID/GID 10001, read-only root, one plasma quote and one signed publication. SIGTERM exited zero; reopened %d record and %d raw bytes.", before.RetainedRecords, before.RetainedRawBytes)
}

func relayerDocker(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "docker", args...)
	output := &recoveryCappedOutput{}
	command.Stdout, command.Stderr = output, output
	if err := command.Run(); err != nil {
		t.Fatalf("Docker %s failed: %v", args[0], err)
	}
	return strings.TrimSpace(output.buffer.String())
}
