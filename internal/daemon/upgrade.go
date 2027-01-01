package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/control"
)

var releaseVersion = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\+[0-9a-f]{12}$`)
var releaseDownloadToken = regexp.MustCompile(`^[a-z0-9]{64}$`)

func newerRelease(target, current string) bool {
	if !releaseVersion.MatchString(target) || !releaseVersion.MatchString(current) {
		return false
	}
	a := strings.Split(strings.SplitN(target, "+", 2)[0], ".")
	b := strings.Split(strings.SplitN(current, "+", 2)[0], ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// CheckUpgrade is run by the root-owned installer service. The ordinary
// unprivileged Agent cannot trigger the installer locally.
func CheckUpgrade(ctx context.Context, cfg control.Config, version string) error {
	if os.Geteuid() != 0 || !releaseVersion.MatchString(version) {
		return errors.New("upgrades require a root-managed release")
	}
	client, err := control.New(cfg)
	if err != nil {
		return err
	}
	var reply struct {
		Job *struct {
			ID      int64  `json:"id"`
			Version string `json:"target_version"`
		} `json:"job"`
		DownloadToken string `json:"download_token"`
	}
	if err := client.Do(ctx, "POST", "/api/agent/upgrade/claim", map[string]string{"version": version}, &reply); err != nil {
		var rejection control.Error
		if errors.As(err, &rejection) && rejection.Status == 404 {
			return nil
		}
		return err
	}
	if reply.Job == nil {
		return nil
	}
	if reply.Job.ID < 1 {
		return errors.New("invalid upgrade job")
	}
	if !newerRelease(reply.Job.Version, version) || !releaseDownloadToken.MatchString(reply.DownloadToken) {
		err = errors.New("invalid upgrade release or download grant")
	} else {
		err = installUpgrade(ctx, cfg, reply.Job.Version, reply.DownloadToken)
	}
	ackCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ack := client.Do(ackCtx, "POST", fmt.Sprintf("/api/agent/upgrade/%d/finish", reply.Job.ID), map[string]bool{"success": err == nil}, nil)
	return errors.Join(err, ack)
}

func installUpgrade(ctx context.Context, cfg control.Config, version, token string) error {
	const root = "/opt/minging-agent"
	work, err := os.MkdirTemp(root, ".upgrade.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	tokenPath := filepath.Join(work, "download.token")
	if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", root+"/current/agent-install.sh",
		"--origin", cfg.Controller, "--host", cfg.ControllerHost, "--config", "/etc/minging-agent/agent.json",
		"--download-token-file", tokenPath, "--download-source", "controller-first", "--expected-version", version)
	cmd.Env = append(os.Environ(), "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
