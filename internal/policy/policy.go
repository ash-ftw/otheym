// Package policy decides which recorded actions deserve a finding.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

// MaxFileSize bounds the policy file, which is parsed by a privileged process.
const MaxFileSize = 1 << 20

const maxEntries = 1000

// Policy lists what to flag. In a policy file, a key that is present replaces
// the default list for that key, and a missing key keeps the default.
type Policy struct {
	Version          int      `yaml:"version"`
	SensitivePaths   []string `yaml:"sensitive_paths"`
	PersistencePaths []string `yaml:"persistence_paths"`
	ServiceSockets   []string `yaml:"service_sockets"`
	AllowHosts       []string `yaml:"allow_hosts"`
	OnViolation      string   `yaml:"on_violation"`
}

// Default is the policy used when no file is given.
func Default() *Policy {
	return &Policy{
		Version: 1,
		SensitivePaths: []string{
			"~/.ssh/**",
			"~/.gnupg/**",
			"~/.aws/**",
			"~/.azure/**",
			"~/.config/gcloud/**",
			"~/.config/gh/hosts.yml",
			"~/.docker/config.json",
			"~/.git-credentials",
			"~/.kube/config",
			"~/.netrc",
			"**/.npmrc",
			"**/.env",
			"**/.env.local",
			"**/.env.production",
			"~/.local/share/keyrings/**",
			"~/.mozilla/firefox/**",
			"~/.config/google-chrome/**",
			"~/.config/chromium/**",
			"~/.config/BraveSoftware/**",
			"~/.config/microsoft-edge/**",
			"~/snap/firefox/common/.mozilla/**",
			"~/snap/chromium/common/chromium/**",
		},
		PersistencePaths: []string{
			"~/.bashrc",
			"~/.bash_profile",
			"~/.bash_login",
			"~/.bash_logout",
			"~/.profile",
			"~/.zshrc",
			"~/.zshenv",
			"~/.zprofile",
			"~/.zlogin",
			"~/.config/fish/**",
			"~/.config/autostart/**",
			"~/.config/systemd/user/**",
			"~/.config/environment.d/**",
			"~/.local/share/systemd/user/**",
			"/etc/cron*/**",
			"/etc/crontab",
			"/etc/profile.d/**",
			"/etc/systemd/**",
			"/var/spool/cron/**",
		},
		ServiceSockets: []string{
			"**/docker.sock",
			"**/containerd.sock",
			"**/podman.sock",
			"**/system_bus_socket",
			"**/systemd/private",
			"/run/user/*/bus",
			"/run/WSL/**",
		},
		AllowHosts:  []string{"registry.npmjs.org"},
		OnViolation: "warn",
	}
}

// Parse reads a YAML policy. Unknown keys are errors, so that a misspelt rule
// is not silently ignored.
func Parse(data []byte) (*Policy, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("policy is larger than %d bytes", MaxFileSize)
	}
	var file Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("policy is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("policy must contain exactly one YAML document")
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d, expected 1", file.Version)
	}

	p := Default()
	for _, list := range []struct{ from, to *[]string }{
		{&file.SensitivePaths, &p.SensitivePaths},
		{&file.PersistencePaths, &p.PersistencePaths},
		{&file.ServiceSockets, &p.ServiceSockets},
		{&file.AllowHosts, &p.AllowHosts},
	} {
		if *list.from != nil {
			*list.to = *list.from
		}
	}
	switch file.OnViolation {
	case "", "warn":
	case "block":
		return nil, errors.New("on_violation: block is not supported in this version; use warn")
	default:
		return nil, fmt.Errorf("on_violation must be warn, not %q", file.OnViolation)
	}
	return p, p.validate()
}

func (p *Policy) validate() error {
	for name, list := range map[string][]string{
		"sensitive_paths":   p.SensitivePaths,
		"persistence_paths": p.PersistencePaths,
		"service_sockets":   p.ServiceSockets,
	} {
		if len(list) > maxEntries {
			return fmt.Errorf("%s has more than %d entries", name, maxEntries)
		}
		for _, pattern := range list {
			if err := checkPattern(pattern); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if len(p.AllowHosts) > maxEntries {
		return fmt.Errorf("allow_hosts has more than %d entries", maxEntries)
	}
	for _, h := range p.AllowHosts {
		if _, err := parseHost(h); err != nil {
			return fmt.Errorf("allow_hosts: %w", err)
		}
	}
	return nil
}

func checkPattern(p string) error {
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, "**/") {
		return fmt.Errorf("pattern %q must start with /, ~/ or **/", p)
	}
	if strings.Count(p, "**") > 4 {
		return fmt.Errorf("pattern %q has more than four ** parts", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("pattern %q: ** must be a whole path component", p)
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("pattern %q: %w", p, err)
		}
	}
	return nil
}
