package agent

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/n3ptune-cpu/Fairy-agent/pkg/agent/api"
	"github.com/n3ptune-cpu/Fairy-agent/pkg/agent/collect"
)

const platformProfilePath = "/sys/firmware/acpi/platform_profile"

func platformProfileModes(choices string) []string {
	modes := []string{}
	for _, mode := range strings.Fields(choices) {
		if mode == "low-power" {
			mode = "power-saver"
		}
		if api.ValidPlatformProfile(mode) && !slices.Contains(modes, mode) {
			modes = append(modes, mode)
		}
	}
	return modes
}

func (a *Agent) platformProfileChoices() []string {
	if runtime.GOOS != "linux" || !a.cfg.PlatformProfileControl || !a.hasCtl {
		return nil
	}
	choices, err := os.ReadFile(platformProfilePath + "_choices")
	if err != nil {
		return nil
	}
	return platformProfileModes(string(choices))
}

func (a *Agent) platformProfileEnabled() bool {
	return len(a.platformProfileChoices()) > 0
}

type platformProfileState struct {
	Choices  []string `json:"choices"`
	Active   string   `json:"active"`
	Firmware string   `json:"firmware"`
}

var profileServices = []string{"org.freedesktop.UPower.PowerProfiles", "net.hadess.PowerProfiles"}

func platformProfileBusctl() string {
	for _, path := range []string{"/usr/bin/busctl", "/bin/busctl"} {
		if collect.TrustedExecutable(path) == nil {
			return path
		}
	}
	return ""
}

func platformProfileCall(ctx context.Context, busctl, verb, service string, value ...string) ([]byte, error) {
	args := []string{"--system", "--auto-start=no", "--allow-interactive-authorization=no",
		verb, service, "/" + strings.ReplaceAll(service, ".", "/"), service, "ActiveProfile"}
	args = append(args, value...)
	return collect.Command(ctx, busctl, args...).Output()
}

func activePlatformProfile(ctx context.Context, busctl string) (service, mode string) {
	for _, service := range profileServices {
		out, err := platformProfileCall(ctx, busctl, "get-property", service)
		if err == nil {
			if quoted, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "s "); ok {
				if mode, err := strconv.Unquote(quoted); err == nil && api.ValidPlatformProfile(mode) {
					return service, mode
				}
			}
		}
	}
	return "", ""
}

func firmwarePlatformProfile() string {
	raw, err := os.ReadFile(platformProfilePath)
	if err != nil {
		return ""
	}
	switch value := strings.TrimSpace(string(raw)); value {
	case "low-power", "balanced", "performance", "quiet", "cool", "balanced-performance", "custom":
		return value
	}
	return ""
}

func (a *Agent) platformProfile(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	ctl := platformProfileBusctl()
	var active string
	if ctl != "" {
		_, active = activePlatformProfile(ctx, ctl)
	}
	writeJSON(w, 200, platformProfileState{Choices: a.platformProfileChoices(), Active: active, Firmware: firmwarePlatformProfile()})
}

func (a *Agent) setPlatformProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode     string        `json:"mode"`
		Approval *api.Approval `json:"approval"`
	}
	if decodeStrictBody(r, &body) != nil || !api.ValidPlatformProfile(body.Mode) {
		writeJSON(w, 400, map[string]string{"error": "Choose a valid thermal profile"})
		return
	}
	if !slices.Contains(a.platformProfileChoices(), body.Mode) {
		writeJSON(w, 404, map[string]string{"error": "This thermal profile is unavailable"})
		return
	}
	req := api.ApprovalRequest{Verb: api.ApprovePlatformProfile, Mode: &body.Mode}
	if ref := a.d.Approval.Look(req, body.Approval); ref != nil {
		writeRefusal(w, ref)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	ctl := platformProfileBusctl()
	if ctl == "" {
		writeJSON(w, 503, map[string]string{"error": "The system power-profile service is unavailable"})
		return
	}
	service, _ := activePlatformProfile(ctx, ctl)
	if service == "" {
		writeJSON(w, 503, map[string]string{"error": "The system power-profile service is unavailable"})
		return
	}
	if _, ref := a.d.Approval.Admit(req, body.Approval); ref != nil {
		writeRefusal(w, ref)
		return
	}
	if _, err := platformProfileCall(ctx, ctl, "set-property", service, "s", body.Mode); err != nil {
		writeJSON(w, 502, map[string]string{"error": "The system did not confirm the profile change. Check the profile and Fairy's polkit rule."})
		return
	}
	_, active := activePlatformProfile(ctx, ctl)
	if active != body.Mode {
		writeJSON(w, 502, map[string]string{"error": fmt.Sprintf("The system did not report the requested %s profile", body.Mode)})
		return
	}
	writeJSON(w, 200, platformProfileState{Choices: a.platformProfileChoices(), Active: active, Firmware: firmwarePlatformProfile()})
}
