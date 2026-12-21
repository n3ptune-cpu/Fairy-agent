package agent

import (
	"slices"
	"testing"

	"github.com/n3ptune-cpu/Fairy-agent/pkg/agent/api"
	"github.com/n3ptune-cpu/Fairy-agent/pkg/approval"
)

func TestPlatformProfileModes(t *testing.T) {
	got := platformProfileModes("low-power balanced performance quiet low-power")
	if !slices.Equal(got, []string{"power-saver", "balanced", "performance"}) {
		t.Fatalf("unexpected platform modes: %v", got)
	}
}

func TestPlatformProfileRequiresApproval(t *testing.T) {
	mode := "performance"
	req := api.ApprovalRequest{Verb: api.ApprovePlatformProfile, Mode: &mode}
	var gate *approval.Gate
	if _, ref := gate.Admit(req, nil); ref == nil || ref.Code != api.CodeApprovalOff {
		t.Fatal("allowed a profile switch without approval trust")
	}
	got, err := req.Canonical()
	if err != nil || got != "platform_profile mode=performance" {
		t.Fatalf("%q %v", got, err)
	}
	mode = "performance --other"
	if _, err := req.Canonical(); err == nil {
		t.Fatal("accepted invalid profile")
	}
}
