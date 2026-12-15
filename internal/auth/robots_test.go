package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeRobot(t *testing.T) {
	sp, err := NormalizeRobot(RobotSpec{Name: "  ci  ", Description: " ops "})
	if err != nil || sp.Name != "ci" || sp.Description != "ops" || sp.Role != RoleViewer {
		t.Fatalf("defaults: %+v %v", sp, err)
	}
	if _, err := NormalizeRobot(RobotSpec{Name: "iac", Role: RoleAdmin}); !errors.Is(err, ErrAdminNotConfirmed) {
		t.Errorf("admin without confirmation: %v", err)
	}
	if sp, err := NormalizeRobot(RobotSpec{Name: "iac", Role: RoleAdmin, ConfirmAdmin: true}); err != nil || sp.Role != RoleAdmin {
		t.Errorf("confirmed admin: %+v %v", sp, err)
	}
	if _, err := NormalizeRobot(RobotSpec{Name: "r", Role: RoleReviewer}); err != nil {
		t.Errorf("reviewer: %v", err)
	}
	for name, sp := range map[string]RobotSpec{
		"empty":        {Name: " "},
		"long":         {Name: strings.Repeat("x", 101)},
		"control":      {Name: "a\nb"},
		"role":         {Name: "a", Role: "root"},
		"desc long":    {Name: "a", Description: strings.Repeat("x", 501)},
		"desc control": {Name: "a", Description: "a\x00b"},
	} {
		if _, err := NormalizeRobot(sp); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRobotTokenDays(t *testing.T) {
	for in, want := range map[int]int{0: 90, 1: 1, 90: 90, 365: 365} {
		if got, err := RobotTokenDays(in); err != nil || got != want {
			t.Errorf("RobotTokenDays(%d) = %d %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []int{-1, 366, 3650} {
		if _, err := RobotTokenDays(in); err == nil {
			t.Errorf("RobotTokenDays(%d) accepted", in)
		}
	}
}
