package booster

import (
	"fmt"
	"strings"

	"github.com/lagofast/lagofast-vpn/pkg/procscope"
)

// CaptureMode selects which processes' traffic is routed through the tunnel.
type CaptureMode string

const (
	// CaptureGame routes only processes matching the game matcher (moved into a cgroup).
	CaptureGame CaptureMode = "game"
	// CaptureAll routes every process sending to the game's route table.
	CaptureAll CaptureMode = "all"
)

// ParseCaptureMode accepts "game"/"all" (case-insensitive); empty means CaptureGame.
func ParseCaptureMode(raw string) (CaptureMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "game", "process", "app":
		return CaptureGame, nil
	case "all", "system", "global":
		return CaptureAll, nil
	}
	return "", fmt.Errorf("booster: unknown capture mode %q (want game or all)", raw)
}

// DefaultGameProcessNames returns known executable names for supported PC games
// when the backend does not expose Windows executable metadata.
func DefaultGameProcessNames(gameID int) []string {
	switch gameID {
	case 54758: // Where Winds Meet
		return []string{"wwm.exe"}
	default:
		return nil
	}
}

// ResolveCaptureMatcher combines built-in presets for gameID with caller-supplied
// executable names and paths.
func ResolveCaptureMatcher(gameID int, extraNames, paths []string) *procscope.Matcher {
	defaults := DefaultGameProcessNames(gameID)
	names := make([]string, 0, len(defaults)+len(extraNames))
	names = append(names, defaults...)
	names = append(names, extraNames...)
	return procscope.NewMatcher(names, paths)
}
