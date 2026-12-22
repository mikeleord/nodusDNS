package filter

import (
	"encoding/json"
	"sort"
	"strings"
)

// Services blockable from the AdGuard registry (HostlistsRegistry, GPLv3).
const ServicesURL = "https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/main/assets/services.json"

type Service struct {
	Icon    string // SVG of the icon (from the AdGuard registry)
	ID      string
	Name    string
	Group   string
	Domains []string
}

var GroupNames = map[string]string{
	"social_network": "Social",
	"streaming":      "Video and streaming",
	"gaming":         "Games",
	"ai":             "Artificial intelligence",
	"messenger":      "Messaging",
	"shopping":       "Shopping",
	"gambling":       "Gambling",
	"dating":         "Dating",
	"hosting":        "Hosting",
	"privacy":        "Privacy and VPN",
	"software":       "Software",
	"cdn":            "CDN",
}

// GroupOrder: order of the groups in the page (first the ones useful to parents).
var GroupOrder = []string{"social_network", "streaming", "gaming", "messenger", "ai",
	"gambling", "dating", "shopping", "privacy", "hosting", "software", "cdn"}

func ParseServices(b []byte) ([]Service, error) {
	var raw struct {
		Blocked []struct {
			ID    string   `json:"id"`
			Name  string   `json:"name"`
			Group string   `json:"group"`
			Rules []string `json:"rules"`
			Icon  string   `json:"icon_svg"`
		} `json:"blocked_services"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]Service, 0, len(raw.Blocked))
	for _, x := range raw.Blocked {
		s := Service{ID: x.ID, Name: x.Name, Group: x.Group, Icon: x.Icon}
		for _, r := range x.Rules {
			// only simple ||domain^ rules (they are almost all)
			if !strings.HasPrefix(r, "||") || !strings.HasSuffix(r, "^") {
				continue
			}
			if d, ok := NormDomain(strings.TrimSuffix(strings.TrimPrefix(r, "||"), "^")); ok {
				s.Domains = append(s.Domains, d)
			}
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}
