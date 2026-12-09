package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
)

type ServerSelection struct {
	ScopeKey      string   `json:"scope_key"`
	Mode          string   `json:"mode"`
	HostID        string   `json:"host_id"`
	Country       string   `json:"country"`
	Favorites     []string `json:"favorites"`
	FavoritesOnly bool     `json:"favorites_only"`
}
type CatalogHost struct {
	profile.Host
	EndpointIDs []string `json:"endpoint_ids"`
}

func scopeKey(scope envelope.Scope) string {
	raw, _ := json.Marshal(scope)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func catalog(b profile.Bundle) []CatalogHost {
	result := []CatalogHost{}
	index := map[string]int{}
	for _, e := range b.Endpoints {
		h := e.HostInfo()
		i, ok := index[h.ID]
		if !ok {
			i = len(result)
			index[h.ID] = i
			result = append(result, CatalogHost{h, []string{}})
		}
		result[i].EndpointIDs = append(result[i].EndpointIDs, e.ID)
	}
	return result
}
func selection(s State, scope envelope.Scope) ServerSelection {
	key := scopeKey(scope)
	for _, p := range s.Selections {
		if p.ScopeKey == key {
			return p
		}
	}
	return ServerSelection{ScopeKey: key, Mode: "auto", Favorites: []string{}}
}

func inheritGuestSelection(s *State, guest, account envelope.Scope, bundle profile.Bundle) {
	id, selected := profile.VariantSubscription(account.ProfileVariant)
	if !selected || guest.ProfileVariant != "singbox-guest-"+id+"-v1" ||
		guest.AccountScope != account.AccountScope || guest.DeviceKeyThumbprint != account.DeviceKeyThumbprint {
		return
	}
	prefs := selection(*s, guest)
	hosts, countries := map[string]bool{}, map[string]bool{}
	for _, host := range catalog(bundle) {
		hosts[host.ID], countries[host.Country] = true, true
	}
	favorites := []string{}
	for _, id := range prefs.Favorites {
		if hosts[id] {
			favorites = append(favorites, id)
		}
	}
	prefs.Favorites = favorites
	if !hosts[prefs.HostID] {
		prefs.HostID = ""
		if prefs.Mode == "fixed" {
			prefs.Mode = "auto"
		}
	}
	if !countries[prefs.Country] {
		prefs.Country = ""
	}
	if len(favorites) == 0 {
		prefs.FavoritesOnly = false
	}
	prefs.ScopeKey = scopeKey(account)
	for i, previous := range s.Selections {
		if previous.ScopeKey == prefs.ScopeKey {
			s.Selections[i] = prefs
			return
		}
	}
	if len(s.Selections) >= 8 {
		s.Selections = s.Selections[1:]
	}
	s.Selections = append(s.Selections, prefs)
}
func validSelection(p ServerSelection) bool {
	if p.Mode != "auto" && p.Mode != "fixed" && p.Mode != "last" || p.HostID != "" && !profile.ValidID(p.HostID) || p.Mode == "fixed" && p.HostID == "" || len(p.Favorites) > 32 || p.Favorites == nil {
		return false
	}
	if p.Country != "" && (len(p.Country) != 2 || p.Country[0] < 'A' || p.Country[0] > 'Z' || p.Country[1] < 'A' || p.Country[1] > 'Z') {
		return false
	}
	seen := map[string]bool{}
	for _, id := range p.Favorites {
		if !profile.ValidID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// Revalidates the paid cache; never falls back to expired credentials or direct probing.
func PrepareServerProbe(raw []byte, pin trust.Root, scope envelope.Scope, sample Sample, ids []string) ([]profile.Endpoint, fetch.Manifest, error) {
	s, roots, e := read(raw, pin)
	if e != nil {
		return nil, fetch.Manifest{}, e
	}
	n, e := now(s.Clock, sample)
	if e != nil {
		return nil, fetch.Manifest{}, e
	}
	b, e := cached(s, roots, scope, n)
	if e != nil {
		return nil, fetch.Manifest{}, e
	}
	m, e := bootstrapAt(s, roots, n, true)
	if e != nil {
		return nil, m, e
	}
	if len(ids) < 1 || len(ids) > 10 {
		return nil, m, ErrRequest
	}
	seen := map[string]bool{}
	nodes := []profile.Endpoint{}
	for _, id := range ids {
		if seen[id] {
			return nil, m, ErrRequest
		}
		seen[id] = true
		found := false
		for _, node := range b.Endpoints {
			if node.ID == id {
				nodes = append(nodes, node)
				found = true
				break
			}
		}
		if !found {
			return nil, m, ErrRequest
		}
	}
	return nodes, m, nil
}
