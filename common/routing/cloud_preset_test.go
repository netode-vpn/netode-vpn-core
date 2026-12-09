package routing

import "testing"

func TestCloudPresetRejectsUnsafeOrAmbiguousEntries(t *testing.T) {
	for _, raw := range []string{
		`{"v":1,"rules":null}`,
		`{"v":1,"rules":[{"kind":"suffix","value":"ru"}]}`,
		`{"v":1,"rules":[{"kind":"suffix","value":"Example.com"}]}`,
		`{"v":1,"rules":[{"kind":"suffix","value":"*.example.com"}]}`,
		`{"v":1,"rules":[{"kind":"ip","value":"0.0.0.0/0"}]}`,
		`{"v":1,"rules":[{"kind":"domain","value":"example.com","outbound":"direct"}]}`,
		`{"v":1,"rules":[{"kind":"domain","value":"example.com"},{"kind":"domain","value":"example.com"}]}`,
	} {
		if _, err := DecodeCloudPreset([]byte(raw)); err == nil {
			t.Errorf("accepted invalid preset: %s", raw)
		}
	}
	before, err := DecodeCloudPreset([]byte(`{"v":1,"rules":[{"kind":"domain","value":"site.example"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	after, err := DecodeCloudPreset([]byte(`{"v":1,"rules":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	diff := DiffCloudPresets(before, after)
	if len(diff.Added) != 0 || len(diff.Removed) != 1 || diff.Removed[0].Value != "site.example" {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}
