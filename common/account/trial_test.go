package account

import "testing"

func TestTrialOffersAndReceiptsAreBoundToAccountAndDevice(t *testing.T) {
	for _, raw := range []string{
		`{"v":1,"account_scope":"8","device_key_thumbprint":"key","state":"used","offer":null}`,
		`{"v":1,"account_scope":"8","device_key_thumbprint":"key","state":"verification_required","offer":null}`,
		`{"v":1,"account_scope":"8","device_key_thumbprint":"key","state":"available","offer":{"days":5,"devices":1,"traffic_gb":10}}`,
	} {
		if ValidateTrialOffer([]byte(raw), "8", "key") != nil || ValidateTrialOffer([]byte(raw), "9", "key") == nil {
			t.Fatal("trial offer did not respect subject binding")
		}
	}
	for _, invalid := range []string{
		`{"v":1,"account_scope":"8","device_key_thumbprint":"key","state":"used","offer":{}}`,
		`{"v":1,"account_scope":"8","device_key_thumbprint":"key","state":"available","offer":null}`,
		`{"v":1,"account_scope":"8","device_key_thumbprint":"key","state":"available","offer":{"days":0,"devices":1,"traffic_gb":10}}`,
	} {
		if ValidateTrialOffer([]byte(invalid), "8", "key") == nil {
			t.Fatal("invalid trial response accepted")
		}
	}
	receipt := []byte(`{"v":1,"account_scope":"8","device_key_thumbprint":"key","subscription_id":"17"}`)
	if ValidateTrialReceipt(receipt, "8", "key") != nil || ValidateTrialReceipt(receipt, "8", "other-key") == nil {
		t.Fatal("trial receipt did not respect device binding")
	}
}
