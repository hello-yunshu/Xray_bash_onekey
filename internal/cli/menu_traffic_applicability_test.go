package cli

import "testing"

// trafficSampleAction mirrors the menu route that reads live traffic counters.
func trafficSampleAction() menuChoice {
	return menuChoice{key: "menu.action.statsSample", cmd: "stats --watch --samples 3", mode: "traffic-sample"}
}

// A managed proxy node reads its counters from the local Xray runtime, so the
// route is applicable as soon as the inbound snapshot is known.
func TestTrafficSampleApplicableOnProxyNode(t *testing.T) {
	data := emptyMenuDailyData()
	data.Installation = menuDataValue[bool]{State: menuDataKnown, Value: true}
	data.Role = menuDataValue[string]{State: menuDataKnown, Value: "proxy"}
	data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{Index: 0, Protocol: "vless"}}}

	if got := menuActionState(data, trafficSampleAction()); got != menuDataKnown {
		t.Fatalf("proxy traffic-sample state = %q, want known", got)
	}
	if !menuActionApplicable(data, trafficSampleAction()) {
		t.Fatal("proxy traffic-sample must be available")
	}
}

// A relay has no local Xray runtime: counting stats there would report zeros as
// if they were measured traffic, so the route must stay not-applicable.
func TestTrafficSampleNotApplicableOnRelay(t *testing.T) {
	data := emptyMenuDailyData()
	data.Installation = menuDataValue[bool]{State: menuDataKnown, Value: true}
	data.Role = menuDataValue[string]{State: menuDataKnown, Value: "relay"}
	data.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataNotApplicable, ReasonCode: "relay-has-no-local-xray"}

	if got := menuActionState(data, trafficSampleAction()); got != menuDataNotApplicable {
		t.Fatalf("relay traffic-sample state = %q, want not-applicable", got)
	}
	if menuActionApplicable(data, trafficSampleAction()) {
		t.Fatal("relay traffic-sample must be refused")
	}
}

// Without an installation there is nothing to sample, and an unread role must
// not be guessed into applicability.
func TestTrafficSampleRequiresKnownInstallationAndRole(t *testing.T) {
	notInstalled := emptyMenuDailyData()
	notInstalled.Installation = menuDataValue[bool]{State: menuDataNotInstalled}
	notInstalled.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataNotApplicable}
	if got := menuActionState(notInstalled, trafficSampleAction()); got != menuDataNotInstalled {
		t.Fatalf("not-installed traffic-sample state = %q, want not-installed", got)
	}

	unknownRole := emptyMenuDailyData()
	unknownRole.Installation = menuDataValue[bool]{State: menuDataKnown, Value: true}
	unknownRole.Role = menuDataValue[string]{State: menuDataUnknown, ReasonCode: "role-unavailable"}
	unknownRole.Inbounds = menuDataValue[[]menuDailyInbound]{State: menuDataKnown, Value: []menuDailyInbound{{Index: 0, Protocol: "vless"}}}
	if menuActionApplicable(unknownRole, trafficSampleAction()) {
		t.Fatal("traffic-sample must not be offered while the role is unknown")
	}
}
