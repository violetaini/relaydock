package handler

import (
	"math"

	"github.com/violetaini/relaydock/internal/storage"
)

func quotaGBToBytes(gb float64) int64 {
	if !(gb > 0) {
		return 0
	}
	n := math.Round(gb * userTrafficLimitBytesPerGB)
	if n >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(max(1, n))
}

// resolveTrafficLimitBytes retains the old call shape while aggregate traffic
// is retired. Fixed nodes, managed servers, and forwarding grants each enforce
// their own resource quota.
func resolveTrafficLimitBytes(user *storage.User, pkg *storage.Package) int64 {
	_, _ = user, pkg
	return 0
}

// trafficLimitExceeded centralizes the boundary rule used by list views and enforcement.
// Zero and negative limits mean unlimited; reaching a positive cap is over limit.
func trafficLimitExceeded(usedBytes, limitBytes int64) bool {
	return limitBytes > 0 && usedBytes >= limitBytes
}
