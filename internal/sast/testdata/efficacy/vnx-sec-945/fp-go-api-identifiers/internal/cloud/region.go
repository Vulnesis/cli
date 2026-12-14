package cloud

// APIVersionPrefix is the path prefix of every versioned route.
const APIVersionPrefix = "/v2"

// APIRegionOrDefault returns the configured API region, else the default.
func APIRegionOrDefault(region string) string {
	if region == "" {
		return APIDefaultRegion
	}
	return region
}

const APIDefaultRegion = "us-east-1"
