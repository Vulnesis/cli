package uplink

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// The kinds of bill of materials a sensor sends.
const (
	BomSoftware = "sbom"
	BomHardware = "hbom"
)

// BomReport is a host's whole software or hardware list.
type BomReport struct {
	SensorKey string `json:"sensorKey"`
	Kind      string `json:"kind"`
	// Day is the host's own date: the site keeps one version for each.
	Day string `json:"day"`
	// Complete is false when some of the host could not be read. The site then
	// takes nothing as removed.
	Complete bool            `json:"complete"`
	Warnings []string        `json:"warnings,omitempty"`
	Document json.RawMessage `json:"document"`
}

// BomResult is the site's answer to a report.
type BomResult struct {
	Version    int    `json:"version"`
	Day        string `json:"day"`
	Changed    bool   `json:"changed"`
	Baseline   bool   `json:"baseline"`
	Stored     bool   `json:"stored"`
	SharedWith string `json:"sharedWith"`
	Reason     string `json:"reason"`
	Alerts     int    `json:"alerts"`
}

// PostBom sends a bill of materials. A site that does not store them answers 404.
func (c *Client) PostBom(ctx context.Context, r BomReport) (BomResult, error) {
	var out BomResult
	raw, err := json.Marshal(r)
	if err != nil {
		return out, err
	}
	err = c.do(ctx, http.MethodPost, "/v1/runtime/bom", raw, &out)

	return out, err
}

// maxStoredBom is above the largest document the site stores.
const maxStoredBom = 40 << 20

// CurrentBom is the document the site has for this sensor, nil when it has none,
// and when the first list of this host arrived.
func (c *Client) CurrentBom(ctx context.Context, sensorKey, kind string) (doc []byte, first time.Time, err error) {
	var out struct {
		Document json.RawMessage `json:"document"`
		FirstAt  int64           `json:"firstAt"`
	}
	q := url.Values{"sensorKey": {sensorKey}, "kind": {kind}}
	if err := c.doLimit(ctx, http.MethodGet, "/v1/runtime/bom/current?"+q.Encode(), nil, &out, maxStoredBom); err != nil {
		return nil, time.Time{}, err
	}
	if out.FirstAt > 0 {
		first = time.UnixMilli(out.FirstAt)
	}

	return out.Document, first, nil
}

// FirmwareStatus is what the site knows about one firmware of this host.
type FirmwareStatus struct {
	Ref       string `json:"ref"`
	Name      string `json:"name"`
	Vendor    string `json:"vendor"`
	Installed string `json:"installed"`
	// Known is false when the newest version is not known, which is not the same
	// as up to date.
	Known   bool   `json:"known"`
	Newest  string `json:"newest"`
	Newer   bool   `json:"newer"`
	Urgency string `json:"urgency"`
}

// FirmwareFeed compares the firmware in the sensor's stored hardware list with
// the vendors' newest stable releases.
func (c *Client) FirmwareFeed(ctx context.Context, sensorKey string) ([]FirmwareStatus, error) {
	var out struct {
		Firmware []FirmwareStatus `json:"firmware"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/runtime/feeds/firmware?"+url.Values{"sensorKey": {sensorKey}}.Encode(), nil, &out)

	return out.Firmware, err
}
