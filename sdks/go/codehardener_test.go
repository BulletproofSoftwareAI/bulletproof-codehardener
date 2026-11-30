package codehardener

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// scanDetailPayload is the `data` object of GET /api/v1/scans/:id in the shape
// the API actually serves it: `findingsCount` a severity MAP, `findingsSummary`
// an ARRAY of open findings. Both shapes are pinned by
// backend/src/api/openapi-contract.test.ts and documented in
// backend/openapi.yaml.
const scanDetailPayload = `{
  "id": "0b4d1f9c-6f1a-4a0e-9a4e-2f0a5c7d1e33",
  "projectId": "6b9f6a2e-2f52-4d1a-9d55-1f6a1c2b3d44",
  "status": "completed",
  "profile": "standard",
  "score": 780,
  "riskLevel": "good",
  "findingsCount": { "critical": 0, "high": 2, "medium": 5, "low": 12, "info": 3 },
  "findingsSummary": [
    { "id": "f1", "severity": "high", "title": "SQL injection", "scanner": "semgrep", "status": "open" },
    { "id": "f2", "severity": "medium", "title": "Weak hash", "scanner": "bandit", "status": "open" }
  ],
  "startedAt": "2026-08-17T10:00:00.000Z",
  "completedAt": "2026-08-17T10:04:00.000Z",
  "createdAt": "2026-08-17T09:59:00.000Z"
}`

// TestScanUnmarshalsTheShapeTheAPIServes is the regression this SDK most needed.
//
// `Scan.FindingsCount` was declared `int` against a JSON object and
// `Scan.FindingsSummary` was declared as the FindingSeverity struct against a
// JSON array. In Go each of those is a hard *unmarshal error*, not a silent
// zero, so this decode — and therefore every GetScan call against a completed
// scan — failed outright.
func TestScanUnmarshalsTheShapeTheAPIServes(t *testing.T) {
	var scan Scan
	if err := json.Unmarshal([]byte(scanDetailPayload), &scan); err != nil {
		t.Fatalf("unmarshal scan detail: %v", err)
	}

	if scan.FindingsCount.High != 2 || scan.FindingsCount.Low != 12 {
		t.Errorf("findingsCount not decoded as the severity map: %+v", scan.FindingsCount)
	}
	if got, want := scan.FindingsCount.Total(), 22; got != want {
		t.Errorf("Total() = %d, want %d", got, want)
	}
	if len(scan.FindingsSummary) != 2 {
		t.Fatalf("findingsSummary decoded %d entries, want 2", len(scan.FindingsSummary))
	}
	if scan.FindingsSummary[0].Title != "SQL injection" {
		t.Errorf("findingsSummary[0].Title = %q", scan.FindingsSummary[0].Title)
	}
	if scan.RiskLevel == nil || *scan.RiskLevel != "good" {
		t.Errorf("riskLevel not decoded")
	}
}

// TestFindingsSummaryIsNullWhenEmpty pins the documented null-not-empty-array
// behaviour: "OPEN findings only, and `null` — not `[]` — when the scan produced
// none" (openapi.yaml). A nil slice is the correct landing place.
func TestFindingsSummaryIsNullWhenEmpty(t *testing.T) {
	var scan Scan
	body := `{"id":"x","projectId":"y","status":"completed","profile":"quick",
	          "findingsCount":{"critical":0,"high":0,"medium":0,"low":0,"info":0},
	          "findingsSummary":null,"createdAt":"2026-08-17T09:59:00.000Z"}`
	if err := json.Unmarshal([]byte(body), &scan); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if scan.FindingsSummary != nil {
		t.Errorf("expected nil slice for a null findingsSummary, got %+v", scan.FindingsSummary)
	}
	if scan.FindingsCount.Total() != 0 {
		t.Errorf("Total() = %d, want 0", scan.FindingsCount.Total())
	}
}

// TestOldDeclarationsWouldHaveFailed documents WHY this file exists, by decoding
// the same payload into the shapes the SDK used to declare. If either of these
// ever stops erroring, the API shape changed and the fix above needs revisiting.
func TestOldDeclarationsWouldHaveFailed(t *testing.T) {
	t.Run("findingsCount as int", func(t *testing.T) {
		var broken struct {
			FindingsCount int `json:"findingsCount"`
		}
		err := json.Unmarshal([]byte(scanDetailPayload), &broken)
		if err == nil {
			t.Fatal("expected an unmarshal error decoding the severity map into an int")
		}
		if !strings.Contains(err.Error(), "cannot unmarshal object") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("findingsSummary as a struct", func(t *testing.T) {
		var broken struct {
			FindingsSummary FindingSeverity `json:"findingsSummary"`
		}
		err := json.Unmarshal([]byte(scanDetailPayload), &broken)
		if err == nil {
			t.Fatal("expected an unmarshal error decoding the finding array into a struct")
		}
		if !strings.Contains(err.Error(), "cannot unmarshal array") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// TestVersionMatchesRelease ties Version (and so the User-Agent) to the repo
// release version in backend/package.json: the SDK sent
// codehardener-go/0.1.0 while every manifest said 0.2.0.
func TestVersionMatchesRelease(t *testing.T) {
	raw, err := os.ReadFile("../../backend/package.json")
	if err != nil {
		t.Fatalf("read backend/package.json: %v", err)
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatalf("parse backend/package.json: %v", err)
	}
	if Version != pkg.Version {
		t.Fatalf("Version = %q, release (backend/package.json) = %q", Version, pkg.Version)
	}
	if userAgent != "codehardener-go/"+pkg.Version {
		t.Fatalf("userAgent = %q", userAgent)
	}
}
