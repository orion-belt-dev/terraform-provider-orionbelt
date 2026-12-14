// Command orionbelt-evidence writes a compliance evidence report from a
// Terraform plan:
//
//	terraform show -json tfplan > plan.json
//	orionbelt-evidence -plan plan.json -repository acme/infra -commit "$SHA" > evidence.json
//
// It exits 0 whenever a report is written, compliant or not, so the report
// can be stored before a pipeline gates on its "compliant" field.
//
// When -gateway-reports is set together with -url and ORIONBELT_API_KEY the
// command downloads each framework's ExportReport JSON from the gateway,
// computes a SHA-256 fingerprint for each, and attaches them to the report
// under "gateway_reports".
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
	"github.com/orion-belt-dev/terraform-provider-orionbelt/internal/evidence"
)

func main() {
	planPath := flag.String("plan", "", "path to `terraform show -json` output (required)")
	repository := flag.String("repository", "", "repository the configuration came from")
	commit := flag.String("commit", "", "commit the plan was made from")
	runURL := flag.String("run-url", "", "URL of the CI run")
	url := flag.String("url", "", "gateway base URL (defaults to ORIONBELT_URL)")
	gatewayReports := flag.Bool("gateway-reports", false, "download and fingerprint gateway ExportReport for each framework")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "orionbelt-evidence: unexpected arguments:", flag.Args())
		os.Exit(2)
	}

	src := evidence.Source{Repository: *repository, Commit: *commit, RunURL: *runURL}
	if err := run(*planPath, src, *url, *gatewayReports); err != nil {
		fmt.Fprintln(os.Stderr, "orionbelt-evidence:", err)
		os.Exit(1)
	}
}

func run(planPath string, src evidence.Source, gatewayURL string, fetchGatewayReports bool) error {
	if planPath == "" {
		return fmt.Errorf("-plan is required")
	}
	planJSON, err := os.ReadFile(planPath) //nolint:gosec // the path is the operator's own input
	if err != nil {
		return err
	}
	report, err := evidence.Build(planJSON, src, time.Now())
	if err != nil {
		return err
	}

	if fetchGatewayReports {
		gwReports, err := downloadGatewayReports(gatewayURL, report.Frameworks)
		if err != nil {
			// Non-fatal: attach a warning but still write the report.
			fmt.Fprintln(os.Stderr, "orionbelt-evidence: warning: gateway reports:", err)
		} else {
			report.GatewayReports = gwReports
		}
	}

	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	return out.Encode(report)
}

// downloadGatewayReports fetches the JSON export for each framework from the
// gateway and returns a slice of GatewayReport entries with SHA-256 hashes.
func downloadGatewayReports(gatewayURL string, frameworks []string) ([]evidence.GatewayReport, error) {
	if len(frameworks) == 0 {
		return nil, nil
	}

	url := gatewayURL
	if url == "" {
		url = os.Getenv("ORIONBELT_URL")
	}
	if url == "" {
		return nil, fmt.Errorf("-url or ORIONBELT_URL is required for -gateway-reports")
	}
	apiKey := os.Getenv("ORIONBELT_API_KEY")
	if apiKey == "" {
		return nil, fmt.Errorf("ORIONBELT_API_KEY is required for -gateway-reports")
	}

	client, err := sdk.NewClient(url,
		sdk.WithAPIKey(apiKey),
		sdk.WithHTTPClient(&http.Client{Timeout: 60 * time.Second}),
	)
	if err != nil {
		return nil, fmt.Errorf("create gateway client: %w", err)
	}

	var out []evidence.GatewayReport
	for _, fw := range frameworks {
		name, ok := frameworkReportName[fw]
		if !ok {
			return nil, fmt.Errorf("no gateway report for framework %q", fw)
		}
		data, err := client.ExportReport(context.Background(), name, "json")
		if err != nil {
			return nil, fmt.Errorf("export report %q: %w", name, err)
		}
		sum := sha256.Sum256(data)
		out = append(out, evidence.GatewayReport{
			Name:   name,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	return out, nil
}

// frameworkReportName maps provider compliance frameworks to the gateway
// ExportReport names from Orion Belt 1.4.0+.
var frameworkReportName = map[string]string{
	"soc2":      "soc2-access",
	"iso27001":  "iso27001-access-review",
	"pci-dss-4": "pci-admin-activity",
}
