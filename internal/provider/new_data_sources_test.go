package provider

import (
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

// TestAccessReviewAnomalies verifies that the anomalies list and anomaly_count
// are populated from the gateway's anomaly endpoint.
func TestAccessReviewAnomalies(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("db-1")
	g.addGrant("user-x", machineID, "ssh", "deploy")

	g.addAnomaly(sdk.AccessAnomaly{
		ID:        "anom-1",
		Kind:      "off_hours",
		Signal:    "login at 03:00 UTC",
		UserID:    "user-x",
		MachineID: machineID,
		Machine:   "db-1",
		FlaggedAt: time.Now().UTC(),
	})
	g.addAnomaly(sdk.AccessAnomaly{
		ID:        "anom-2",
		Kind:      "first_time_access",
		Signal:    "new machine",
		UserID:    "user-y",
		MachineID: machineID,
		Machine:   "db-1",
		FlaggedAt: time.Now().UTC(),
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + fmt.Sprintf(`
data "orionbelt_access_review" "all" {
  machine_ids   = [%q]
  anomaly_limit = 10
}
`, machineID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_access_review.all", "anomaly_count", "2"),
				resource.TestCheckResourceAttr("data.orionbelt_access_review.all", "anomalies.#", "2"),
				resource.TestCheckResourceAttr("data.orionbelt_access_review.all", "anomalies.0.id", "anom-1"),
				resource.TestCheckResourceAttr("data.orionbelt_access_review.all", "anomalies.0.kind", "off_hours"),
				resource.TestCheckResourceAttr("data.orionbelt_access_review.all", "anomalies.1.id", "anom-2"),
			),
		}},
	})
}

// TestAccessReviewAnomalyUserFilter verifies that anomaly_user_id narrows
// the anomaly list to a single user.
func TestAccessReviewAnomalyUserFilter(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("web-1")

	g.addAnomaly(sdk.AccessAnomaly{
		ID: "a1", Kind: "off_hours", UserID: "user-a", FlaggedAt: time.Now().UTC(),
	})
	g.addAnomaly(sdk.AccessAnomaly{
		ID: "a2", Kind: "off_hours", UserID: "user-b", FlaggedAt: time.Now().UTC(),
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + fmt.Sprintf(`
data "orionbelt_access_review" "filtered" {
  machine_ids    = [%q]
  anomaly_user_id = "user-a"
}
`, machineID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_access_review.filtered", "anomaly_count", "1"),
				resource.TestCheckResourceAttr("data.orionbelt_access_review.filtered", "anomalies.0.user_id", "user-a"),
			),
		}},
	})
}

// TestAccessExplainAllowed verifies that allowed=true is set when the gateway
// says the user can reach the machine.
func TestAccessExplainAllowed(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("web-1")

	g.setAccessExplanation("web-1", "alice", sdk.AccessExplanation{
		Allowed:    true,
		Summary:    "grant permission:perm-1 covers ssh as deploy",
		UserID:     "user-alice",
		Username:   "alice",
		MachineID:  machineID,
		Machine:    "web-1",
		AccessType: "ssh",
		RemoteUser: "deploy",
		Chain: []sdk.AccessLink{
			{Relation: "permission", Ref: "permission:perm-1", Holds: true, Detail: "ssh as deploy"},
		},
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + `
data "orionbelt_access_explain" "this" {
  machine     = "web-1"
  user        = "alice"
  access_type = "ssh"
  remote_user = "deploy"
}
`,
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "allowed", "true"),
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "username", "alice"),
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "chain.#", "1"),
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "chain.0.holds", "true"),
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "chain.0.ref", "permission:perm-1"),
			),
		}},
	})
}

// TestAccessExplainDenied verifies that allowed=false is returned when the
// gateway's explanation says no.
func TestAccessExplainDenied(t *testing.T) {
	g := newFakeGateway(t)
	g.addMachine("db-1")

	g.setAccessExplanation("db-1", "bob", sdk.AccessExplanation{
		Allowed:    false,
		Summary:    "no grants for bob on db-1",
		Username:   "bob",
		AccessType: "ssh",
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + `
data "orionbelt_access_explain" "this" {
  machine     = "db-1"
  user        = "bob"
  access_type = "ssh"
}
`,
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "allowed", "false"),
				resource.TestCheckResourceAttr("data.orionbelt_access_explain.this", "chain.#", "0"),
			),
		}},
	})
}

// TestKubeReconcileInSync verifies that in_sync=true is reported when the
// gateway returns no drift.
func TestKubeReconcileInSync(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("kube-1")

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + fmt.Sprintf(`
data "orionbelt_kube_reconcile" "this" {
  machine_id = %q
}
`, machineID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.this", "in_sync", "true"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.this", "dry_run", "true"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.this", "plan.create.#", "0"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.this", "plan.update.#", "0"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.this", "plan.delete.#", "0"),
			),
		}},
	})
}

// TestKubeReconcileDrift verifies that drift bindings are exposed when the
// gateway reports missing or orphaned bindings.
func TestKubeReconcileDrift(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("kube-2")

	g.setKubeResult(machineID, sdk.KubeReconcileResult{
		MachineID: machineID,
		DryRun:    true,
		InSync:    false,
		Plan: sdk.KubePlan{
			Create: []sdk.KubeBinding{
				{
					Name:         "orion-deploy-web",
					ClusterRole:  "viewer",
					Subject:      "alice",
					User:         "alice",
					PermissionID: "perm-99",
				},
			},
			Delete: []sdk.KubeBinding{
				{
					Name:        "orion-orphan-old",
					ClusterRole: "admin",
					Subject:     "bob",
					User:        "bob",
				},
			},
		},
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + fmt.Sprintf(`
data "orionbelt_kube_reconcile" "drift" {
  machine_id = %q
}
`, machineID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.drift", "in_sync", "false"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.drift", "plan.create.#", "1"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.drift", "plan.create.0.name", "orion-deploy-web"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.drift", "plan.delete.#", "1"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.drift", "plan.delete.0.name", "orion-orphan-old"),
				resource.TestCheckResourceAttr("data.orionbelt_kube_reconcile.drift", "plan.update.#", "0"),
			),
		}},
	})
}

// TestAgentStatusConnected verifies that connected=true is set when the
// machine's ID appears in the connected agents list.
func TestAgentStatusConnected(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("agent-1")
	g.setConnectedAgents(machineID)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + fmt.Sprintf(`
data "orionbelt_agent_status" "this" {
  machine_id = %q
}
`, machineID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_agent_status.this", "connected", "true"),
			),
		}},
	})
}

// TestAgentStatusDisconnected verifies that connected=false is set when the
// machine's ID is absent from the connected agents list.
func TestAgentStatusDisconnected(t *testing.T) {
	g := newFakeGateway(t)
	machineID := g.addMachine("agent-2")
	// no connected agents

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + fmt.Sprintf(`
data "orionbelt_agent_status" "this" {
  machine_id = %q
}
`, machineID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("data.orionbelt_agent_status.this", "connected", "false"),
			),
		}},
	})
}
