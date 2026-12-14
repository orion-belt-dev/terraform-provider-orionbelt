package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

// pluginConfig builds a minimal Terraform config block for the plugin resource.
func pluginConfig(g *fakeGateway, name string, enabled bool, extraAttrs string) string {
	enabledStr := "true"
	if !enabled {
		enabledStr = "false"
	}
	return providerBlock(g) + `
resource "orionbelt_plugin" "p" {
  name    = "` + name + `"
  enabled = ` + enabledStr + `
  ` + extraAttrs + `
}
`
}

func TestPluginLifecycle(t *testing.T) {
	g := newFakeGateway(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				// Create: plugin created and enabled with non-secret config.
				Config: pluginConfig(g, "slack", true, `config = { webhook_url = "https://hooks.slack.com/T1" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "name", "slack"),
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "enabled", "true"),
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "config.webhook_url", "https://hooks.slack.com/T1"),
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "id", "slack"),
				),
			},
			{
				// Update: change the config value.
				Config: pluginConfig(g, "slack", true, `config = { webhook_url = "https://hooks.slack.com/T2" }`),
				Check:  resource.TestCheckResourceAttr("orionbelt_plugin.p", "config.webhook_url", "https://hooks.slack.com/T2"),
			},
			{
				// Disable the plugin.
				Config: pluginConfig(g, "slack", false, `config = { webhook_url = "https://hooks.slack.com/T2" }`),
				Check:  resource.TestCheckResourceAttr("orionbelt_plugin.p", "enabled", "false"),
			},
		},
	})
}

func TestPluginWithSecretConfig(t *testing.T) {
	g := newFakeGateway(t)
	// Pre-seed with a schema that marks "api_key" as secret.
	g.addPlugin("pagerduty", false, nil, []sdk.PluginConfigField{
		{Key: "routing_key", Label: "Routing Key", Type: "string", Secret: true},
		{Key: "severity", Label: "Severity", Type: "string"},
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				// Secret via config_wo; non-secret severity via config.
				Config: pluginConfig(g, "pagerduty", true,
					`config    = { severity = "critical" }
  config_wo = { routing_key = "s3cr3t" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "name", "pagerduty"),
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "enabled", "true"),
					resource.TestCheckResourceAttr("orionbelt_plugin.p", "config.severity", "critical"),
					// routing_key was sent but must NOT appear in state (schema marks it secret).
					resource.TestCheckNoResourceAttr("orionbelt_plugin.p", "config.routing_key"),
				),
			},
		},
	})
}

func TestPluginImportByName(t *testing.T) {
	g := newFakeGateway(t)
	g.addPlugin("opsgenie", true, map[string]interface{}{"region": "us"}, nil)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				Config: pluginConfig(g, "opsgenie", true, `config = { region = "us" }`),
				Check:  resource.TestCheckResourceAttr("orionbelt_plugin.p", "enabled", "true"),
			},
			{
				ResourceName:      "orionbelt_plugin.p",
				ImportState:       true,
				ImportStateVerify: false, // config_wo cannot be verified (WriteOnly)
			},
		},
	})
}

func TestPluginDestroyDisables(t *testing.T) {
	g := newFakeGateway(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				Config: pluginConfig(g, "teams", true, ""),
				Check:  resource.TestCheckResourceAttr("orionbelt_plugin.p", "enabled", "true"),
			},
			{
				// Destroying replaces with empty config — verify disabled entry in delete log.
				Config: providerBlock(g),
				Check: func(*terraform.State) error {
					for _, d := range g.deleteLog() {
						if d == "disable plugin teams" {
							return nil
						}
					}
					return fmt.Errorf("expected 'disable plugin teams' in delete log, got %v", g.deleteLog())
				},
			},
		},
	})
}
