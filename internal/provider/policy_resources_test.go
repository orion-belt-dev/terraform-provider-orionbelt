package provider

import (
	"errors"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestTicketPolicyLifecycle(t *testing.T) {
	g := newFakeGateway(t)
	config := func(required bool, pattern, urlTmpl string) string {
		extra := ""
		if pattern != "" {
			extra += fmt.Sprintf("\n  pattern = %q", pattern)
		}
		if urlTmpl != "" {
			extra += fmt.Sprintf("\n  url_template = %q", urlTmpl)
		}
		return providerBlock(g) + fmt.Sprintf(`
resource "orionbelt_ticket_policy" "this" {
  required = %t%s
}
`, required, extra)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				Config: config(true, `^[A-Z]+-[0-9]+$`, "https://jira.example.com/browse/{ticket}"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_ticket_policy.this", "id", "ticket-policy"),
					resource.TestCheckResourceAttr("orionbelt_ticket_policy.this", "required", "true"),
					resource.TestCheckResourceAttr("orionbelt_ticket_policy.this", "pattern", `^[A-Z]+-[0-9]+$`),
					resource.TestCheckResourceAttr("orionbelt_ticket_policy.this", "url_template", "https://jira.example.com/browse/{ticket}"),
				),
			},
			{
				Config: config(false, "", ""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_ticket_policy.this", "required", "false"),
					resource.TestCheckNoResourceAttr("orionbelt_ticket_policy.this", "pattern"),
					resource.TestCheckNoResourceAttr("orionbelt_ticket_policy.this", "url_template"),
				),
			},
			{
				ResourceName:      "orionbelt_ticket_policy.this",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})

	if g.ticketPolicy.Required || g.ticketPolicy.Pattern != "" {
		t.Fatal("destroy should have reset ticket policy to empty")
	}
}

func TestTicketPolicyValidationRejectsInvalidPattern(t *testing.T) {
	g := newFakeGateway(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + `
resource "orionbelt_ticket_policy" "this" {
  required = true
  pattern  = "["
}
`,
			ExpectError: validationRegexp("Invalid ticket policy"),
		}},
	})
}

func TestTicketPolicyURLTemplateMissingPlaceholder(t *testing.T) {
	g := newFakeGateway(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + `
resource "orionbelt_ticket_policy" "this" {
  required     = true
  url_template = "https://example.com/no-placeholder"
}
`,
			ExpectError: validationRegexp("Invalid ticket policy"),
		}},
	})
}

func TestNotificationPolicyLifecycle(t *testing.T) {
	g := newFakeGateway(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				Config: providerBlock(g) + `
resource "orionbelt_notification_policy" "this" {
  allowed_channels = ["in_app", "email"]
  mandatory_events = {
    "access_request.approved" = ["in_app"]
  }
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_notification_policy.this", "id", "notification-policy"),
					resource.TestCheckResourceAttr("orionbelt_notification_policy.this", "allowed_channels.0", "in_app"),
					resource.TestCheckResourceAttr("orionbelt_notification_policy.this", "allowed_channels.1", "email"),
				),
			},
			{
				Config: providerBlock(g) + `
resource "orionbelt_notification_policy" "this" {
  allowed_channels = ["in_app"]
}
`,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_notification_policy.this", "allowed_channels.#", "1"),
					resource.TestCheckResourceAttr("orionbelt_notification_policy.this", "allowed_channels.0", "in_app"),
				),
			},
			{
				ResourceName:      "orionbelt_notification_policy.this",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestNotificationPolicyDestroyResetsToDefault(t *testing.T) {
	g := newFakeGateway(t)
	g.notificationPolicy.AllowedChannels = []string{"email"}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{{
			Config: providerBlock(g) + `
resource "orionbelt_notification_policy" "this" {
  allowed_channels = ["email"]
}
`,
		}},
	})

	// After destroy, the policy is the default (empty AllowedChannels = all allowed).
	if len(g.notificationPolicy.AllowedChannels) != 0 {
		t.Fatalf("destroy should have reset allowed_channels, got %v", g.notificationPolicy.AllowedChannels)
	}
}

func TestNotificationTemplateLifecycle(t *testing.T) {
	g := newFakeGateway(t)
	event := "access_request.approved"

	config := func(title, body string) string {
		return providerBlock(g) + fmt.Sprintf(`
resource "orionbelt_notification_template" "approved" {
  event = %q
  title = %q
  body  = %q
}
`, event, title, body)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				Config: config("Your access was approved", "Hi {{.Name}}, your request was approved."),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("orionbelt_notification_template.approved", "id", event),
					resource.TestCheckResourceAttr("orionbelt_notification_template.approved", "event", event),
					resource.TestCheckResourceAttr("orionbelt_notification_template.approved", "title", "Your access was approved"),
				),
			},
			{
				Config: config("Access approved", "Updated body."),
				Check:  resource.TestCheckResourceAttr("orionbelt_notification_template.approved", "title", "Access approved"),
			},
			{
				ResourceName:      "orionbelt_notification_template.approved",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})

	if _, ok := g.notificationTemplates[event]; ok {
		t.Fatal("destroy should have deleted the template override")
	}
}

func TestNotificationTemplateEventChangeReplacesResource(t *testing.T) {
	g := newFakeGateway(t)
	config := func(event string) string {
		return providerBlock(g) + fmt.Sprintf(`
resource "orionbelt_notification_template" "tmpl" {
  event = %q
  title = "title"
  body  = "body"
}
`, event)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{Config: config("access_request.approved")},
			{
				Config: config("access_request.rejected"),
				Check: func(_ *terraform.State) error {
					g.mu.Lock()
					defer g.mu.Unlock()
					if _, ok := g.notificationTemplates["access_request.approved"]; ok {
						return errors.New("old event template should have been deleted on replace")
					}
					if _, ok := g.notificationTemplates["access_request.rejected"]; !ok {
						return errors.New("new event template should exist after replace")
					}
					return nil
				},
			},
		},
	})
}

// validationRegexp matches a Terraform error that contains the given text.
func validationRegexp(text string) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(text))
}
