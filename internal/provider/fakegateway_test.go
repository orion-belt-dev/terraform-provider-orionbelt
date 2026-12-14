package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

const fakeAPIKey = "test-key"

// fakeGateway is an in-memory stand-in for the Orion Belt API, covering the
// endpoints the provider calls. It is not a full model of the server: it
// checks the API key, stores what it is sent, and records deletes.
type fakeGateway struct {
	t      *testing.T
	server *httptest.Server

	mu                    sync.Mutex
	nextID                int
	users                 map[string]*sdk.User
	machines              map[string]*sdk.Machine
	permissions           map[string]*sdk.Permission
	riskPolicy            sdk.RiskPolicy
	plugins               map[string]*sdk.PluginInfo
	ticketPolicy          sdk.TicketPolicy
	notificationPolicy    sdk.NotificationPolicy
	notificationTemplates map[string]*sdk.NotificationTemplate // event -> override
	hostCA                string
	deletes               []string
	failLists             bool // list endpoints answer 500

	anomalies          []sdk.AccessAnomaly
	connectedAgents    []string
	kubeResults        map[string]*sdk.KubeReconcileResult // machine_id -> result
	accessExplanations map[string]*sdk.AccessExplanation   // machine+user key -> explanation

	apiKeys      map[string]*sdk.APIKey
	agentOutputs map[string]string // machine_id -> last command output
}

func newFakeGateway(t *testing.T) *fakeGateway {
	g := &fakeGateway{
		t:                     t,
		users:                 map[string]*sdk.User{},
		machines:              map[string]*sdk.Machine{},
		permissions:           map[string]*sdk.Permission{},
		plugins:               map[string]*sdk.PluginInfo{},
		notificationTemplates: map[string]*sdk.NotificationTemplate{},
		kubeResults:           map[string]*sdk.KubeReconcileResult{},
		accessExplanations:    map[string]*sdk.AccessExplanation{},
		apiKeys:               map[string]*sdk.APIKey{},
		agentOutputs:          map[string]string{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/gateway-info", g.gatewayInfo)
	mux.HandleFunc("GET /api/v1/ssh-cert/ca", g.authed(g.trustedCA))

	mux.HandleFunc("GET /api/v1/users", g.authed(g.listUsers))
	mux.HandleFunc("GET /api/v1/users/{id}", g.authed(g.getUser))
	mux.HandleFunc("POST /api/v1/admin/users", g.authed(g.createUser))
	mux.HandleFunc("PUT /api/v1/admin/users/{id}", g.authed(g.updateUser))
	mux.HandleFunc("DELETE /api/v1/admin/users/{id}", g.authed(g.deleteUser))

	mux.HandleFunc("POST /api/v1/public/register/agent", g.authed(g.registerAgent))
	mux.HandleFunc("GET /api/v1/machines", g.authed(g.listMachines))
	mux.HandleFunc("GET /api/v1/machines/{id}", g.authed(g.getMachine))
	mux.HandleFunc("PUT /api/v1/admin/machines/{id}", g.authed(g.updateMachine))
	mux.HandleFunc("DELETE /api/v1/admin/machines/{id}", g.authed(g.deleteMachine))

	mux.HandleFunc("GET /api/v1/permissions/machine/{id}", g.authed(g.machinePermissions))
	mux.HandleFunc("POST /api/v1/admin/permissions", g.authed(g.grantPermission))
	mux.HandleFunc("POST /api/v1/admin/permissions/bulk", g.authed(g.bulkGrant))
	mux.HandleFunc("POST /api/v1/admin/permissions/bulk-revoke", g.authed(g.bulkRevoke))
	mux.HandleFunc("PATCH /api/v1/admin/permissions/{id}", g.authed(g.updatePermission))
	mux.HandleFunc("DELETE /api/v1/admin/permissions/{id}", g.authed(g.revokePermission))
	mux.HandleFunc("GET /api/v1/admin/permissions/effective", g.authed(g.effective))

	mux.HandleFunc("GET /api/v1/admin/risk-policy", g.authed(g.getRiskPolicy))
	mux.HandleFunc("PUT /api/v1/admin/risk-policy", g.authed(g.putRiskPolicy))

	mux.HandleFunc("GET /api/v1/admin/plugins", g.authed(g.listPlugins))
	mux.HandleFunc("PUT /api/v1/admin/plugins/{name}/config", g.authed(g.updatePluginConfig))
	mux.HandleFunc("POST /api/v1/admin/plugins/{name}/enable", g.authed(g.enablePlugin))
	mux.HandleFunc("POST /api/v1/admin/plugins/{name}/disable", g.authed(g.disablePlugin))

	mux.HandleFunc("GET /api/v1/ticket-policy", g.authed(g.getTicketPolicy))
	mux.HandleFunc("PUT /api/v1/admin/ticket-policy", g.authed(g.putTicketPolicy))

	mux.HandleFunc("GET /api/v1/admin/notifications/policy", g.authed(g.getNotificationPolicy))
	mux.HandleFunc("PUT /api/v1/admin/notifications/policy", g.authed(g.putNotificationPolicy))

	mux.HandleFunc("GET /api/v1/admin/notifications/templates", g.authed(g.listNotificationTemplates))
	mux.HandleFunc("PUT /api/v1/admin/notifications/templates/{event}", g.authed(g.putNotificationTemplate))
	mux.HandleFunc("DELETE /api/v1/admin/notifications/templates/{event}", g.authed(g.deleteNotificationTemplate))

	mux.HandleFunc("GET /api/v1/anomalies", g.authed(g.listAnomalies))
	mux.HandleFunc("GET /api/v1/access/explain", g.authed(g.explainAccess))
	mux.HandleFunc("GET /api/v1/admin/machines/{id}/kubernetes/reconcile", g.authed(g.kubeReconcile))
	mux.HandleFunc("GET /api/v1/admin/agents/connected", g.authed(g.listConnectedAgents))
	mux.HandleFunc("POST /api/v1/admin/agents/{id}/command", g.authed(g.agentCommand))

	mux.HandleFunc("GET /api/v1/admin/permissions", g.authed(g.listAllPermissions))

	mux.HandleFunc("POST /api/v1/api-keys", g.authed(g.createAPIKey))
	mux.HandleFunc("GET /api/v1/api-keys", g.authed(g.listAPIKeys))
	mux.HandleFunc("POST /api/v1/api-keys/{id}/revoke", g.authed(g.revokeAPIKey))
	mux.HandleFunc("DELETE /api/v1/api-keys/{id}", g.authed(g.deleteAPIKey))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("fake gateway: unexpected %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	})

	g.server = httptest.NewServer(mux)
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeGateway) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != fakeAPIKey {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		h(w, r)
	}
}

func (g *fakeGateway) id(prefix string) string {
	g.nextID++
	return fmt.Sprintf("%s-%d", prefix, g.nextID)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func notFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return false
	}
	return true
}

func (g *fakeGateway) gatewayInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, sdk.GatewayInfo{PublicURL: g.server.URL, SSHHost: "gw.internal", SSHPort: 2222, PublicSSHHost: "gw.example.com", PublicSSHPort: 2222})
}

func (g *fakeGateway) trustedCA(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, sdk.TrustedCA{Enabled: g.hostCA != "", HostCA: g.hostCA})
}

func (g *fakeGateway) listUsers(w http.ResponseWriter, _ *http.Request) {
	if g.failLists {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database unavailable"})
		return
	}
	out := []sdk.User{}
	for _, u := range g.users {
		out = append(out, *u)
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *fakeGateway) getUser(w http.ResponseWriter, r *http.Request) {
	u, ok := g.users[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (g *fakeGateway) createUser(w http.ResponseWriter, r *http.Request) {
	var req sdk.CreateUserRequest
	if !decode(w, r, &req) {
		return
	}
	u := &sdk.User{ID: g.id("user"), Username: req.Username, Email: req.Email, PublicKey: req.PublicKey, Role: req.Role, IsAdmin: req.IsAdmin}
	g.users[u.ID] = u
	writeJSON(w, http.StatusCreated, u)
}

func (g *fakeGateway) updateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := g.users[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	var req sdk.UpdateUserRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Email != nil {
		u.Email = *req.Email
	}
	if req.Role != nil {
		u.Role = *req.Role
	}
	if req.IsAdmin != nil {
		u.IsAdmin = *req.IsAdmin
	}
	if req.PublicKey != nil {
		u.PublicKey = *req.PublicKey
	}
	writeJSON(w, http.StatusOK, u)
}

func (g *fakeGateway) deleteUser(w http.ResponseWriter, r *http.Request) {
	delete(g.users, r.PathValue("id"))
	g.deletes = append(g.deletes, "user "+r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]string{"message": "deleted"})
}

func (g *fakeGateway) registerAgent(w http.ResponseWriter, r *http.Request) {
	var req sdk.RegisterAgentRequest
	if !decode(w, r, &req) {
		return
	}
	for _, m := range g.machines {
		if m.Name == req.Name {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "agent already registered"})
			return
		}
	}
	m := &sdk.Machine{ID: g.id("machine"), Name: req.Name, Hostname: req.Hostname, Port: req.Port, Tags: req.Tags, IsActive: true}
	resp := sdk.RegisterAgentResponse{}
	if g.hostCA == "" {
		for _, u := range g.users {
			if u.Username == req.Name {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to register agent"})
				return
			}
		}
		agentUser := &sdk.User{ID: g.id("user"), Username: req.Name, Email: req.Name + "@agent.orion-belt", PublicKey: req.PublicKey}
		g.users[agentUser.ID] = agentUser
		m.AgentID = agentUser.ID
		resp.UserID = agentUser.ID
	}
	g.machines[m.ID] = m
	resp.MachineID = m.ID
	if g.hostCA != "" {
		resp.HostCertificate = "ssh-ed25519-cert-v01@openssh.com AAAAcert " + m.ID
		resp.HostCAPublicKey = g.hostCA
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (g *fakeGateway) listMachines(w http.ResponseWriter, _ *http.Request) {
	if g.failLists {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database unavailable"})
		return
	}
	out := []sdk.Machine{}
	for _, m := range g.machines {
		out = append(out, *m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *fakeGateway) getMachine(w http.ResponseWriter, r *http.Request) {
	m, ok := g.machines[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (g *fakeGateway) updateMachine(w http.ResponseWriter, r *http.Request) {
	m, ok := g.machines[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	var req sdk.UpdateMachineRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Name != nil {
		for _, other := range g.machines {
			if other.Name == *req.Name && other.ID != m.ID {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "machine name already exists"})
				return
			}
		}
		m.Name = *req.Name
	}
	if req.Hostname != nil {
		m.Hostname = *req.Hostname
	}
	if req.Port != nil {
		m.Port = *req.Port
	}
	if req.Tags != nil {
		m.Tags = *req.Tags
	}
	writeJSON(w, http.StatusOK, m)
}

func (g *fakeGateway) deleteMachine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := g.machines[id]; !ok {
		notFound(w)
		return
	}
	if r.URL.Query().Get("archive") == "true" {
		g.machines[id].IsActive = false
		g.deletes = append(g.deletes, "archive machine "+id)
	} else {
		delete(g.machines, id)
		g.deletes = append(g.deletes, "delete machine "+id)
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "ok"})
}

func (g *fakeGateway) machinePermissions(w http.ResponseWriter, r *http.Request) {
	out := []sdk.Permission{}
	for _, p := range g.permissions {
		if p.MachineID == r.PathValue("id") {
			out = append(out, *p)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

type grantBody struct {
	UserID      string   `json:"user_id"`
	MachineID   string   `json:"machine_id"`
	AccessType  string   `json:"access_type"`
	RemoteUsers []string `json:"remote_users"`
	ExpiresAt   *string  `json:"expires_at"`
	DurationSec *int     `json:"duration_seconds"`
}

// applyExpiry mirrors the server: POST turns expires_at into a duration
// from now (so the stored time drifts by the request latency), PATCH stores
// expires_at as given, and duration_seconds <= 0 clears the expiry.
func applyExpiry(p *sdk.Permission, body grantBody, isPatch bool) error {
	if body.DurationSec != nil {
		p.ExpiresAt = nil
		if *body.DurationSec > 0 {
			t := time.Now().Add(time.Duration(*body.DurationSec) * time.Second).UTC()
			p.ExpiresAt = &t
		}
		return nil
	}
	if body.ExpiresAt == nil || *body.ExpiresAt == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *body.ExpiresAt)
	if err != nil {
		return err
	}
	if !isPatch {
		t = time.Now().Add(time.Until(t) + 3*time.Millisecond)
	}
	t = t.UTC()
	p.ExpiresAt = &t
	return nil
}

func validateTargets(p *sdk.Permission) error {
	switch p.AccessType {
	case "ssh", "scp", "both":
		if len(p.RemoteUsers) == 0 {
			return fmt.Errorf("remote_users is required")
		}
	}
	return nil
}

func (g *fakeGateway) grantPermission(w http.ResponseWriter, r *http.Request) {
	var body grantBody
	if !decode(w, r, &body) {
		return
	}
	p := &sdk.Permission{
		ID:          g.id("perm"),
		UserID:      body.UserID,
		MachineID:   body.MachineID,
		AccessType:  body.AccessType,
		RemoteUsers: body.RemoteUsers,
		GrantedBy:   "terraform",
		GrantedAt:   time.Now().UTC(),
	}
	if err := applyExpiry(p, body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateTargets(p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	g.permissions[p.ID] = p
	writeJSON(w, http.StatusCreated, p)
}

func (g *fakeGateway) updatePermission(w http.ResponseWriter, r *http.Request) {
	p, ok := g.permissions[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	var body grantBody
	if !decode(w, r, &body) {
		return
	}
	updated := *p
	if body.RemoteUsers != nil {
		updated.RemoteUsers = body.RemoteUsers
	}
	if err := applyExpiry(&updated, body, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateTargets(&updated); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated.GrantedBy = "terraform-update"
	updated.GrantedAt = time.Now().UTC().Add(time.Second)
	*p = updated
	writeJSON(w, http.StatusOK, p)
}

func (g *fakeGateway) revokePermission(w http.ResponseWriter, r *http.Request) {
	if _, ok := g.permissions[r.PathValue("id")]; !ok {
		notFound(w)
		return
	}
	delete(g.permissions, r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]string{"message": "revoked"})
}

func (g *fakeGateway) bulkGrant(w http.ResponseWriter, r *http.Request) {
	var req sdk.BulkGrantRequest
	if !decode(w, r, &req) {
		return
	}
	result := sdk.BulkResult{Failed: []sdk.BulkFailure{}}
	for _, uid := range req.UserIDs {
		for _, mid := range req.MachineIDs {
			p := &sdk.Permission{
				ID:          g.id("perm"),
				UserID:      uid,
				MachineID:   mid,
				AccessType:  req.AccessType,
				RemoteUsers: req.RemoteUsers,
				GrantedBy:   "terraform",
				GrantedAt:   time.Now().UTC(),
			}
			body := grantBody{DurationSec: req.DurationSec}
			if req.ExpiresAt != "" {
				exp := req.ExpiresAt
				body.ExpiresAt = &exp
			}
			if err := applyExpiry(p, body, false); err != nil {
				result.Failed = append(result.Failed, sdk.BulkFailure{UserID: uid, MachineID: mid, Error: err.Error()})
				continue
			}
			if err := validateTargets(p); err != nil {
				result.Failed = append(result.Failed, sdk.BulkFailure{UserID: uid, MachineID: mid, Error: err.Error()})
				continue
			}
			g.permissions[p.ID] = p
			result.Granted++
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (g *fakeGateway) bulkRevoke(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if !decode(w, r, &body) {
		return
	}
	result := sdk.BulkResult{Failed: []sdk.BulkFailure{}}
	for _, id := range body.IDs {
		if _, ok := g.permissions[id]; !ok {
			result.Failed = append(result.Failed, sdk.BulkFailure{PermissionID: id, Error: "not found"})
			continue
		}
		delete(g.permissions, id)
		result.Revoked++
	}
	writeJSON(w, http.StatusOK, result)
}

func (g *fakeGateway) effective(w http.ResponseWriter, r *http.Request) {
	machineID := r.URL.Query().Get("machine_id")
	out := []sdk.EffectiveAccess{}
	for _, p := range g.permissions {
		if p.MachineID != machineID {
			continue
		}
		username := ""
		if u, ok := g.users[p.UserID]; ok {
			username = u.Username
		}
		types := []string{p.AccessType}
		if p.AccessType == "both" {
			types = []string{"ssh", "scp"}
		}
		for _, t := range types {
			out = append(out, sdk.EffectiveAccess{
				UserID:      p.UserID,
				Username:    username,
				MachineID:   p.MachineID,
				MachineName: g.machines[p.MachineID].Name,
				AccessType:  t,
				RemoteUsers: p.RemoteUsers,
				Source:      "permission:" + p.ID,
				ExpiresAt:   p.ExpiresAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *fakeGateway) getRiskPolicy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, g.riskPolicy)
}

func (g *fakeGateway) putRiskPolicy(w http.ResponseWriter, r *http.Request) {
	var p sdk.RiskPolicy
	if !decode(w, r, &p) {
		return
	}
	if err := p.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p.UpdatedAt = time.Now().UTC()
	g.riskPolicy = p
	writeJSON(w, http.StatusOK, p)
}

// addGrant inserts a grant directly, as if an admin used the console.
func (g *fakeGateway) addGrant(userID, machineID, accessType string, remoteUsers ...string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := &sdk.Permission{ID: g.id("perm"), UserID: userID, MachineID: machineID, AccessType: accessType, RemoteUsers: remoteUsers, GrantedBy: "console", GrantedAt: time.Now().UTC()}
	g.permissions[p.ID] = p
	return p.ID
}

// addMachine inserts a machine directly, as if registered by the console.
func (g *fakeGateway) addMachine(name string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := &sdk.Machine{ID: g.id("machine"), Name: name, Hostname: name, Port: 22, IsActive: true}
	g.machines[m.ID] = m
	return m.ID
}

// addMachineWithTags inserts a machine with tags and an active flag.
func (g *fakeGateway) addMachineWithTags(name string, active bool, tags map[string]string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := &sdk.Machine{ID: g.id("machine"), Name: name, Hostname: name, Port: 22, IsActive: active, Tags: tags}
	g.machines[m.ID] = m
	return m.ID
}

// addUser inserts a user directly, as if created in the console.
func (g *fakeGateway) addUser(username, role string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	u := &sdk.User{ID: g.id("user"), Username: username, Email: username + "@example.com", Role: role}
	g.users[u.ID] = u
	return u.ID
}

func (g *fakeGateway) permissionCount(machineID string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, p := range g.permissions {
		if p.MachineID == machineID {
			n++
		}
	}
	return n
}

func (g *fakeGateway) deleteLog() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.deletes...)
}

func (g *fakeGateway) getTicketPolicy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, g.ticketPolicy)
}

func (g *fakeGateway) putTicketPolicy(w http.ResponseWriter, r *http.Request) {
	var p sdk.TicketPolicy
	if !decode(w, r, &p) {
		return
	}
	if err := p.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p.UpdatedAt = time.Now().UTC()
	g.ticketPolicy = p
	writeJSON(w, http.StatusOK, p)
}

func (g *fakeGateway) getNotificationPolicy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, sdk.NotificationPolicyResult{Policy: g.notificationPolicy})
}

func (g *fakeGateway) putNotificationPolicy(w http.ResponseWriter, r *http.Request) {
	var p sdk.NotificationPolicy
	if !decode(w, r, &p) {
		return
	}
	p.UpdatedAt = time.Now().UTC()
	g.notificationPolicy = p
	writeJSON(w, http.StatusOK, p)
}

func (g *fakeGateway) listNotificationTemplates(w http.ResponseWriter, _ *http.Request) {
	var out []sdk.NotificationTemplateEntry
	for event, tmpl := range g.notificationTemplates {
		out = append(out, sdk.NotificationTemplateEntry{
			NotificationTemplate: *tmpl,
			Customized:           true,
			DefaultTitle:         "default title for " + event,
			DefaultBody:          "default body for " + event,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": out})
}

func (g *fakeGateway) putNotificationTemplate(w http.ResponseWriter, r *http.Request) {
	event := r.PathValue("event")
	var tmpl sdk.NotificationTemplate
	if !decode(w, r, &tmpl) {
		return
	}
	tmpl.EventType = event
	tmpl.UpdatedAt = time.Now().UTC()
	g.notificationTemplates[event] = &tmpl
	writeJSON(w, http.StatusOK, tmpl)
}

func (g *fakeGateway) deleteNotificationTemplate(w http.ResponseWriter, r *http.Request) {
	event := r.PathValue("event")
	if _, ok := g.notificationTemplates[event]; !ok {
		notFound(w)
		return
	}
	delete(g.notificationTemplates, event)
	g.deletes = append(g.deletes, "template "+event)
	writeJSON(w, http.StatusOK, map[string]string{"message": "deleted"})
}

// --- Plugin handlers ---

func (g *fakeGateway) listPlugins(w http.ResponseWriter, _ *http.Request) {
	out := []sdk.PluginInfo{}
	for _, p := range g.plugins {
		out = append(out, *p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"plugins": out})
}

func (g *fakeGateway) updatePluginConfig(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		Enabled bool                   `json:"enabled"`
		Config  map[string]interface{} `json:"config"`
	}
	if !decode(w, r, &body) {
		return
	}
	p, ok := g.plugins[name]
	if !ok {
		p = &sdk.PluginInfo{Name: name}
		g.plugins[name] = p
	}
	p.Enabled = body.Enabled
	p.Config = body.Config
	p.Configured = len(body.Config) > 0
	writeJSON(w, http.StatusOK, map[string]any{"plugin": p})
}

func (g *fakeGateway) enablePlugin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := g.plugins[name]
	if !ok {
		notFound(w)
		return
	}
	p.Enabled = true
	writeJSON(w, http.StatusOK, map[string]any{"plugin": p})
}

func (g *fakeGateway) disablePlugin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := g.plugins[name]
	if !ok {
		notFound(w)
		return
	}
	p.Enabled = false
	g.deletes = append(g.deletes, "disable plugin "+name)
	writeJSON(w, http.StatusOK, map[string]any{"plugin": p})
}

// addPlugin inserts a plugin directly, as if configured via the console.
func (g *fakeGateway) addPlugin(name string, enabled bool, config map[string]interface{}, schema []sdk.PluginConfigField) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := &sdk.PluginInfo{
		Name:       name,
		Enabled:    enabled,
		Configured: len(config) > 0,
		Config:     config,
		Schema:     schema,
	}
	g.plugins[name] = p
	return name
}

// --- Anomaly handlers ---

func (g *fakeGateway) listAnomalies(w http.ResponseWriter, r *http.Request) {
	out := append([]sdk.AccessAnomaly{}, g.anomalies...)
	if uid := r.URL.Query().Get("user_id"); uid != "" {
		filtered := out[:0]
		for _, a := range out {
			if a.UserID == uid {
				filtered = append(filtered, a)
			}
		}
		out = filtered
	}
	if ls := r.URL.Query().Get("limit"); ls != "" {
		if n, err := strconv.Atoi(ls); err == nil && n < len(out) {
			out = out[:n]
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// addAnomaly inserts an anomaly directly, as if the gateway flagged a session.
func (g *fakeGateway) addAnomaly(a sdk.AccessAnomaly) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.anomalies = append(g.anomalies, a)
}

// --- Access explain handlers ---

func (g *fakeGateway) explainAccess(w http.ResponseWriter, r *http.Request) {
	machine := r.URL.Query().Get("machine")
	user := r.URL.Query().Get("user")
	key := machine + ":" + user
	ex, ok := g.accessExplanations[key]
	if !ok {
		writeJSON(w, http.StatusOK, sdk.AccessExplanation{
			Machine: machine,
			Summary: "no explanation configured in fake gateway",
		})
		return
	}
	writeJSON(w, http.StatusOK, ex)
}

// setAccessExplanation registers a canned response for the given machine+user pair.
func (g *fakeGateway) setAccessExplanation(machine, user string, ex sdk.AccessExplanation) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.accessExplanations[machine+":"+user] = &ex
}

// --- Kube reconcile handlers ---

func (g *fakeGateway) kubeReconcile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := g.kubeResults[id]
	if !ok {
		writeJSON(w, http.StatusOK, sdk.KubeReconcileResult{MachineID: id, DryRun: true, InSync: true})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// setKubeResult registers a canned reconcile result for a machine.
func (g *fakeGateway) setKubeResult(machineID string, result sdk.KubeReconcileResult) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.kubeResults[machineID] = &result
}

// --- Connected agents handlers ---

func (g *fakeGateway) listConnectedAgents(w http.ResponseWriter, _ *http.Request) {
	out := append([]string{}, g.connectedAgents...)
	writeJSON(w, http.StatusOK, map[string]any{"agents": out})
}

// setConnectedAgents replaces the list of connected machine IDs.
func (g *fakeGateway) setConnectedAgents(ids ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.connectedAgents = append([]string{}, ids...)
}

// --- Admin permissions list handler ---

func (g *fakeGateway) listAllPermissions(w http.ResponseWriter, _ *http.Request) {
	out := []sdk.Permission{}
	for _, p := range g.permissions {
		out = append(out, *p)
	}
	writeJSON(w, http.StatusOK, out)
}

// --- Agent command handler ---

func (g *fakeGateway) agentCommand(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Command string `json:"command"`
	}
	if !decode(w, r, &req) {
		return
	}
	g.agentOutputs[id] = req.Command
	writeJSON(w, http.StatusOK, map[string]string{"output": "ok: " + req.Command})
}

// --- API key handlers ---

func (g *fakeGateway) createAPIKey(w http.ResponseWriter, r *http.Request) {
	var req sdk.CreateAPIKeyRequest
	if !decode(w, r, &req) {
		return
	}
	id := g.id("key")
	var expiresAt *time.Time
	if req.ExpiresIn != nil && *req.ExpiresIn > 0 {
		t := time.Now().UTC().Add(time.Duration(*req.ExpiresIn) * 24 * time.Hour)
		expiresAt = &t
	}
	k := &sdk.APIKey{
		ID:        id,
		Name:      req.Name,
		KeyPrefix: id[:8],
		ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}
	g.apiKeys[id] = k
	resp := sdk.CreateAPIKeyResponse{
		ID:        k.ID,
		Name:      k.Name,
		APIKey:    "orb_test_" + id,
		KeyPrefix: k.KeyPrefix,
		ExpiresAt: k.ExpiresAt,
		CreatedAt: k.CreatedAt,
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (g *fakeGateway) listAPIKeys(w http.ResponseWriter, _ *http.Request) {
	out := []sdk.APIKey{}
	for _, k := range g.apiKeys {
		if k.RevokedAt == nil {
			out = append(out, *k)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": out})
}

func (g *fakeGateway) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	k, ok := g.apiKeys[id]
	if !ok {
		notFound(w)
		return
	}
	now := time.Now().UTC()
	k.RevokedAt = &now
	g.deletes = append(g.deletes, "revoke key "+id)
	writeJSON(w, http.StatusOK, map[string]string{"message": "revoked"})
}

func (g *fakeGateway) deleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := g.apiKeys[id]; !ok {
		notFound(w)
		return
	}
	delete(g.apiKeys, id)
	g.deletes = append(g.deletes, "delete key "+id)
	writeJSON(w, http.StatusOK, map[string]string{"message": "deleted"})
}
