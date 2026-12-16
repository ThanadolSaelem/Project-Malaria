package server

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/beevik/etree"
)

// --- SAML 2.0 Service Provider (SP) with Real XML-DSig + Replay Protection ---

type SAMLConfig struct {
	Enabled              bool   `json:"enabled"`
	SPEntityID           string `json:"sp_entity_id"`
	ACSURL               string `json:"acs_url"`
	IdPEntityID          string `json:"idp_entity_id"`
	IdPSSOURL            string `json:"idp_sso_url"`
	IdPCertPEM           string `json:"idp_cert_pem"`
	DefaultRole          string `json:"default_role"`
	AllowJITProvisioning bool   `json:"allow_jit_provisioning"`
}

const samlSettingKey = "enterprise_saml_config_v1"

func (s *Server) loadSAMLConfig() SAMLConfig {
	cfg := SAMLConfig{
		SPEntityID:           "urn:project-malaria:artex:sp",
		ACSURL:               "http://localhost:3000/artex-api/api/auth/saml/acs",
		DefaultRole:          "analyst",
		AllowJITProvisioning: true,
	}
	if s.m != nil && s.m.pg != nil {
		if raw, ok, _ := s.m.pg.GetSetting(samlSettingKey); ok && raw != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
		}
	}
	return cfg
}

// GET /api/auth/saml/status (public, non-sensitive flag for login page SSO button)
func (s *Server) samlPublicStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.loadSAMLConfig()
	ready := cfg.Enabled && strings.TrimSpace(cfg.IdPSSOURL) != "" && strings.TrimSpace(cfg.IdPCertPEM) != ""
	writeJSON(w, 200, map[string]any{
		"enabled":   ready,
		"login_url": "/artex-api/api/auth/saml/login",
	})
}

// GET /api/enterprise/saml/config
func (s *Server) enterpriseGetSAMLConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:read") {
		return
	}
	cfg := s.loadSAMLConfig()
	writeJSON(w, 200, map[string]any{
		"config":       cfg,
		"metadata_url": "/api/auth/saml/metadata",
		"login_url":    "/api/auth/saml/login",
	})
}

// POST /api/enterprise/saml/config
func (s *Server) enterpriseSaveSAMLConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	var req SAMLConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.SPEntityID) == "" {
		req.SPEntityID = "urn:project-malaria:artex:sp"
	}
	if strings.TrimSpace(req.DefaultRole) == "" {
		req.DefaultRole = "analyst"
	}
	if strings.TrimSpace(req.IdPCertPEM) != "" {
		if _, err := parseX509Cert(req.IdPCertPEM); err != nil {
			writeErr(w, 400, "invalid idp_cert_pem X.509 certificate: "+err.Error())
			return
		}
	} else if req.Enabled {
		writeErr(w, 400, "idp_cert_pem is required to enable SAML 2.0 SSO")
		return
	}
	raw, _ := json.Marshal(req)
	if err := s.m.pg.SetSetting(samlSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry(s.requestActor(r), "user", "identity", "saml.config.save", "success", r.RemoteAddr,
		fmt.Sprintf("Saved SAML 2.0 SP config (enabled=%v idp=%s role=%s)", req.Enabled, req.IdPEntityID, req.DefaultRole), nil)
	writeJSON(w, 200, map[string]any{"ok": true, "config": req})
}

// GET /api/auth/saml/metadata
func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request) {
	cfg := s.loadSAMLConfig()
	xmlDoc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s" index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
`, xmlEscape(cfg.SPEntityID), xmlEscape(cfg.ACSURL))
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(xmlDoc))
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// BuildSAMLAuthnRequestURL constructs a standards-compliant HTTP-Redirect SAML 2.0 AuthnRequest URL.
func BuildSAMLAuthnRequestURL(cfg SAMLConfig) (string, string, error) {
	if strings.TrimSpace(cfg.IdPSSOURL) == "" {
		return "", "", fmt.Errorf("idp_sso_url is not configured")
	}
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	reqID := "id-" + hex.EncodeToString(rnd[:])
	issueInstant := time.Now().UTC().Format(time.RFC3339)
	authnXML := fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="%s"><saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>`,
		reqID, issueInstant, xmlEscape(cfg.ACSURL), xmlEscape(cfg.SPEntityID))

	var deflated bytes.Buffer
	fw, err := flate.NewWriter(&deflated, flate.BestCompression)
	if err != nil {
		return "", "", err
	}
	_, _ = fw.Write([]byte(authnXML))
	_ = fw.Close()

	encoded := base64.StdEncoding.EncodeToString(deflated.Bytes())
	sep := "?"
	if strings.Contains(cfg.IdPSSOURL, "?") {
		sep = "&"
	}
	redirectURL := cfg.IdPSSOURL + sep + "SAMLRequest=" + url.QueryEscape(encoded)
	return redirectURL, reqID, nil
}

// GET /api/auth/saml/login
func (s *Server) samlLogin(w http.ResponseWriter, r *http.Request) {
	cfg := s.loadSAMLConfig()
	if !cfg.Enabled {
		writeErr(w, 403, "SAML 2.0 SSO is not enabled")
		return
	}
	redirectURL, reqID, err := BuildSAMLAuthnRequestURL(cfg)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("mode"), "json") {
		writeJSON(w, 200, map[string]any{"ok": true, "request_id": reqID, "redirect_url": redirectURL})
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func findDescendantByLocalName(el *etree.Element, local string) *etree.Element {
	if el == nil {
		return nil
	}
	for _, ch := range el.ChildElements() {
		if ch.Tag == local {
			return ch
		}
		if found := findDescendantByLocalName(ch, local); found != nil {
			return found
		}
	}
	return nil
}

// POST /api/auth/saml/acs
// Performs real XML-C14N XML-DSig verification via goxmldsig, AssertionID replay protection,
// Issuer/Audience/NotOnOrAfter checks, JIT RBAC role assignment, and browser/JSON session handoff.
func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	cfg := s.loadSAMLConfig()
	if !cfg.Enabled || strings.TrimSpace(cfg.IdPCertPEM) == "" {
		writeErr(w, 403, "SAML 2.0 SSO is not enabled or IdP certificate is not configured")
		return
	}

	isJSONReq := strings.Contains(r.Header.Get("Content-Type"), "application/json")
	var samlB64 string
	var relayState string
	if isJSONReq {
		var body struct {
			SAMLResponse string `json:"SAMLResponse"`
			RelayState   string `json:"RelayState"`
		}
		_ = decode(r, &body)
		samlB64 = body.SAMLResponse
		relayState = body.RelayState
	} else {
		_ = r.ParseForm()
		samlB64 = r.FormValue("SAMLResponse")
		relayState = r.FormValue("RelayState")
	}
	if strings.TrimSpace(samlB64) == "" {
		writeErr(w, 400, "SAMLResponse is required")
		return
	}
	rawXML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(samlB64))
	if err != nil {
		writeErr(w, 400, "invalid base64 SAMLResponse")
		return
	}

	// Verify cryptographic XML-DSig over the signed Response or Assertion using configured IdP X.509 cert!
	verifiedAssertion, verr := verifySAMLXMLSignature(rawXML, cfg.IdPCertPEM)
	if verr != nil {
		_, _ = s.m.pg.AppendLedgerEntry("saml-acs", "system", "identity", "saml.acs.reject", "denied", r.RemoteAddr, verr.Error(), nil)
		writeErr(w, 401, verr.Error())
		return
	}

	// Verify outer StatusCode = Success
	doc := etree.NewDocument()
	if doc.ReadFromBytes(rawXML) == nil && doc.Root() != nil {
		if sc := findDescendantByLocalName(doc.Root(), "StatusCode"); sc != nil {
			val := sc.SelectAttrValue("Value", "")
			if val != "urn:oasis:names:tc:SAML:2.0:status:Success" {
				writeErr(w, 401, "SAML status did not succeed: "+val)
				return
			}
		}
	}

	// Extract verified Issuer, Audience, Conditions, Assertion ID, and NameID ONLY from the verified Assertion tree.
	assertionID := verifiedAssertion.SelectAttrValue("ID", "")
	issuer := ""
	if issEl := findDescendantByLocalName(verifiedAssertion, "Issuer"); issEl != nil {
		issuer = strings.TrimSpace(issEl.Text())
	}
	if cfg.IdPEntityID != "" && issuer != cfg.IdPEntityID {
		writeErr(w, 401, "SAML Issuer mismatch")
		return
	}

	var notOnOrAfter time.Time
	if condEl := findDescendantByLocalName(verifiedAssertion, "Conditions"); condEl != nil {
		if nb := strings.TrimSpace(condEl.SelectAttrValue("NotBefore", "")); nb != "" {
			if t, err := time.Parse(time.RFC3339, nb); err == nil && time.Now().UTC().Add(2*time.Minute).Before(t) {
				writeErr(w, 401, "SAML assertion not yet valid")
				return
			}
		}
		if noa := strings.TrimSpace(condEl.SelectAttrValue("NotOnOrAfter", "")); noa != "" {
			if t, err := time.Parse(time.RFC3339, noa); err == nil {
				notOnOrAfter = t
				if time.Now().UTC().After(t.Add(2 * time.Minute)) {
					writeErr(w, 401, "SAML assertion expired")
					return
				}
			}
		}
		if audEl := findDescendantByLocalName(condEl, "Audience"); audEl != nil {
			aud := strings.TrimSpace(audEl.Text())
			if cfg.SPEntityID != "" && aud != cfg.SPEntityID {
				writeErr(w, 401, "SAML Audience mismatch")
				return
			}
		}
	}

	// Enforce replay protection on Assertion ID
	if rerr := checkAndRecordSAMLReplay(assertionID, notOnOrAfter); rerr != nil {
		_, _ = s.m.pg.AppendLedgerEntry("saml-acs", "system", "identity", "saml.acs.replay", "denied", r.RemoteAddr, rerr.Error(), nil)
		writeErr(w, 401, rerr.Error())
		return
	}

	nameIDEl := findDescendantByLocalName(verifiedAssertion, "NameID")
	if nameIDEl == nil || strings.TrimSpace(nameIDEl.Text()) == "" {
		writeErr(w, 400, "SAML assertion missing NameID")
		return
	}
	username := strings.TrimSpace(nameIDEl.Text())

	// JIT provision user in rbac_users + assign configured default_role in rbac_user_roles!
	if cfg.AllowJITProvisioning {
		uid := "saml-" + shortSHA(username)
		var actualUID string
		err := s.m.pg.QueryRow(`
INSERT INTO rbac_users (id, username, display_name, password_hash, enabled, is_builtin, must_change_password)
VALUES ($1, $2, $3, '!saml-sso-only!', true, false, false)
ON CONFLICT (username) DO UPDATE SET enabled=true, updated_at=now()
RETURNING id`, uid, username, username).Scan(&actualUID)
		if err == nil && actualUID != "" {
			s.assignRBACRoleByNameOrID(actualUID, cfg.DefaultRole)
		}
	}

	tok, err := signJWTForSubject(s.jwtKey, username)
	if err != nil {
		writeErr(w, 500, "failed to mint session JWT")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "artex_token",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(jwtTTL.Seconds()),
	})
	_, _ = s.m.pg.AppendLedgerEntry(username, "user", "identity", "saml.acs.login", "success", r.RemoteAddr,
		fmt.Sprintf("SAML 2.0 XML-DSig SSO sign-in succeeded for %s (issuer=%s role=%s)", username, issuer, cfg.DefaultRole), nil)

	// Browser form-POST flow: redirect back to /login#saml_token=... so frontend stores token cleanly in localStorage.
	if !isJSONReq && !strings.Contains(r.Header.Get("Accept"), "application/json") {
		dest := "/login#saml_token=" + url.QueryEscape(tok)
		if strings.HasPrefix(relayState, "/") && !strings.HasPrefix(relayState, "//") {
			dest += "&next=" + url.QueryEscape(relayState)
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "username": username, "role": cfg.DefaultRole, "token": tok})
}

func (s *Server) assignRBACRoleByNameOrID(userID, roleNameOrID string) {
	if s == nil || s.m == nil || s.m.pg == nil || userID == "" || strings.TrimSpace(roleNameOrID) == "" {
		return
	}
	var roleID string
	_ = s.m.pg.QueryRow(`SELECT id FROM rbac_roles WHERE id=$1 OR LOWER(name)=LOWER($1) LIMIT 1`, strings.TrimSpace(roleNameOrID)).Scan(&roleID)
	if roleID != "" {
		_, _ = s.m.pg.Exec(`INSERT INTO rbac_user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, userID, roleID)
	}
}

func shortSHA(s string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(s))))
	return hex.EncodeToString(sum[:8])
}

// --- SCIM 2.0 Provisioning (RFC 7643 / RFC 7644 Complete Endpoints + Filter + Builtin Protection) ---

type SCIMConfig struct {
	Enabled           bool   `json:"enabled"`
	BearerTokenSHA256 string `json:"bearer_token_sha256,omitempty"`
	UpdatedAt         string `json:"updated_at,omitempty"`
}

const scimSettingKey = "enterprise_scim_config_v1"

func (s *Server) loadSCIMConfig() SCIMConfig {
	var cfg SCIMConfig
	if s.m != nil && s.m.pg != nil {
		if raw, ok, _ := s.m.pg.GetSetting(scimSettingKey); ok && raw != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
		}
	}
	return cfg
}

// GET /api/enterprise/scim/config
func (s *Server) enterpriseGetSCIMConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:read") {
		return
	}
	cfg := s.loadSCIMConfig()
	writeJSON(w, 200, map[string]any{
		"enabled":    cfg.Enabled,
		"has_token":  cfg.BearerTokenSHA256 != "",
		"base_url":   "/api/scim/v2",
		"updated_at": cfg.UpdatedAt,
	})
}

// POST /api/enterprise/scim/config
func (s *Server) enterpriseSaveSCIMConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	var req struct {
		Enabled     bool `json:"enabled"`
		RotateToken bool `json:"rotate_token"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := s.loadSCIMConfig()
	cfg.Enabled = req.Enabled
	plainToken := ""
	if req.RotateToken || (req.Enabled && cfg.BearerTokenSHA256 == "") {
		var rnd [24]byte
		_, _ = rand.Read(rnd[:])
		plainToken = "scim_malaria_" + hex.EncodeToString(rnd[:])
		sum := sha256.Sum256([]byte(plainToken))
		cfg.BearerTokenSHA256 = hex.EncodeToString(sum[:])
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, _ := json.Marshal(cfg)
	if err := s.m.pg.SetSetting(scimSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry(s.requestActor(r), "user", "identity", "scim.config.save", "success", r.RemoteAddr,
		fmt.Sprintf("Updated SCIM 2.0 provisioning config (enabled=%v rotated=%v)", cfg.Enabled, plainToken != ""), nil)

	resp := map[string]any{
		"ok":        true,
		"enabled":   cfg.Enabled,
		"has_token": cfg.BearerTokenSHA256 != "",
		"base_url":  "/api/scim/v2",
	}
	if plainToken != "" {
		resp["bearer_token_once"] = plainToken
	}
	writeJSON(w, 200, resp)
}

func (s *Server) authenticateSCIM(w http.ResponseWriter, r *http.Request) bool {
	if s.pg(w) == nil {
		return false
	}
	cfg := s.loadSCIMConfig()
	if !cfg.Enabled || cfg.BearerTokenSHA256 == "" {
		writeSCIMError(w, 401, "SCIM 2.0 provisioning is disabled")
		return false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		writeSCIMError(w, 401, "Missing SCIM Bearer token")
		return false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	sum := sha256.Sum256([]byte(tok))
	gotHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(cfg.BearerTokenSHA256)) != 1 {
		writeSCIMError(w, 401, "Invalid SCIM Bearer token")
		return false
	}
	return true
}

func writeSCIMJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSCIMError(w http.ResponseWriter, status int, detail string) {
	writeSCIMJSON(w, status, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":  fmt.Sprintf("%d", status),
		"detail":  detail,
	})
}

var reSCIMEqFilter = regexp.MustCompile(`(?i)^\s*([a-zA-Z0-9_.]+)\s+eq\s+"([^"]*)"\s*$`)

func parseSCIMEqFilter(filter string) (attr, val string, ok bool) {
	m := reSCIMEqFilter.FindStringSubmatch(strings.TrimSpace(filter))
	if len(m) != 3 {
		return "", "", false
	}
	return strings.ToLower(m[1]), m[2], true
}

// GET /api/scim/v2/ServiceProviderConfig
func (s *Server) scimServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	writeSCIMJSON(w, 200, map[string]any{
		"schemas":               []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":                 map[string]bool{"supported": true},
		"bulk":                  map[string]any{"supported": false},
		"filter":                map[string]any{"supported": true, "maxResults": 200},
		"changePassword":        map[string]bool{"supported": false},
		"sort":                  map[string]bool{"supported": false},
		"etag":                  map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]string{{"type": "oauthbearertoken", "name": "OAuth Bearer Token"}},
	})
}

func scimUserResource(id, uname, dname string, active bool, cAt, uAt time.Time) map[string]any {
	return map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"id":          id,
		"userName":    uname,
		"displayName": dname,
		"active":      active,
		"meta": map[string]string{
			"resourceType": "User",
			"created":      cAt.UTC().Format(time.RFC3339),
			"lastModified": uAt.UTC().Format(time.RFC3339),
		},
	}
}

// GET /api/scim/v2/Users?filter=userName eq "..."
func (s *Server) scimListUsers(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	filterStr := strings.TrimSpace(r.URL.Query().Get("filter"))
	var (
		rows interface {
			Next() bool
			Scan(...any) error
			Close() error
		}
		err error
	)
	if attr, val, ok := parseSCIMEqFilter(filterStr); ok && (attr == "username" || attr == "externalid" || attr == "id") {
		if attr == "id" {
			rows, err = s.m.pg.Query(`SELECT id, username, display_name, enabled, created_at, updated_at FROM rbac_users WHERE id=$1 LIMIT 50`, val)
		} else {
			rows, err = s.m.pg.Query(`SELECT id, username, display_name, enabled, created_at, updated_at FROM rbac_users WHERE LOWER(username)=LOWER($1) LIMIT 50`, val)
		}
	} else {
		rows, err = s.m.pg.Query(`SELECT id, username, display_name, enabled, created_at, updated_at FROM rbac_users ORDER BY created_at DESC LIMIT 200`)
	}
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	defer rows.Close()
	resources := []map[string]any{}
	for rows.Next() {
		var id, uname, dname string
		var active bool
		var cAt, uAt time.Time
		if rows.Scan(&id, &uname, &dname, &active, &cAt, &uAt) == nil {
			resources = append(resources, scimUserResource(id, uname, dname, active, cAt, uAt))
		}
	}
	writeSCIMJSON(w, 200, map[string]any{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(resources),
		"startIndex":   1,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
}

// GET /api/scim/v2/Users/{id}
func (s *Server) scimGetUser(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	var uname, dname string
	var active bool
	var cAt, uAt time.Time
	if err := s.m.pg.QueryRow(`SELECT username, display_name, enabled, created_at, updated_at FROM rbac_users WHERE id=$1`, uid).Scan(&uname, &dname, &active, &cAt, &uAt); err != nil {
		writeSCIMError(w, 404, "user not found")
		return
	}
	writeSCIMJSON(w, 200, scimUserResource(uid, uname, dname, active, cAt, uAt))
}

// POST /api/scim/v2/Users
func (s *Server) scimCreateUser(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	var req struct {
		UserName    string `json:"userName"`
		DisplayName string `json:"displayName"`
		Active      *bool  `json:"active"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.UserName) == "" {
		writeSCIMError(w, 400, "userName is required")
		return
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	uid := "scim-" + shortSHA(req.UserName)
	dname := strings.TrimSpace(req.DisplayName)
	if dname == "" {
		dname = req.UserName
	}
	var cAt, uAt time.Time
	err := s.m.pg.QueryRow(`
INSERT INTO rbac_users (id, username, display_name, password_hash, enabled, is_builtin, must_change_password)
VALUES ($1, $2, $3, '!scim-provisioned!', $4, false, false)
ON CONFLICT (username) DO UPDATE SET display_name=EXCLUDED.display_name, enabled=CASE WHEN rbac_users.is_builtin THEN rbac_users.enabled ELSE EXCLUDED.enabled END, updated_at=now()
RETURNING id, created_at, updated_at`, uid, strings.TrimSpace(req.UserName), dname, active).Scan(&uid, &cAt, &uAt)
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	// Assign default viewer role if user has no roles yet so SCIM accounts have clean least-privilege access.
	var roleCnt int
	_ = s.m.pg.QueryRow(`SELECT COUNT(*) FROM rbac_user_roles WHERE user_id=$1`, uid).Scan(&roleCnt)
	if roleCnt == 0 {
		s.assignRBACRoleByNameOrID(uid, "viewer")
	}
	_, _ = s.m.pg.AppendLedgerEntry("scim-idp", "system", "identity", "scim.user.create", "success", r.RemoteAddr,
		fmt.Sprintf("SCIM 2.0 provisioned user %s (active=%v)", req.UserName, active), map[string]any{"user_id": uid})
	writeSCIMJSON(w, 201, scimUserResource(uid, req.UserName, dname, active, cAt, uAt))
}

// PUT /api/scim/v2/Users/{id}
func (s *Server) scimPutUser(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	var isBuiltin bool
	if err := s.m.pg.QueryRow(`SELECT is_builtin FROM rbac_users WHERE id=$1`, uid).Scan(&isBuiltin); err != nil {
		writeSCIMError(w, 404, "user not found")
		return
	}
	if isBuiltin {
		writeSCIMError(w, 403, "built-in administrator accounts cannot be modified via SCIM")
		return
	}
	var req struct {
		UserName    string `json:"userName"`
		DisplayName string `json:"displayName"`
		Active      *bool  `json:"active"`
	}
	if err := decode(r, &req); err != nil {
		writeSCIMError(w, 400, err.Error())
		return
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	_, err := s.m.pg.Exec(`UPDATE rbac_users SET display_name=COALESCE(NULLIF($1,''), display_name), enabled=$2, updated_at=now() WHERE id=$3 AND is_builtin=false`,
		strings.TrimSpace(req.DisplayName), active, uid)
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	s.scimGetUser(w, r)
}

// PATCH /api/scim/v2/Users/{id}
func (s *Server) scimPatchUser(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	var isBuiltin bool
	if err := s.m.pg.QueryRow(`SELECT is_builtin FROM rbac_users WHERE id=$1`, uid).Scan(&isBuiltin); err != nil {
		writeSCIMError(w, 404, "user not found")
		return
	}
	if isBuiltin {
		writeSCIMError(w, 403, "built-in administrator accounts cannot be disabled or modified via SCIM")
		return
	}
	var req struct {
		Active      *bool  `json:"active"`
		DisplayName string `json:"displayName"`
		Operations  []struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value any    `json:"value"`
		} `json:"Operations"`
	}
	_ = decode(r, &req)
	activeVal := req.Active
	for _, op := range req.Operations {
		lp := strings.ToLower(op.Path)
		if lp == "active" {
			if b, ok := op.Value.(bool); ok {
				activeVal = &b
			}
		} else if m, ok := op.Value.(map[string]any); ok {
			if b, ok := m["active"].(bool); ok {
				activeVal = &b
			}
		}
	}
	if activeVal != nil {
		_, _ = s.m.pg.Exec(`UPDATE rbac_users SET enabled=$1, updated_at=now() WHERE id=$2 AND is_builtin=false`, *activeVal, uid)
	}
	if strings.TrimSpace(req.DisplayName) != "" {
		_, _ = s.m.pg.Exec(`UPDATE rbac_users SET display_name=$1, updated_at=now() WHERE id=$2 AND is_builtin=false`, strings.TrimSpace(req.DisplayName), uid)
	}
	var uname, dname string
	var active bool
	var cAt, uAt time.Time
	if err := s.m.pg.QueryRow(`SELECT username, display_name, enabled, created_at, updated_at FROM rbac_users WHERE id=$1`, uid).Scan(&uname, &dname, &active, &cAt, &uAt); err != nil {
		writeSCIMError(w, 404, "user not found")
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("scim-idp", "system", "identity", "scim.user.patch", "success", r.RemoteAddr,
		fmt.Sprintf("SCIM 2.0 updated user %s (active=%v)", uname, active), map[string]any{"user_id": uid})
	writeSCIMJSON(w, 200, scimUserResource(uid, uname, dname, active, cAt, uAt))
}

// DELETE /api/scim/v2/Users/{id}
func (s *Server) scimDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	var isBuiltin bool
	if err := s.m.pg.QueryRow(`SELECT is_builtin FROM rbac_users WHERE id=$1`, uid).Scan(&isBuiltin); err == nil && isBuiltin {
		writeSCIMError(w, 403, "built-in administrator accounts cannot be deleted via SCIM")
		return
	}
	_, err := s.m.pg.Exec(`DELETE FROM rbac_users WHERE id=$1 AND is_builtin=false`, uid)
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("scim-idp", "system", "identity", "scim.user.delete", "success", r.RemoteAddr,
		fmt.Sprintf("SCIM 2.0 deprovisioned user %s", uid), nil)
	w.WriteHeader(204)
}

func scimGroupResource(g db.SCIMGroup) map[string]any {
	members := make([]map[string]string, 0, len(g.Members))
	for _, m := range g.Members {
		members = append(members, map[string]string{"value": m})
	}
	return map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"id":          g.ID,
		"displayName": g.DisplayName,
		"role_id":     g.RoleID,
		"members":     members,
	}
}

// GET /api/scim/v2/Groups?filter=displayName eq "..."
func (s *Server) scimListGroups(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	groups, err := s.m.pg.ListSCIMGroups()
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	attr, val, hasFilter := parseSCIMEqFilter(r.URL.Query().Get("filter"))
	resources := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		if hasFilter && attr == "displayname" && !strings.EqualFold(g.DisplayName, val) {
			continue
		}
		resources = append(resources, scimGroupResource(g))
	}
	writeSCIMJSON(w, 200, map[string]any{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(resources),
		"startIndex":   1,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
}

// GET /api/scim/v2/Groups/{id}
func (s *Server) scimGetGroup(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	gid := strings.TrimSpace(r.PathValue("id"))
	groups, _ := s.m.pg.ListSCIMGroups()
	for _, g := range groups {
		if g.ID == gid {
			writeSCIMJSON(w, 200, scimGroupResource(g))
			return
		}
	}
	writeSCIMError(w, 404, "group not found")
}

// POST /api/scim/v2/Groups
func (s *Server) scimCreateGroup(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	var req struct {
		DisplayName string `json:"displayName"`
		RoleID      string `json:"role_id"`
		Members     []struct {
			Value string `json:"value"`
		} `json:"members"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.DisplayName) == "" {
		writeSCIMError(w, 400, "displayName is required")
		return
	}
	var memIDs []string
	for _, m := range req.Members {
		if strings.TrimSpace(m.Value) != "" {
			memIDs = append(memIDs, strings.TrimSpace(m.Value))
		}
	}
	g, err := s.m.pg.UpsertSCIMGroup(db.SCIMGroup{
		ID:          "scim-grp-" + shortSHA(req.DisplayName),
		DisplayName: strings.TrimSpace(req.DisplayName),
		RoleID:      strings.TrimSpace(req.RoleID),
		Members:     memIDs,
	})
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	// Apply mapped RBAC role_id to every member in this SCIM group!
	if g.RoleID != "" {
		for _, uid := range g.Members {
			s.assignRBACRoleByNameOrID(uid, g.RoleID)
		}
	}
	writeSCIMJSON(w, 201, scimGroupResource(g))
}

// PATCH /api/scim/v2/Groups/{id}
func (s *Server) scimPatchGroup(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	gid := strings.TrimSpace(r.PathValue("id"))
	groups, _ := s.m.pg.ListSCIMGroups()
	var target *db.SCIMGroup
	for i := range groups {
		if groups[i].ID == gid {
			target = &groups[i]
			break
		}
	}
	if target == nil {
		writeSCIMError(w, 404, "group not found")
		return
	}
	var req struct {
		DisplayName string `json:"displayName"`
		RoleID      string `json:"role_id"`
		Operations  []struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value any    `json:"value"`
		} `json:"Operations"`
	}
	_ = decode(r, &req)
	if strings.TrimSpace(req.DisplayName) != "" {
		target.DisplayName = strings.TrimSpace(req.DisplayName)
	}
	if strings.TrimSpace(req.RoleID) != "" {
		target.RoleID = strings.TrimSpace(req.RoleID)
	}
	memberSet := map[string]bool{}
	for _, m := range target.Members {
		memberSet[m] = true
	}
	for _, op := range req.Operations {
		lop := strings.ToLower(op.Op)
		lpath := strings.ToLower(op.Path)
		if lpath == "members" || strings.HasPrefix(lpath, "members[") {
			if lop == "replace" {
				memberSet = map[string]bool{}
			}
			if arr, ok := op.Value.([]any); ok {
				for _, item := range arr {
					if mm, ok := item.(map[string]any); ok {
						if v, _ := mm["value"].(string); v != "" {
							if lop == "remove" {
								delete(memberSet, v)
							} else {
								memberSet[v] = true
							}
						}
					}
				}
			}
		}
	}
	var updatedMembers []string
	for uid := range memberSet {
		updatedMembers = append(updatedMembers, uid)
	}
	target.Members = updatedMembers
	saved, err := s.m.pg.UpsertSCIMGroup(*target)
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	if saved.RoleID != "" {
		for _, uid := range saved.Members {
			s.assignRBACRoleByNameOrID(uid, saved.RoleID)
		}
	}
	writeSCIMJSON(w, 200, scimGroupResource(saved))
}

// DELETE /api/scim/v2/Groups/{id}
func (s *Server) scimDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	if err := s.m.pg.DeleteSCIMGroup(strings.TrimSpace(r.PathValue("id"))); err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	w.WriteHeader(204)
}
