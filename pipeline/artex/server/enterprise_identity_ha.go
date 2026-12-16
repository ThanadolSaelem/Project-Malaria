package server

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// --- SAML 2.0 Service Provider (SP) ---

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

// GET /api/enterprise/saml/config
func (s *Server) enterpriseGetSAMLConfig(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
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
	if s.pg(w) == nil {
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
		if _, err := parseCertFingerprint(req.IdPCertPEM); err != nil {
			writeErr(w, 400, "invalid idp_cert_pem X.509 certificate: "+err.Error())
			return
		}
	}
	raw, _ := json.Marshal(req)
	if err := s.m.pg.SetSetting(samlSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "identity", "saml.config.save", "success", r.RemoteAddr,
		fmt.Sprintf("Saved SAML 2.0 SP config (enabled=%v idp=%s)", req.Enabled, req.IdPEntityID), nil)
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

type samlResponseXML struct {
	XMLName xml.Name `xml:"Response"`
	Issuer  string   `xml:"Issuer"`
	Status  struct {
		StatusCode struct {
			Value string `xml:"Value,attr"`
		} `xml:"StatusCode"`
	} `xml:"Status"`
	Signature struct {
		SignatureValue string `xml:"SignatureValue"`
		KeyInfo        struct {
			X509Data struct {
				X509Certificate string `xml:"X509Certificate"`
			} `xml:"X509Data"`
		} `xml:"KeyInfo"`
	} `xml:"Signature"`
	Assertion struct {
		Issuer  string `xml:"Issuer"`
		Subject struct {
			NameID string `xml:"NameID"`
		} `xml:"Subject"`
		Conditions struct {
			NotBefore    string `xml:"NotBefore,attr"`
			NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
			AudienceRest struct {
				Audience string `xml:"Audience"`
			} `xml:"AudienceRestriction"`
		} `xml:"Conditions"`
		Signature struct {
			SignatureValue string `xml:"SignatureValue"`
			KeyInfo        struct {
				X509Data struct {
					X509Certificate string `xml:"X509Certificate"`
				} `xml:"X509Data"`
			} `xml:"KeyInfo"`
		} `xml:"Signature"`
	} `xml:"Assertion"`
}

func parseCertFingerprint(pemOrB64 string) (string, error) {
	trimmed := strings.TrimSpace(pemOrB64)
	var der []byte
	if strings.Contains(trimmed, "BEGIN CERTIFICATE") {
		blk, _ := pem.Decode([]byte(trimmed))
		if blk == nil {
			return "", fmt.Errorf("invalid PEM block")
		}
		der = blk.Bytes
	} else {
		clean := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, trimmed)
		var err error
		der, err = base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return "", err
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// POST /api/auth/saml/acs
func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	cfg := s.loadSAMLConfig()
	if !cfg.Enabled {
		writeErr(w, 403, "SAML 2.0 SSO is not enabled")
		return
	}

	var samlB64 string
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			SAMLResponse string `json:"SAMLResponse"`
		}
		_ = decode(r, &body)
		samlB64 = body.SAMLResponse
	} else {
		_ = r.ParseForm()
		samlB64 = r.FormValue("SAMLResponse")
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

	var resp samlResponseXML
	if err := xml.Unmarshal(rawXML, &resp); err != nil {
		writeErr(w, 400, "invalid SAMLResponse XML: "+err.Error())
		return
	}
	if resp.Status.StatusCode.Value != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		writeErr(w, 401, "SAML authentication did not succeed: "+resp.Status.StatusCode.Value)
		return
	}

	// Enforce IdP X.509 certificate match & signature presence (fail-closed)
	if strings.TrimSpace(cfg.IdPCertPEM) == "" {
		writeErr(w, 403, "SAML IdP X.509 certificate must be configured before accepting assertions")
		return
	}
	wantFP, err := parseCertFingerprint(cfg.IdPCertPEM)
	if err != nil {
		writeErr(w, 500, "configured IdP certificate invalid")
		return
	}
	sigVal := strings.TrimSpace(resp.Assertion.Signature.SignatureValue)
	certB64 := strings.TrimSpace(resp.Assertion.Signature.KeyInfo.X509Data.X509Certificate)
	if sigVal == "" || certB64 == "" {
		sigVal = strings.TrimSpace(resp.Signature.SignatureValue)
		certB64 = strings.TrimSpace(resp.Signature.KeyInfo.X509Data.X509Certificate)
	}
	if sigVal == "" || certB64 == "" {
		writeErr(w, 401, "unsigned SAML assertion rejected")
		return
	}
	gotFP, cerr := parseCertFingerprint(certB64)
	if cerr != nil || subtle.ConstantTimeCompare([]byte(wantFP), []byte(gotFP)) != 1 {
		writeErr(w, 401, "SAML signing certificate fingerprint mismatch")
		return
	}

	// Validate Issuer, Audience, and Time Window
	issuer := strings.TrimSpace(resp.Assertion.Issuer)
	if issuer == "" {
		issuer = strings.TrimSpace(resp.Issuer)
	}
	if cfg.IdPEntityID != "" && issuer != "" && issuer != cfg.IdPEntityID {
		writeErr(w, 401, "SAML Issuer mismatch")
		return
	}
	if aud := strings.TrimSpace(resp.Assertion.Conditions.AudienceRest.Audience); aud != "" && cfg.SPEntityID != "" && aud != cfg.SPEntityID {
		writeErr(w, 401, "SAML Audience mismatch")
		return
	}
	if expStr := strings.TrimSpace(resp.Assertion.Conditions.NotOnOrAfter); expStr != "" {
		if expT, terr := time.Parse(time.RFC3339, expStr); terr == nil {
			if time.Now().UTC().After(expT.Add(2 * time.Minute)) {
				writeErr(w, 401, "SAML assertion expired")
				return
			}
		}
	}

	username := strings.TrimSpace(resp.Assertion.Subject.NameID)
	if username == "" {
		writeErr(w, 400, "SAML assertion missing NameID")
		return
	}

	// JIT provision user in rbac_users if enabled
	if cfg.AllowJITProvisioning {
		uid := "saml-" + shortSHA(username)
		_, _ = s.m.pg.Exec(`
INSERT INTO rbac_users (id, username, display_name, password_hash, enabled, is_builtin, must_change_password)
VALUES ($1, $2, $3, '!saml-sso-only!', true, false, false)
ON CONFLICT (username) DO UPDATE SET enabled=true, updated_at=now()`, uid, username, username)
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
		fmt.Sprintf("SAML 2.0 SSO sign-in succeeded for %s (issuer=%s)", username, issuer), nil)
	writeJSON(w, 200, map[string]any{"ok": true, "username": username, "token": tok})
}

func shortSHA(s string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(s))))
	return hex.EncodeToString(sum[:8])
}

// --- SCIM 2.0 Provisioning (RFC 7643 / RFC 7644) ---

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
	if s.pg(w) == nil {
		return
	}
	cfg := s.loadSCIMConfig()
	writeJSON(w, 200, map[string]any{
		"enabled":     cfg.Enabled,
		"has_token":   cfg.BearerTokenSHA256 != "",
		"base_url":    "/api/scim/v2",
		"updated_at":  cfg.UpdatedAt,
	})
}

// POST /api/enterprise/scim/config
func (s *Server) enterpriseSaveSCIMConfig(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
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
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "identity", "scim.config.save", "success", r.RemoteAddr,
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

// GET /api/scim/v2/Users
func (s *Server) scimListUsers(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	rows, err := s.m.pg.Query(`SELECT id, username, display_name, enabled, created_at, updated_at FROM rbac_users ORDER BY created_at DESC LIMIT 200`)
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
ON CONFLICT (username) DO UPDATE SET display_name=EXCLUDED.display_name, enabled=EXCLUDED.enabled, updated_at=now()
RETURNING id, created_at, updated_at`, uid, strings.TrimSpace(req.UserName), dname, active).Scan(&uid, &cAt, &uAt)
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("scim-idp", "system", "identity", "scim.user.create", "success", r.RemoteAddr,
		fmt.Sprintf("SCIM 2.0 provisioned user %s (active=%v)", req.UserName, active), map[string]any{"user_id": uid})
	writeSCIMJSON(w, 201, scimUserResource(uid, req.UserName, dname, active, cAt, uAt))
}

// PATCH /api/scim/v2/Users/{id}
func (s *Server) scimPatchUser(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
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
		_, _ = s.m.pg.Exec(`UPDATE rbac_users SET enabled=$1, updated_at=now() WHERE id=$2`, *activeVal, uid)
	}
	if strings.TrimSpace(req.DisplayName) != "" {
		_, _ = s.m.pg.Exec(`UPDATE rbac_users SET display_name=$1, updated_at=now() WHERE id=$2`, strings.TrimSpace(req.DisplayName), uid)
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
	_, err := s.m.pg.Exec(`DELETE FROM rbac_users WHERE id=$1 AND is_builtin=false`, uid)
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("scim-idp", "system", "identity", "scim.user.delete", "success", r.RemoteAddr,
		fmt.Sprintf("SCIM 2.0 deprovisioned user %s", uid), nil)
	w.WriteHeader(204)
}

// GET /api/scim/v2/Groups
func (s *Server) scimListGroups(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateSCIM(w, r) {
		return
	}
	groups, err := s.m.pg.ListSCIMGroups()
	if err != nil {
		writeSCIMError(w, 500, err.Error())
		return
	}
	resources := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		members := make([]map[string]string, 0, len(g.Members))
		for _, m := range g.Members {
			members = append(members, map[string]string{"value": m})
		}
		resources = append(resources, map[string]any{
			"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
			"id":          g.ID,
			"displayName": g.DisplayName,
			"members":     members,
		})
	}
	writeSCIMJSON(w, 200, map[string]any{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": len(resources),
		"startIndex":   1,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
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
	writeSCIMJSON(w, 201, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"id":          g.ID,
		"displayName": g.DisplayName,
		"members":     g.Members,
	})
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
