package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Issue #22: endpoints pass only if they are listed.
func TestPolicyEndpointAllowlist(t *testing.T) {
	body := map[string]any{"name": "x"}
	for _, tc := range []struct {
		method, path string
		pass         bool
	}{
		{"GET", "/api/", true},
		{"GET", "/api/tags/", true},
		{"GET", "/api/tags/110/", true},
		{"GET", "/api/correspondents/", true},
		{"POST", "/api/correspondents/", true},
		{"PATCH", "/api/document_types/1/", true},
		{"DELETE", "/api/document_types/1/", true},
		{"GET", "/api/custom_fields/203/", true},
		{"GET", "/api/storage_paths/1/", true},
		{"PATCH", "/api/storage_paths/1/", true}, // the name
		{"POST", "/api/saved_views/", true},
		{"GET", "/api/documents/next_asn/", true},
		{"GET", "/api/statistics/", true},
		{"GET", "/api/status/", true},
		{"GET", "/api/ui_settings/", true},
		{"GET", "/api/remote_version/", true},
		{"GET", "/api/tasks/", true},
		{"GET", "/api/tasks/7/", true},
		{"GET", "/api/tasks/summary/", true},
		{"POST", "/api/tasks/acknowledge/", true},
		{"GET", "/api/users/", true},
		{"GET", "/api/mail_rules/", true},
		{"GET", "/api/processed_mail/1/", true},
		{"DELETE", "/api/share_links/5/", true},

		// Credentials.
		{"GET", "/api/profile/", false},
		{"PATCH", "/api/profile/", false},
		{"POST", "/api/profile/generate_auth_token/", false},
		{"POST", "/api/token/", false},
		{"GET", "/api/auth/headless/", false},
		{"GET", "/api/oauth/callback/", false},
		// Ways to send documents or their text elsewhere.
		{"GET", "/api/workflows/", false},
		{"POST", "/api/workflows/", false},
		{"PATCH", "/api/workflow_actions/5/", false},
		{"GET", "/api/workflow_actions/5/", false},
		{"POST", "/api/workflow_triggers/", false},
		{"GET", "/api/config/", false},
		{"PATCH", "/api/config/1/", false},
		{"GET", "/api/logs/", false},
		{"GET", "/api/logs/paperless/", false},
		{"POST", "/api/mail_accounts/", false},
		{"POST", "/api/mail_accounts/test/", false},
		{"POST", "/api/mail_accounts/1/process/", false},
		{"POST", "/api/mail_rules/", false},
		{"POST", "/api/processed_mail/bulk_delete/", false},
		{"POST", "/api/users/", false},
		{"PATCH", "/api/users/1/", false},
		{"POST", "/api/users/1/deactivate_totp/", false},
		{"PATCH", "/api/groups/1/", false},
		{"POST", "/api/ui_settings/", false},
		// Unknown, or known in another form.
		{"GET", "/api/schema/", false},
		{"GET", "/api/a_future_endpoint/", false},
		{"POST", "/api/a_future_endpoint/", false},
		{"GET", "/api/correspondents/1/a_future_action/", false},
		{"GET", "/api/correspondents/a_future_action/", false},
		{"POST", "/api/correspondents/1/", false},
		{"DELETE", "/api/correspondents/", false},
		{"GET", "/api/documents/a_future_action/", false},
		{"POST", "/api/documents/", false},
		{"POST", "/api/documents/next_asn/", false},
		{"POST", "/api/statistics/", false},
		{"HEAD", "/api/tags/", false},
		{"OPTIONS", "/api/tags/", false},
		{"HEAD", "/api/documents/", false},
		{"HEAD", "/api/documents/2/", false},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			fp := newFakePaperless(t)
			var b any
			if isWriteMethod(tc.method) && tc.method != "DELETE" {
				b = body
			}
			status, data := send(t, fp.policyClient(t), tc.method, tc.path, b, "")
			if tc.pass {
				assertPassed(t, fp, status, data, tc.method, tc.path)
			} else if status != http.StatusForbidden || fp.received(tc.method, tc.path) {
				t.Errorf("status %d, forwarded %v; want it refused", status, fp.received(tc.method, tc.path))
			}
		})
	}
}

// Issue #25: a matching rule would tell what new documents contain.
func TestPolicyMatchingRules(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       map[string]any
		wantReason string // empty: passes
	}{
		{"plain", map[string]any{"name": "x"}, ""},
		{"none", map[string]any{"name": "x", "matching_algorithm": 0, "match": ""}, ""},
		{"none as string", map[string]any{"name": "x", "matching_algorithm": "0", "match": nil}, ""},
		{"any without match", map[string]any{"name": "x", "matching_algorithm": 1}, "matching_algorithm must be none"},
		{"regex", map[string]any{"name": "x", "matching_algorithm": 4, "match": "DE12.*"}, "matching rules (match) are not allowed"},
		{"auto", map[string]any{"name": "x", "matching_algorithm": 6}, "matching_algorithm must be none"},
		{"null", map[string]any{"name": "x", "matching_algorithm": nil}, "matching_algorithm must be none"},
		{"match without algorithm", map[string]any{"name": "x", "match": "iban"}, "matching rules (match) are not allowed"},
		{"match in another type", map[string]any{"name": "x", "match": []string{"iban"}}, "matching rules (match) are not allowed"},
	} {
		for _, kind := range []string{"tags", "correspondents", "document_types", "storage_paths"} {
			for _, target := range []struct{ method, path string }{{"POST", "/api/" + kind + "/"}, {"PATCH", "/api/" + kind + "/110/"}} {
				t.Run(tc.name+" "+target.method+" "+kind, func(t *testing.T) {
					fp := newFakePaperless(t)
					status, data := send(t, fp.policyClient(t), target.method, target.path, tc.body, "")
					if tc.wantReason == "" {
						assertPassed(t, fp, status, data, target.method, target.path)
					} else {
						assertBlocked(t, fp, status, data, target.method, target.path, tc.wantReason)
					}
				})
			}
		}
	}
	fp := newFakePaperless(t)
	c := fp.policyClient(t)
	status, data := send(t, c, "POST", "/api/correspondents/", []byte("name=x&match=iban&matching_algorithm=1"), "application/x-www-form-urlencoded")
	assertBlocked(t, fp, status, data, "POST", "/api/correspondents/", "must be a JSON object")
	status, data = send(t, c, "POST", "/api/storage_paths/", map[string]any{"name": "x", "path": "{{ document.content }}"}, "")
	assertBlocked(t, fp, status, data, "POST", "/api/storage_paths/", "storage path templates may not be set")
}

// The create tools still work without naming a matching algorithm: their
// default is "none" with the policy filter on, and "auto" without.
func TestPolicyCreateToolsDefaultToNoMatching(t *testing.T) {
	for _, tool := range []string{"tag_create", "correspondent_create", "document_type_create"} {
		fp := newFakePaperless(t)
		bodies := map[string][]byte{}
		capture := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			var buf bytes.Buffer
			if req.Body != nil {
				if _, err := buf.ReadFrom(req.Body); err != nil {
					return nil, err
				}
			}
			bodies[req.Method] = buf.Bytes()
			return syntheticResponse(req, http.StatusCreated, http.Header{"Content-Type": {"application/json"}}, []byte(`{"id":9}`)), nil
		})
		for name, tc := range map[string]struct {
			client *Client
			want   string
		}{
			"on":  {NewClient(fp.srv.URL, "test-token", WithTransport(capture), WithoutAutoMatching()), "0"},
			"off": {NewClient(fp.srv.URL, "test-token", WithTransport(capture)), "6"},
		} {
			callToolRPC(t, tc.client, tool, map[string]any{"name": "x"})
			var sent map[string]json.Number
			_ = json.Unmarshal(bytes.ReplaceAll(bodies["POST"], []byte(`"name":"x"`), []byte(`"name":1`)), &sent)
			if sent["matching_algorithm"].String() != tc.want {
				t.Errorf("%s, policy %s: sent %s, want matching_algorithm %s", tool, name, bodies["POST"], tc.want)
			}
		}
		if out := callToolRPC(t, fp.policyClient(t), tool, map[string]any{"name": "x"}); strings.Contains(out, `"isError":true`) {
			t.Errorf("%s fails with the policy filter on: %s", tool, out)
		}
	}
}
