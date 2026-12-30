package main

import (
	"net/http"
	"strings"
)

// The policy filter forwards only endpoints it knows. The rules in
// checkRequest decide about documents and the objects around them; everything
// that passes them must also be named here. An endpoint that a later
// paperless-ngx version adds is refused until someone has looked at it.

// policyCollections are the endpoints of the form /api/<name>/ and
// /api/<name>/<id>/ that may be read, and whether they may also be written.
//
// Left out on purpose:
//   - profile, token, auth, oauth: hold or issue credentials
//   - workflows, workflow_triggers, workflow_actions: an action can mail a
//     document or send it to a web address, and its webhook headers can hold
//     credentials
//   - config: system settings, such as which AI service gets document text
//   - logs: paperless-ngx logs the text that a matching rule found
var policyCollections = map[string]bool{
	"tags":               true,
	"correspondents":     true,
	"document_types":     true,
	"custom_fields":      true,
	"storage_paths":      true, // but not their template, see checkMatchingWrite
	"saved_views":        true,
	"share_links":        true,
	"share_link_bundles": true, // writes are refused by checkRequest
	"tasks":              false,
	"users":              false,
	"groups":             false,
	"mail_accounts":      false,
	"mail_rules":         false,
	"processed_mail":     false,
}

// policyEndpoints are the further method and path combinations that pass.
var policyEndpoints = map[string]bool{
	"GET search":              true, // its documents are replaced, see replaceSearchDocuments
	"GET statistics":          true,
	"GET status":              true,
	"GET ui_settings":         true,
	"GET remote_version":      true,
	"GET trash":               true,
	"POST trash":              true,
	"GET tasks/active":        true,
	"GET tasks/summary":       true,
	"GET tasks/status_counts": true,
	"POST tasks/acknowledge":  true,
	"POST tasks/run":          true, // classifier, sanity check and AI index only
	"POST bulk_edit_objects":  true,
}

// knownEndpoint reports whether the policy filter forwards requests to an
// endpoint. HEAD and OPTIONS are never used here and refused: the length of a
// HEAD answer would tell something about text the filter removes.
func knownEndpoint(method string, segs []string) bool {
	if method != http.MethodGet && !isWriteMethod(method) {
		return false
	}
	if len(segs) == 0 {
		return method == http.MethodGet
	}
	if segs[0] == "documents" {
		return true // checkDocuments knows the paths below it
	}
	if policyEndpoints[method+" "+strings.Join(segs, "/")] {
		return true
	}
	writable, ok := policyCollections[segs[0]]
	if !ok || len(segs) > 2 || (method != http.MethodGet && !writable) {
		return false
	}
	if len(segs) == 1 {
		return method == http.MethodGet || method == http.MethodPost
	}
	_, isID := parseID(segs[1])
	return isID && method != http.MethodPost
}

// checkMatchingWrite applies the rules to creating or changing an object with
// a matching rule: a tag, correspondent, document type or storage path.
// paperless-ngx compares the rule with the text of new documents and assigns
// the object when it fits, which stays visible in every tier. A rule would
// therefore tell what the text of a hidden document contains. "auto" is
// refused too: the classifier learns it from document text.
func (t *policyTransport) checkMatchingWrite(req *http.Request, kind string, body []byte) *http.Response {
	if req.Method == http.MethodDelete {
		return nil
	}
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object")
	}
	if v, has := obj["match"]; has && v != nil {
		if s, ok := v.(string); !ok || trimName(s) != "" {
			return t.block(req, "matching rules (match) are not allowed: they would show what the text of other documents contains")
		}
	}
	// Left out, paperless-ngx uses "any", which matches nothing without match.
	if v, has := obj["matching_algorithm"]; has {
		if n, ok := asInt(v); !ok || n != 0 {
			return t.block(req, "matching_algorithm must be none (0): assigning by document text would show what the text of other documents contains")
		}
	}
	if _, has := obj["path"]; has && kind == "storage_paths" {
		return t.block(req, "storage path templates may not be set: a template can write document text into file names")
	}
	return nil
}
