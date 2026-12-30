package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// policyTransport is the http.RoundTripper that enforces the policy filter.
// It sits under both of Client's HTTP clients, so every Paperless request passes through
// it. Rules run before a request is forwarded (a blocked request is never
// sent) and after the response returns (document text is removed from JSON
// bodies of documents outside the full tier).
//
// Lookups the rules need (a document's tags, the tag hierarchy) go straight
// to the base transport. They are never cached, so a tag change is effective
// on the next request.
type policyTransport struct {
	pol     *policy
	base    http.RoundTripper
	baseURL string // PAPERLESS_URL without a trailing slash
	scheme  string
	host    string
	prefix  string // path of PAPERLESS_URL, e.g. "" or "/paperless"
}

// lookupChunkSize bounds the number of IDs in one batch tier lookup, keeping
// the query string short.
const lookupChunkSize = 100

// newPolicyTransport returns the policy transport for the Paperless instance
// at baseURL, forwarding allowed requests to base.
func newPolicyTransport(pol *policy, base http.RoundTripper, baseURL string) (*policyTransport, error) {
	trimmed := strings.TrimRight(baseURL, "/")
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("policy: PAPERLESS_URL must be an absolute URL such as https://paperless.example.com")
	}
	return &policyTransport{
		pol:     pol,
		base:    base,
		baseURL: trimmed,
		scheme:  strings.ToLower(u.Scheme),
		host:    strings.ToLower(u.Host),
		prefix:  strings.TrimRight(u.EscapedPath(), "/"),
	}, nil
}

// RoundTrip implements http.RoundTripper.
func (t *policyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	segs, reason := t.route(req)
	if reason != "" {
		if req.Body != nil {
			req.Body.Close()
		}
		return t.block(req, "%s", reason), nil
	}

	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("policy: read request body: %w", err)
		}
		body = b
	}

	resp, err := t.checkRequest(req, segs, body)
	if err != nil || resp != nil {
		return resp, err
	}

	if t.pol.restrictedView != nil && len(segs) > 0 {
		if resp, err := t.checkRestricted(req, segs, body); err != nil || resp != nil {
			return resp, err
		}
	}
	out := req.Clone(req.Context())
	var left leftOut
	if len(segs) > 0 && segs[0] == "documents" && req.URL.RawQuery != "" {
		left, resp, err = t.rewriteQuery(req, segs, out.URL)
		if err != nil || resp != nil {
			return resp, err
		}
	}
	if body != nil {
		out.Body = io.NopCloser(bytes.NewReader(body))
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		out.ContentLength = int64(len(body))
	}
	resp, err = t.base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	return t.filterResponse(req, segs, resp, left)
}

// leftOut says which documents a changed list request leaves out.
type leftOut struct {
	restricted bool // restricted documents
	metadata   bool // everything outside the full tier
}

// rewriteQuery changes the query of a document request where the filter needs
// it: a list request leaves out the documents it may not tell about, and a
// response always names the ID and tags of its documents.
func (t *policyTransport) rewriteQuery(req *http.Request, segs []string, out *url.URL) (left leftOut, blocked *http.Response, err error) {
	params, parseErr := url.ParseQuery(req.URL.RawQuery)
	if parseErr != nil {
		return left, t.block(req, "the query string is malformed"), nil
	}
	if len(segs) == 1 {
		if t.pol.restrictedView != nil {
			left.restricted, blocked, err = t.restrictList(req, params)
			if err != nil || blocked != nil {
				return left, blocked, err
			}
		}
		left.metadata, blocked, err = t.limitTextSearch(req, params)
		if err != nil || blocked != nil {
			return left, blocked, err
		}
	}
	completeFields(params)
	// Always sent as read here, so paperless-ngx can't read it differently.
	out.RawQuery = params.Encode()
	return left, nil, nil
}

// route checks that req goes to the configured Paperless API and returns its
// path segments below /api/. Anything else is refused: another host (for
// example after a redirect), a path outside /api/, or a path with encoded
// characters or dot segments that the server might resolve differently than
// the rules below read it.
func (t *policyTransport) route(req *http.Request) ([]string, string) {
	if req.URL.Opaque != "" || !strings.EqualFold(req.URL.Scheme, t.scheme) || !strings.EqualFold(req.URL.Host, t.host) {
		return nil, "requests may only go to the Paperless instance in PAPERLESS_URL"
	}
	path := req.URL.EscapedPath()
	if strings.ContainsAny(path, "%\\") {
		return nil, "the request path contains characters the policy filter does not accept"
	}
	rest, ok := strings.CutPrefix(path, t.prefix+"/api/")
	if !ok {
		return nil, "only the Paperless REST API under /api/ is reachable"
	}
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return nil, ""
	}
	segs := strings.Split(rest, "/")
	for _, s := range segs {
		// A dot can also start a DRF format suffix ("616.json"), which would
		// slip past the endpoint and ID matches below.
		if s == "" || strings.Contains(s, ".") {
			return nil, "the request path is malformed"
		}
	}
	return segs, ""
}

// checkRequest applies the request rules, then refuses every endpoint that
// isn't known. It returns a response when the request must not be forwarded
// (blocked, or a 404 from a tier lookup), or nil to forward it.
func (t *policyTransport) checkRequest(req *http.Request, segs []string, body []byte) (*http.Response, error) {
	if resp, err := t.checkRules(req, segs, body); err != nil || resp != nil {
		return resp, err
	}
	if !knownEndpoint(req.Method, segs) {
		return t.block(req, "%s /api/%s is not allowed by the policy filter", req.Method, strings.Join(segs, "/")), nil
	}
	return nil, nil
}

// checkRules applies the rules for the endpoints that have some.
func (t *policyTransport) checkRules(req *http.Request, segs []string, body []byte) (*http.Response, error) {
	if len(segs) == 0 {
		return nil, nil
	}
	write := isWriteMethod(req.Method)
	switch segs[0] {
	case "documents":
		return t.checkDocuments(req, segs[1:], body)
	case "tags":
		switch {
		case len(segs) == 1 && req.Method == http.MethodPost:
			return t.checkTagWrite(req, 0, body)
		case len(segs) >= 2 && write:
			id, ok := parseID(segs[1])
			if !ok {
				return t.block(req, "the request path is malformed"), nil
			}
			return t.checkTagWrite(req, id, body)
		}
	case "correspondents", "document_types":
		if write {
			return t.checkMatchingWrite(req, segs[0], body), nil
		}
	case "search":
		if len(segs) > 1 {
			return t.block(req, "autocomplete is not allowed: it suggests words from the text of all documents"), nil
		}
	case "custom_fields":
		if write {
			return t.checkCustomFieldWrite(req, segs[1:], body), nil
		}
	case "bulk_edit_objects":
		if write {
			return t.checkBulkEditObjects(req, body)
		}
	case "storage_paths":
		if len(segs) >= 2 && segs[1] == "test" {
			return t.block(req, "testing storage paths is not allowed: the template can read document content"), nil
		}
		if write {
			return t.checkMatchingWrite(req, segs[0], body), nil
		}
	case "share_link_bundles":
		if write {
			return t.block(req, "creating or changing share link bundles is not allowed"), nil
		}
	case "share_links":
		// Deleting a link only takes access away.
		if write && req.Method != http.MethodDelete {
			return t.checkShareLinkWrite(req, len(segs) == 1, body)
		}
	case "ocr_templates":
		// Paperless 3.6+: the test and page image actions return document
		// text, and a template writes it into titles and custom fields.
		return t.block(req, "OCR templates are not allowed: they read document text"), nil
	}
	return nil, nil
}

// checkDocuments applies the rules for /api/documents/….
func (t *policyTransport) checkDocuments(req *http.Request, rest []string, body []byte) (*http.Response, error) {
	if len(rest) == 0 {
		if req.Method != http.MethodGet {
			return t.block(req, "%s on the document list is not allowed", req.Method), nil
		}
		return nil, nil
	}
	id, isDoc := parseID(rest[0])
	if !isDoc {
		if resp := t.checkSelection(req, rest[0], body); resp != nil {
			return resp, nil
		}
		switch rest[0] {
		case "email":
			return t.block(req, "emailing documents is not allowed"), nil
		case "chat":
			return t.block(req, "the document chat is not allowed: it answers from document text"), nil
		case "merge", "edit_pdf", "remove_password", "merge_as_versions":
			return t.block(req, "%s is not allowed: it can move file content between documents", rest[0]), nil
		case "bulk_download":
			return t.checkBulkDownload(req, body)
		case "bulk_edit":
			return t.checkBulkEdit(req, body)
		case "post_document":
			return t.checkUpload(req, body)
		case "rotate", "reprocess", "delete":
			return nil, nil
		case "selection_data":
			return t.checkSelectionData(req, body), nil
		case "next_asn":
			if req.Method == http.MethodGet && len(rest) == 1 {
				return nil, nil
			}
		}
		// Anything else, such as run_zone_ocr of Paperless 3.6+ (it writes
		// document text into custom fields, protected ones included).
		return t.block(req, "this document action is not allowed by the policy filter"), nil
	}

	if len(rest) == 1 {
		switch req.Method {
		case http.MethodGet, http.MethodDelete:
			// GET responses are filtered by their own tags; deleting moves the
			// document to the trash and returns no text.
			return nil, nil
		case http.MethodPatch, http.MethodPut:
			return t.checkDocumentWrite(req, id, body)
		default:
			return t.block(req, "%s on a document is not allowed", req.Method), nil
		}
	}

	switch rest[1] {
	case "metadata", "notes", "share_links":
		return nil, nil
	case "email":
		return t.block(req, "emailing documents is not allowed"), nil
	case "run-zone-ocr":
		return t.block(req, "running OCR templates is not allowed: they can write protected custom fields"), nil
	}
	// download, preview, thumb, history, suggestions, ai_suggestions and any
	// action not named above: only the full tier.
	state, resp, err := t.lookupDocument(req, id, false)
	if err != nil || resp != nil {
		return resp, err
	}
	if tr := t.pol.tierOf(state.tags); tr != tierFull {
		return t.block(req, "full text is not available for document %d (tier: %s)", id, tr), nil
	}
	return nil, nil
}

// checkSelection refuses document actions that select documents by filter
// instead of by ID. Since API v10, bulk_edit, bulk_download, rotate, delete and
// reprocess accept "all": true with optional "filters" and
// "excluded_documents"; the filter checks the IDs a request names, so such a
// selection is refused outright. The body must be a JSON object: Paperless
// also parses form data, which could carry "all" unseen. selection_data only
// returns counts and post_document is a multipart upload, so both are left to
// their own rules.
func (t *policyTransport) checkSelection(req *http.Request, action string, body []byte) *http.Response {
	if req.Method != http.MethodPost || action == "selection_data" || action == "post_document" {
		return nil
	}
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object")
	}
	if all, has := obj["all"]; has && all != nil && all != false {
		return t.block(req, "selecting documents by filter (all) is not allowed: list the documents by ID")
	}
	for _, key := range []string{"filters", "excluded_documents"} {
		if v, has := obj[key]; has && v != nil {
			return t.block(req, "selecting documents by filter (%s) is not allowed: list the documents by ID", key)
		}
	}
	return nil
}

// checkDocumentWrite applies rule 2 to PATCH and PUT on a document. The text
// may only be replaced where it may also be read.
func (t *policyTransport) checkDocumentWrite(req *http.Request, id int, body []byte) (*http.Response, error) {
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	if _, has := obj["owner"]; has {
		return t.block(req, "changing the owner of a document is not allowed"), nil
	}
	if _, has := obj["set_permissions"]; has {
		return t.block(req, "changing the permissions of a document is not allowed"), nil
	}
	if v, has := obj["remove_inbox_tags"]; has && v != nil && v != false {
		return t.block(req, "remove_inbox_tags is not allowed: send the new tags instead"), nil
	}
	newTags, hasTags := obj["tags"]
	newFields, hasFields := obj["custom_fields"]
	_, hasContent := obj["content"]
	if !hasTags && !hasFields && !hasContent {
		return nil, nil
	}

	state, resp, err := t.lookupDocument(req, id, hasFields)
	if err != nil || resp != nil {
		return resp, err
	}
	if tr := t.pol.tierOf(state.tags); hasContent && tr != tierFull {
		return t.block(req, "the text (content) of document %d may not be changed (tier: %s)", id, tr), nil
	}

	if hasTags {
		requested, ok := asIntList(newTags)
		if !ok {
			return t.block(req, "tags must be a list of tag IDs"), nil
		}
		h, resp, err := t.lookupHierarchy(req)
		if err != nil || resp != nil {
			return resp, err
		}
		current := setOf(state.tags)
		final := h.finalTags(state.tags, requested)
		for _, p := range sortedKeys(t.pol.protectedTags) {
			switch {
			case current[p] && !final[p]:
				return t.block(req, "protected tag %s may not be removed from document %d (send the document's current protected tags unchanged)", t.pol.tagLabel(p), id), nil
			case !current[p] && final[p]:
				return t.block(req, "protected tag %s may not be added to document %d (directly or as the parent of an added tag)", t.pol.tagLabel(p), id), nil
			}
		}
	}

	if hasFields {
		incoming, ok := customFieldValues(newFields)
		if !ok {
			return t.block(req, "custom_fields must be a list of {\"field\": id, \"value\": …} objects"), nil
		}
		current, ok := customFieldValues(state.customFields)
		if !ok {
			return t.block(req, "could not read the current custom fields of document %d", id), nil
		}
		for _, f := range sortedKeys(t.pol.protectedFields) {
			cur, hasCur := current[f]
			inc, hasInc := incoming[f]
			switch {
			case hasCur && !hasInc:
				return t.block(req, "protected custom field %s may not be removed from document %d (custom_fields replaces all of a document's fields: include it with its current value)", t.pol.fieldLabel(f), id), nil
			case !hasCur && hasInc:
				return t.block(req, "protected custom field %s may not be added to document %d", t.pol.fieldLabel(f), id), nil
			case hasCur && !jsonEqual(cur, inc):
				return t.block(req, "protected custom field %s of document %d may not be changed", t.pol.fieldLabel(f), id), nil
			}
		}
	}
	return nil, nil
}

// checkBulkEdit applies the rules for POST /api/documents/bulk_edit/.
// Methods not named here are blocked, so methods added by later Paperless
// versions fail closed.
func (t *policyTransport) checkBulkEdit(req *http.Request, body []byte) (*http.Response, error) {
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	method, _ := obj["method"].(string)
	params := map[string]any{}
	if p, has := obj["parameters"]; has && p != nil {
		if params, ok = p.(map[string]any); !ok {
			return t.block(req, "bulk_edit parameters must be a JSON object"), nil
		}
	}

	switch method {
	case "set_correspondent", "set_document_type", "set_storage_path", "rotate", "reprocess", "delete":
		return nil, nil
	case "set_permissions", "run_workflow":
		return t.block(req, "bulk_edit method %s is not allowed", method), nil
	case "merge", "split", "delete_pages", "edit_pdf", "remove_password":
		return t.block(req, "bulk_edit method %s is not allowed: it can move file content between documents", method), nil
	case "add_tag", "remove_tag":
		tag, ok := asInt(params["tag"])
		if !ok {
			return t.block(req, "bulk_edit %s needs parameters.tag as a tag ID", method), nil
		}
		if method == "add_tag" {
			return t.checkTagsAdded(req, []int{tag})
		}
		return t.checkTagsRemoved(req, []int{tag})
	case "modify_tags":
		add, okAdd := optionalIntList(params["add_tags"])
		remove, okRemove := optionalIntList(params["remove_tags"])
		if !okAdd || !okRemove {
			return t.block(req, "bulk_edit modify_tags needs add_tags and remove_tags as lists of tag IDs"), nil
		}
		if resp, err := t.checkTagsAdded(req, add); err != nil || resp != nil {
			return resp, err
		}
		return t.checkTagsRemoved(req, remove)
	case "modify_custom_fields":
		for _, key := range []string{"add_custom_fields", "remove_custom_fields"} {
			ids, ok := customFieldIDs(params[key])
			if !ok {
				return t.block(req, "bulk_edit modify_custom_fields: %s is not a list or object of custom field IDs", key), nil
			}
			for _, id := range ids {
				if t.pol.protectedFields[id] {
					return t.block(req, "custom field %s is protected and may not be set or removed", t.pol.fieldLabel(id)), nil
				}
			}
		}
		return nil, nil
	}
	return t.block(req, "bulk_edit method %q is not allowed by the policy filter", method), nil
}

// checkTagsAdded blocks adding tags that are protected or that would bring a
// protected ancestor along.
func (t *policyTransport) checkTagsAdded(req *http.Request, tags []int) (*http.Response, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	h, resp, err := t.lookupHierarchy(req)
	if err != nil || resp != nil {
		return resp, err
	}
	if p, found := firstProtected(h.withAncestors(tags), t.pol.protectedTags); found {
		return t.block(req, "protected tag %s may not be added (directly or as the parent of an added tag)", t.pol.tagLabel(p)), nil
	}
	return nil, nil
}

// checkTagsRemoved blocks removing tags that are protected or that would take
// a protected descendant along.
func (t *policyTransport) checkTagsRemoved(req *http.Request, tags []int) (*http.Response, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	h, resp, err := t.lookupHierarchy(req)
	if err != nil || resp != nil {
		return resp, err
	}
	if p, found := firstProtected(h.withDescendants(tags), t.pol.protectedTags); found {
		return t.block(req, "protected tag %s may not be removed (directly or as the child of a removed tag)", t.pol.tagLabel(p)), nil
	}
	return nil, nil
}

// checkUpload applies rule 2 to POST /api/documents/post_document/: the
// upload may not set protected tags (or tags below them) or protected
// custom fields.
func (t *policyTransport) checkUpload(req *http.Request, body []byte) (*http.Response, error) {
	mediaType, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return t.block(req, "document uploads must be multipart/form-data"), nil
	}
	var tags []int
	links := linkChanges{}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return t.block(req, "the upload form could not be read"), nil
		}
		name := part.FormName()
		if name != "tags" && name != "custom_fields" {
			part.Close()
			continue
		}
		value, err := io.ReadAll(part)
		part.Close()
		if err != nil {
			return t.block(req, "the upload form could not be read"), nil
		}
		if name == "tags" {
			id, err := strconv.Atoi(strings.TrimSpace(string(value)))
			if err != nil {
				return t.block(req, "upload tags must be tag IDs"), nil
			}
			tags = append(tags, id)
			continue
		}
		v, err := decodeJSON(value)
		if err != nil {
			return t.block(req, "upload custom_fields must be JSON"), nil
		}
		ids, ok := customFieldIDs(v)
		if !ok {
			return t.block(req, "upload custom_fields must reference custom fields by ID"), nil
		}
		for _, id := range ids {
			if t.pol.protectedFields[id] {
				return t.block(req, "custom field %s is protected and may not be set on upload", t.pol.fieldLabel(id)), nil
			}
		}
		if t.pol.restrictedView != nil {
			set, _ := customFieldsSet(v)
			for id, value := range set {
				links.add(id, nil, value, t.pol.restrictedView)
			}
		}
	}
	if resp, err := t.checkLinks(req, links); err != nil || resp != nil {
		return resp, err
	}
	return t.checkTagsAdded(req, tags)
}

// checkBulkDownload lets a bulk download through only when it names its
// documents explicitly and every one of them is in the full tier.
func (t *policyTransport) checkBulkDownload(req *http.Request, body []byte) (*http.Response, error) {
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	if all, has := obj["all"]; has && all != nil && all != false {
		return t.block(req, "bulk_download needs an explicit list of documents"), nil
	}
	ids, ok := asIntList(obj["documents"])
	if !ok || len(ids) == 0 {
		return t.block(req, "bulk_download needs an explicit list of documents"), nil
	}
	tiers, resp, err := t.lookupTiers(req, ids)
	if err != nil || resp != nil {
		return resp, err
	}
	for _, id := range ids {
		if tr := tiers[id]; tr != tierFull {
			return t.block(req, "full text is not available for document %d (tier: %s)", id, tr), nil
		}
	}
	return nil, nil
}

// checkTagWrite applies the rules to creating (id 0), changing or deleting a
// tag: protected tags and the parents of protected tags may not be changed or
// deleted, and no tag may be placed under a protected tag.
func (t *policyTransport) checkTagWrite(req *http.Request, id int, body []byte) (*http.Response, error) {
	if id != 0 && t.pol.protectedTags[id] {
		return t.block(req, "tag %s is protected and may not be changed or deleted", t.pol.tagLabel(id)), nil
	}
	if resp := t.checkMatchingWrite(req, "tags", body); resp != nil {
		return resp, nil
	}

	parent, hasParent := 0, false
	if req.Method != http.MethodDelete {
		obj, ok := t.jsonObject(req, body)
		if !ok {
			return t.block(req, "the request body must be a JSON object"), nil
		}
		if v, has := obj["parent"]; has && v != nil {
			if parent, ok = asInt(v); !ok {
				return t.block(req, "parent must be a tag ID"), nil
			}
			hasParent = true
		}
		if resp := t.checkNewName(req, obj, "tag", t.pol.tagNames); resp != nil {
			return resp, nil
		}
	}
	if id == 0 && !hasParent {
		return nil, nil
	}

	h, resp, err := t.lookupHierarchy(req)
	if err != nil || resp != nil {
		return resp, err
	}
	if id != 0 && t.pol.protectedAncestors(h)[id] {
		return t.block(req, "tag %d is a parent of a protected tag and may not be changed or deleted", id), nil
	}
	if hasParent {
		if p, found := firstProtected(h.withAncestors([]int{parent}), t.pol.protectedTags); found {
			return t.block(req, "tags may not be placed under protected tag %s", t.pol.tagLabel(p)), nil
		}
	}
	return nil, nil
}

// checkNewName blocks giving a tag or custom field the name of a configured
// one. Tag names are only unique per owner, so Paperless would accept it. The
// filter works on the IDs it resolved at startup, so access wouldn't change,
// but the name would be ambiguous at the next start and stop the server.
func (t *policyTransport) checkNewName(req *http.Request, obj map[string]any, kind string, reserved map[int]string) *http.Response {
	v, has := obj["name"]
	if !has {
		return nil
	}
	name, ok := v.(string)
	if !ok {
		return t.block(req, "name must be a string")
	}
	name = trimName(name)
	for _, id := range sortedKeys(reserved) {
		if strings.EqualFold(name, reserved[id]) {
			return t.block(req, "the %s name %q is used by the policy filter and may not be given to another %s", kind, reserved[id], kind)
		}
	}
	return nil
}

// trimName trims what Paperless trims from a name (Python's str.strip, which
// also strips the separators U+001C to U+001F).
func trimName(name string) string {
	return strings.TrimFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
	})
}

// checkCustomFieldWrite applies the rules to creating (rest is empty),
// changing or deleting a custom field: protected fields may not be changed or
// deleted, and no other field may take their name.
func (t *policyTransport) checkCustomFieldWrite(req *http.Request, rest []string, body []byte) *http.Response {
	if len(rest) > 0 {
		id, ok := parseID(rest[0])
		if !ok {
			return t.block(req, "the request path is malformed")
		}
		if t.pol.fixedField(id) {
			return t.block(req, "custom field %s is protected and may not be changed or deleted", t.pol.fieldLabel(id))
		}
	}
	if req.Method == http.MethodDelete {
		return nil
	}
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object")
	}
	return t.checkNewName(req, obj, "custom field", t.pol.fieldNames)
}

// checkShareLinkWrite lets a share link be created only for a document in the
// full tier: the link serves the file to anyone, without a login. Paperless
// can't change existing links, so any other write is refused.
func (t *policyTransport) checkShareLinkWrite(req *http.Request, create bool, body []byte) (*http.Response, error) {
	if !create || req.Method != http.MethodPost {
		return t.block(req, "changing share links is not allowed"), nil
	}
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	id, ok := asInt(obj["document"])
	if !ok {
		return t.block(req, "a share link needs document as a document ID"), nil
	}
	state, resp, err := t.lookupDocument(req, id, false)
	if err != nil || resp != nil {
		return resp, err
	}
	if tr := t.pol.tierOf(state.tags); tr != tierFull {
		return t.block(req, "share links are only allowed for documents in the full tier; document %d is not (tier: %s)", id, tr), nil
	}
	return nil, nil
}

// checkBulkEditObjects applies the rules to POST /api/bulk_edit_objects/:
// no permission changes, and no deleting protected tags or their parents.
func (t *policyTransport) checkBulkEditObjects(req *http.Request, body []byte) (*http.Response, error) {
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	if op, _ := obj["operation"].(string); op == "set_permissions" {
		return t.block(req, "changing permissions is not allowed"), nil
	}
	if objectType, _ := obj["object_type"].(string); objectType != "tags" {
		return nil, nil
	}
	if all, has := obj["all"]; has && all != nil && all != false {
		return t.block(req, "bulk edits of tags need an explicit list of tags"), nil
	}
	ids, ok := asIntList(obj["objects"])
	if !ok {
		return t.block(req, "objects must be a list of tag IDs"), nil
	}
	h, resp, err := t.lookupHierarchy(req)
	if err != nil || resp != nil {
		return resp, err
	}
	ancestors := t.pol.protectedAncestors(h)
	for _, id := range ids {
		if t.pol.protectedTags[id] {
			return t.block(req, "tag %s is protected and may not be changed or deleted", t.pol.tagLabel(id)), nil
		}
		if ancestors[id] {
			return t.block(req, "tag %d is a parent of a protected tag and may not be changed or deleted", id), nil
		}
	}
	return nil, nil
}

// --- Response rules ---

// filterResponse removes document text from 2xx JSON responses: for every
// document outside the full tier, the "content" key and the search
// highlights built from content, and the slugs of share links. With restricted
// documents visible it also reduces those. left tells what the changed request
// left out, which the response then says. Other responses pass unchanged.
func (t *policyTransport) filterResponse(req *http.Request, segs []string, resp *http.Response, left leftOut) (*http.Response, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 || !isJSONContentType(resp.Header.Get("Content-Type")) {
		return resp, nil
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("policy: read response body: %w", err)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	}
	v, err := decodeJSON(body)
	if err != nil {
		return t.block(req, "the response from Paperless could not be checked"), nil
	}

	changed, blocked, err := t.hideShareLinks(req, segs, v)
	if err != nil || blocked != nil {
		return blocked, err
	}
	root, _ := v.(map[string]any)
	if len(segs) == 1 && segs[0] == "search" && root != nil {
		// Before anything else: these are replaced, not filtered.
		if blocked, err := t.replaceSearchDocuments(req, root); err != nil || blocked != nil {
			return blocked, err
		}
		changed = true
	}
	if left.metadata && root != nil {
		root["metadata_tier_excluded"] = true
		changed = true
	}
	if t.pol.restrictedView != nil {
		hidden, blocked, err := t.hideRestricted(req, segs, v, left.restricted)
		if err != nil || blocked != nil {
			return blocked, err
		}
		changed = changed || hidden
	}
	if holdsDocuments(segs) {
		changed = removeUnidentifiedText(v) || changed
	}

	docs := collectDocuments(v, nil)
	tiers := make([]tier, len(docs))
	var missing []int
	for i, doc := range docs {
		if raw, has := doc["tags"]; has {
			tags, _ := asIntList(raw) // unreadable tags leave the metadata tier
			tiers[i] = t.pol.tierOf(tags)
			continue
		}
		id, _ := asInt(doc["id"])
		missing = append(missing, id)
	}
	if len(missing) > 0 {
		looked, blocked, err := t.lookupTiers(req, missing)
		if err != nil || blocked != nil {
			return blocked, err
		}
		for i, doc := range docs {
			if _, has := doc["tags"]; !has {
				id, _ := asInt(doc["id"])
				tiers[i] = looked[id] // not found: the zero value, metadata
			}
		}
	}

	for i, doc := range docs {
		// paperless-ngx computes the score from how many documents contain a
		// word, hidden ones included.
		if hit, ok := doc["__search_hit__"].(map[string]any); ok {
			if _, has := hit["score"]; has {
				delete(hit, "score")
				changed = true
			}
		}
		if tiers[i] == tierFull {
			continue
		}
		if _, has := doc["content"]; has {
			delete(doc, "content")
			changed = true
		}
		if hit, ok := doc["__search_hit__"].(map[string]any); ok {
			if _, has := hit["highlights"]; has {
				delete(hit, "highlights")
				changed = true
			}
		}
	}
	if !changed {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	}

	filtered, err := encodeJSON(v)
	if err != nil {
		return nil, fmt.Errorf("policy: encode filtered response: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(filtered))
	resp.ContentLength = int64(len(filtered))
	resp.Header.Set("Content-Length", strconv.Itoa(len(filtered)))
	return resp, nil
}

// collectDocuments walks a decoded JSON value and returns every object that
// looks like a document: an integer "id" plus a "content" or
// "__search_hit__" key.
func collectDocuments(v any, docs []map[string]any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		if hasIntegerID(x) {
			_, hasContent := x["content"]
			_, hasHit := x["__search_hit__"]
			if hasContent || hasHit {
				docs = append(docs, x)
			}
		}
		for _, child := range x {
			docs = collectDocuments(child, docs)
		}
	case []any:
		for _, child := range x {
			docs = collectDocuments(child, docs)
		}
	}
	return docs
}

func hasIntegerID(obj map[string]any) bool {
	n, ok := obj["id"].(json.Number)
	if !ok {
		return false
	}
	_, err := strconv.Atoi(n.String())
	return err == nil
}

// holdsDocuments reports whether a response of an endpoint is a document or a
// list of them. The actions of a single document are not: those that return
// text pass for the full tier only.
func holdsDocuments(segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	switch segs[0] {
	case "documents":
		return len(segs) <= 2
	case "trash", "search":
		return true
	}
	return false
}

// --- Lookups through the base transport ---

// documentState is what a single-document lookup returns.
type documentState struct {
	tags         []int
	customFields any
}

// lookupDocument fetches a document's tags (and custom fields when asked)
// with the caller's credentials. A 404 is returned as a response to pass
// through; any other failure to read the tags blocks the request.
func (t *policyTransport) lookupDocument(req *http.Request, id int, withCustomFields bool) (*documentState, *http.Response, error) {
	fields := "id,tags"
	if withCustomFields {
		fields += ",custom_fields"
	}
	status, header, body, err := t.get(req, fmt.Sprintf("/api/documents/%d/", id), url.Values{"fields": {fields}})
	if err != nil {
		return nil, nil, err
	}
	if status == http.StatusNotFound {
		return nil, passThrough(req, status, header, body), nil
	}
	if status != http.StatusOK {
		return nil, t.block(req, "could not determine the tier of document %d (lookup status %d)", id, status), nil
	}
	v, err := decodeJSON(body)
	obj, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, t.block(req, "could not determine the tier of document %d", id), nil
	}
	tags, ok := asIntList(obj["tags"])
	if !ok {
		return nil, t.block(req, "could not determine the tier of document %d", id), nil
	}
	return &documentState{tags: tags, customFields: obj["custom_fields"]}, nil, nil
}

// lookupTiers fetches the tiers of several documents in batches. Documents
// the lookup does not return are absent from the map, which callers read as
// the metadata tier.
func (t *policyTransport) lookupTiers(req *http.Request, ids []int) (map[int]tier, *http.Response, error) {
	states, resp, err := t.lookupStates(req, ids, false)
	if err != nil || resp != nil {
		return nil, resp, err
	}
	tiers := make(map[int]tier, len(states))
	for id, state := range states {
		tiers[id] = t.pol.tierOf(state.tags)
	}
	return tiers, nil, nil
}

// lookupStates fetches the tags (and custom fields when asked) of several
// documents in batches. Documents the lookup does not return, such as trashed
// ones and file versions, are absent from the map.
func (t *policyTransport) lookupStates(req *http.Request, ids []int, withCustomFields bool) (map[int]*documentState, *http.Response, error) {
	fields := "id,tags"
	if withCustomFields {
		fields += ",custom_fields"
	}
	states := map[int]*documentState{}
	unique := slices.Compact(slices.Sorted(slices.Values(ids)))
	for chunk := range slices.Chunk(unique, lookupChunkSize) {
		status, _, body, err := t.get(req, "/api/documents/", url.Values{
			"id__in":    {joinIntsComma(chunk)},
			"fields":    {fields},
			"page_size": {strconv.Itoa(len(chunk))},
		})
		if err != nil {
			return nil, nil, err
		}
		if status != http.StatusOK {
			return nil, t.block(req, "could not determine the tier of documents in the response (lookup status %d)", status), nil
		}
		unreadable := func() (map[int]*documentState, *http.Response, error) {
			return nil, t.block(req, "could not determine the tier of documents in the response"), nil
		}
		v, err := decodeJSON(body)
		page, ok := v.(map[string]any)
		if err != nil || !ok {
			return unreadable()
		}
		results, _ := page["results"].([]any)
		for _, r := range results {
			obj, _ := r.(map[string]any)
			id, okID := asInt(obj["id"])
			tags, okTags := asIntList(obj["tags"])
			if !okID || !okTags {
				return unreadable()
			}
			states[id] = &documentState{tags: tags, customFields: obj["custom_fields"]}
		}
	}
	return states, nil, nil
}

// hideShareLinks removes the slug of every share link (or bundle) that serves
// a document outside the full tier: with the slug anyone can open the file.
func (t *policyTransport) hideShareLinks(req *http.Request, segs []string, v any) (changed bool, blocked *http.Response, err error) {
	switch {
	case len(segs) > 0 && (segs[0] == "share_links" || segs[0] == "share_link_bundles"):
	case len(segs) == 3 && segs[0] == "documents" && segs[2] == "share_links":
	default:
		return false, nil, nil
	}
	items := []any{v}
	if list, ok := v.([]any); ok {
		items = list
	} else if obj, ok := v.(map[string]any); ok {
		if results, ok := obj["results"].([]any); ok {
			items = results
		}
	}
	served := func(link map[string]any) []int {
		if id, ok := asInt(link["document"]); ok {
			return []int{id}
		}
		ids, _ := asIntList(link["documents"])
		return ids
	}
	tiers := map[int]tier{}
	for _, item := range items {
		link, _ := item.(map[string]any)
		for _, id := range served(link) {
			tiers[id] = tierMetadata
		}
	}
	found, blocked, err := t.lookupTiers(req, sortedKeys(tiers))
	if err != nil || blocked != nil {
		return false, blocked, err
	}
	for id := range tiers {
		tr, ok := found[id]
		if !ok {
			// A link can serve a single file version.
			state, _, err := t.lookupRoot(req, id)
			if err != nil {
				return false, nil, err
			}
			if state != nil {
				tr = t.pol.tierOf(state.tags)
			}
		}
		tiers[id] = tr
	}
	for _, item := range items {
		link, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if _, has := link["slug"]; !has {
			continue
		}
		ids := served(link)
		if len(ids) == 0 || slices.ContainsFunc(ids, func(id int) bool { return tiers[id] != tierFull }) {
			delete(link, "slug")
			link["slug_hidden"] = "policy: a served document is outside the full tier"
			changed = true
		}
	}
	return changed, nil, nil
}

// maxTagPages bounds the tag hierarchy lookup.
const maxTagPages = 1000

// lookupHierarchy fetches the parent link of every tag visible to the user.
func (t *policyTransport) lookupHierarchy(req *http.Request) (*tagHierarchy, *http.Response, error) {
	parents := map[int]int{}
	for page := 1; page <= maxTagPages; page++ {
		params := url.Values{"page": {strconv.Itoa(page)}, "page_size": {"1000"}}
		status, _, body, err := t.get(req, "/api/tags/", params)
		if err != nil {
			return nil, nil, err
		}
		if status != http.StatusOK {
			return nil, t.block(req, "could not read the tag hierarchy (lookup status %d)", status), nil
		}
		var resp struct {
			Next    *string `json:"next"`
			Results []struct {
				ID     int  `json:"id"`
				Parent *int `json:"parent"`
			} `json:"results"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, t.block(req, "could not read the tag hierarchy"), nil
		}
		for _, r := range resp.Results {
			if r.Parent != nil {
				parents[r.ID] = *r.Parent
			}
		}
		if resp.Next == nil || len(resp.Results) == 0 {
			return newTagHierarchy(parents), nil, nil
		}
	}
	return nil, t.block(req, "could not read the tag hierarchy (too many tags)"), nil
}

// get performs a lookup GET through the base transport, with the
// Authorization header of the request being checked.
func (t *policyTransport) get(req *http.Request, path string, params url.Values) (int, http.Header, []byte, error) {
	u := t.baseURL + path
	if len(params) > 0 {
		u += "?" + params.Encode()
	}
	lr, err := http.NewRequestWithContext(req.Context(), http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("policy: build lookup: %w", err)
	}
	if auth := req.Header.Get("Authorization"); auth != "" {
		lr.Header.Set("Authorization", auth)
	}
	lr.Header.Set("Accept", "application/json; version="+apiVersion)
	resp, err := t.base.RoundTrip(lr)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("policy: lookup failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("policy: read lookup response: %w", err)
	}
	return resp.StatusCode, resp.Header, body, nil
}

// --- Helpers ---

// block returns the synthetic response for a blocked request: status 403 and
// {"detail": "policy: <reason>"}. The reason names the rule; it never holds
// credentials, headers or a Paperless response body.
func (t *policyTransport) block(req *http.Request, format string, args ...any) *http.Response {
	notePolicyBlock(req.Context())
	body, _ := encodeJSON(map[string]string{"detail": "policy: " + fmt.Sprintf(format, args...)})
	return syntheticResponse(req, http.StatusForbidden, http.Header{"Content-Type": {"application/json"}}, body)
}

// passThrough returns a lookup's response (a 404) in place of the request.
func passThrough(req *http.Request, status int, header http.Header, body []byte) *http.Response {
	h := http.Header{}
	if ct := header.Get("Content-Type"); ct != "" {
		h.Set("Content-Type", ct)
	}
	return syntheticResponse(req, status, h, body)
}

func syntheticResponse(req *http.Request, status int, header http.Header, body []byte) *http.Response {
	header.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// jsonObject decodes a JSON request body as an object. An empty body is an
// empty object.
func (t *policyTransport) jsonObject(req *http.Request, body []byte) (map[string]any, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return map[string]any{}, true
	}
	if !isJSONContentType(req.Header.Get("Content-Type")) {
		return nil, false
	}
	v, err := decodeJSON(body)
	if err != nil {
		return nil, false
	}
	obj, ok := v.(map[string]any)
	return obj, ok
}

func isJSONContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func isWriteMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// parseID parses a path segment as a document, tag or field ID.
func parseID(s string) (int, bool) {
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// optionalIntList is asIntList that accepts a missing value as empty.
func optionalIntList(v any) ([]int, bool) {
	if v == nil {
		return nil, true
	}
	return asIntList(v)
}

func joinIntsComma(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ",")
}

func sortedKeys[V any](m map[int]V) []int {
	return slices.Sorted(maps.Keys(m))
}
