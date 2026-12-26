package main

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Restricted documents are normally invisible to the agent's Paperless user.
// PAPERLESS_MCP_POLICY_RESTRICTED_VISIBLE is for a user that may view them:
// the agent then sees that they exist, with a fixed set of keys and the custom
// fields named in the configuration. Everything here runs only with that
// option on, and fails closed: a document whose tier can't be read counts as
// restricted, and a filter not known to be harmless leaves restricted
// documents out of the results.

// restrictedView is the resolved PAPERLESS_MCP_POLICY_RESTRICTED_* settings.
type restrictedView struct {
	titles   bool
	fields   map[int]bool    // custom fields shown (includes writable)
	names    map[string]bool // names of the fields shown
	writable map[int]bool    // custom fields the agent may set or remove
}

// restrictedKeys are the keys a restricted document keeps, besides title and
// custom_fields, which depend on the configuration.
var restrictedKeys = map[string]bool{
	"id": true, "created": true, "added": true, "deleted_at": true,
	"correspondent": true, "document_type": true, "tags": true,
}

// scrubRestricted reduces a restricted document to what the agent may see.
func (v *restrictedView) scrubRestricted(doc map[string]any) {
	for key := range doc {
		if restrictedKeys[key] || (key == "title" && v.titles) {
			continue
		}
		if key == "custom_fields" {
			doc[key] = v.visibleFields(doc[key])
			continue
		}
		delete(doc, key)
	}
	doc["restricted"] = true
}

func (v *restrictedView) visibleFields(raw any) []any {
	kept := []any{}
	list, _ := raw.([]any)
	for _, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := asInt(obj["field"]); ok && v.fields[id] {
			kept = append(kept, map[string]any{"field": obj["field"], "value": obj["value"]})
		}
	}
	return kept
}

// --- Document lists ---

// harmlessListParams are document list parameters that depend only on what a
// restricted document shows anyway, or that shape the response.
var harmlessListParams = map[string]bool{
	"page": true, "page_size": true, "fields": true, "truncate_content": true, "full_perms": true,
	"id": true, "id__in": true, "is_tagged": true, "is_in_inbox": true, "created": true, "added": true,
}

// harmlessListPrefixes are the families of filters on visible keys.
var harmlessListPrefixes = []string{"tags__", "correspondent__", "document_type__", "created__", "added__"}

// harmless reports whether a list parameter reveals nothing about a restricted
// document beyond what it shows.
func (v *restrictedView) harmless(key, value string) bool {
	if harmlessListParams[key] || slices.ContainsFunc(harmlessListPrefixes, func(p string) bool { return strings.HasPrefix(key, p) }) {
		return true
	}
	switch key {
	case "ordering":
		return v.harmlessOrdering(strings.TrimPrefix(value, "-"))
	case "custom_fields__id__all", "custom_fields__id__in", "custom_fields__id__none":
		for part := range strings.SplitSeq(value, ",") {
			if id, ok := parseID(part); !ok || !v.fields[id] {
				return false
			}
		}
		return true
	case "custom_field_query":
		q, err := decodeJSON([]byte(value))
		return err == nil && v.harmlessFieldQuery(q)
	}
	return v.titles && strings.HasPrefix(key, "title__")
}

func (v *restrictedView) harmlessOrdering(field string) bool {
	switch field {
	case "", "id", "created", "added", "correspondent__name", "document_type__name":
		return true
	case "title":
		return v.titles
	}
	raw, ok := strings.CutPrefix(field, "custom_field_")
	id, isID := parseID(raw)
	return ok && isID && v.fields[id]
}

// harmlessFieldQuery reports whether every condition of a custom_field_query
// ([field, op, value], ["AND"|"OR", [q, …]] or ["NOT", q]) is on a visible
// field, named by ID or by name.
func (v *restrictedView) harmlessFieldQuery(q any) bool {
	expr, ok := q.([]any)
	if !ok {
		return false
	}
	switch len(expr) {
	case 3:
		if name, ok := expr[0].(string); ok {
			return v.names[name]
		}
		id, ok := asInt(expr[0])
		return ok && v.fields[id]
	case 2:
		op, _ := expr[0].(string)
		switch strings.ToLower(op) {
		case "not":
			return v.harmlessFieldQuery(expr[1])
		case "and", "or":
			list, ok := expr[1].([]any)
			return ok && !slices.ContainsFunc(list, func(e any) bool { return !v.harmlessFieldQuery(e) })
		}
	}
	return false
}

// restrictList checks a document list request. When it uses any parameter that
// could reveal more about restricted documents than they show, such as a text
// search, it returns a query that leaves them out; Paperless applies
// tags__id__none to search results and counts too. excluded reports that.
func (t *policyTransport) restrictList(req *http.Request) (query string, excluded bool, blocked *http.Response, err error) {
	params, parseErr := url.ParseQuery(req.URL.RawQuery)
	if parseErr != nil {
		return "", false, t.block(req, "the query string is malformed"), nil
	}
	for _, key := range sortedParams(params) {
		for _, value := range params[key] {
			if !t.pol.restrictedView.harmless(key, value) {
				excluded = true
			}
		}
	}
	if _, has := params["has_duplicates"]; has {
		// It would match a document whose only duplicate is restricted.
		return "", false, t.block(req, "has_duplicates is not available while restricted documents are visible"), nil
	}
	for _, key := range []string{"more_like_id", "more_like"} {
		for _, value := range params[key] {
			// The results would show what the source document is about.
			id, ok := parseID(value)
			if !ok {
				return "", false, t.block(req, "%s must be a document ID", key), nil
			}
			states, resp, err := t.lookupStates(req, []int{id}, false)
			if err != nil || resp != nil {
				return "", false, resp, err
			}
			if s, found := states[id]; !found || t.pol.tierOf(s.tags) == tierRestricted {
				return "", false, t.block(req, "document %d is restricted or was not found, so similar documents can't be searched", id), nil
			}
		}
	}
	if !excluded {
		return params.Encode(), false, nil, nil
	}
	none := sortedKeys(t.pol.restricted)
	if given := params["tags__id__none"]; len(given) > 0 && given[len(given)-1] != "" {
		// Paperless reads the last value, and ignores the whole filter if any
		// part of it isn't a number.
		for part := range strings.SplitSeq(given[len(given)-1], ",") {
			id, ok := parseID(strings.TrimSpace(part))
			if !ok {
				return "", false, t.block(req, "tags__id__none must be a list of tag IDs"), nil
			}
			none = append(none, id)
		}
	}
	params.Set("tags__id__none", joinIntsComma(none))
	return params.Encode(), true, nil, nil
}

func sortedParams(params url.Values) []string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// --- Request rules ---

// checkRestricted applies the request rules for visible restricted documents:
// they are read-only except for the writable custom fields, and requests that
// would reveal more than their visible keys are refused.
func (t *policyTransport) checkRestricted(req *http.Request, segs []string, body []byte) (*http.Response, error) {
	switch segs[0] {
	case "search":
		if len(segs) > 1 {
			return t.block(req, "autocomplete is not available while restricted documents are visible: it suggests words from their text"), nil
		}
	case "trash":
		if isWriteMethod(req.Method) {
			return t.block(req, "restoring or emptying the trash is not allowed while restricted documents are visible"), nil
		}
	case "documents":
		if len(segs) == 1 {
			return nil, nil
		}
		if id, ok := parseID(segs[1]); ok {
			return t.checkRestrictedDocument(req, id, segs[2:], body)
		}
		if isWriteMethod(req.Method) {
			return t.checkRestrictedAction(req, segs[1], body)
		}
	}
	return nil, nil
}

func (t *policyTransport) checkRestrictedDocument(req *http.Request, id int, rest []string, body []byte) (*http.Response, error) {
	write := isWriteMethod(req.Method)
	if len(rest) == 0 && !write {
		return nil, nil // the response is filtered
	}
	if len(rest) > 0 {
		switch rest[0] {
		case "ai_suggestions":
			return t.block(req, "AI suggestions are not available while restricted documents are visible: they can draw on similar documents"), nil
		case "metadata", "notes", "share_links":
		default:
			return nil, nil // full tier only, see checkDocuments
		}
	}
	state, resp, err := t.lookupRoot(req, id)
	if err != nil || resp != nil {
		return resp, err
	}
	if t.pol.tierOf(state.tags) == tierRestricted {
		if write {
			return t.block(req, "document %d is restricted and read-only%s", id, t.writableHint()), nil
		}
		return t.block(req, "%s of document %d are not available (tier: restricted)", rest[0], id), nil
	}
	if len(rest) > 0 || (req.Method != http.MethodPatch && req.Method != http.MethodPut) {
		return nil, nil
	}
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	if _, has := obj["custom_fields"]; !has {
		return nil, nil
	}
	before, okBefore := customFieldValues(state.customFields)
	after, okAfter := customFieldValues(obj["custom_fields"])
	if !okBefore || !okAfter {
		return t.block(req, "custom_fields must be a list of {\"field\": id, \"value\": …} objects"), nil
	}
	changes := linkChanges{}
	for f := range before {
		changes.add(f, before[f], after[f], t.pol.restrictedView)
	}
	for f := range after {
		changes.add(f, before[f], after[f], t.pol.restrictedView)
	}
	return t.checkLinks(req, changes)
}

func (t *policyTransport) writableHint() string {
	if len(t.pol.restrictedView.writable) == 0 {
		return ""
	}
	labels := []string{}
	for _, id := range sortedKeys(t.pol.restrictedView.writable) {
		labels = append(labels, t.pol.fieldLabel(id))
	}
	return " (only these custom fields may be changed, with bulk_edit modify_custom_fields: " + strings.Join(labels, ", ") + ")"
}

// checkRestrictedAction covers the document actions that name their documents
// in the body.
func (t *policyTransport) checkRestrictedAction(req *http.Request, action string, body []byte) (*http.Response, error) {
	switch action {
	case "bulk_edit", "rotate", "reprocess", "delete", "selection_data":
	default:
		return nil, nil // blocked or full tier only; uploads: see checkUpload
	}
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object"), nil
	}
	for _, key := range []string{"all", "filters", "excluded_documents"} {
		// Only selection_data gets here with these, see checkSelection. Its
		// counts would tell whether a restricted document matches a filter.
		if v, has := obj[key]; has && v != nil && v != false {
			return t.block(req, "selecting documents by filter (%s) is not available while restricted documents are visible: list the documents by ID", key), nil
		}
	}
	ids, ok := asIntList(obj["documents"])
	if !ok {
		return t.block(req, "documents must be a list of document IDs"), nil
	}
	modify := action == "bulk_edit" && obj["method"] == "modify_custom_fields"
	states, resp, err := t.lookupStates(req, ids, modify)
	if err != nil || resp != nil {
		return resp, err
	}
	var set map[int]any
	touched := []int{}
	if modify {
		params, _ := obj["parameters"].(map[string]any)
		var okSet bool
		set, okSet = customFieldsSet(params["add_custom_fields"])
		removed, okRemoved := customFieldIDs(params["remove_custom_fields"])
		if !okSet || !okRemoved {
			return t.block(req, "bulk_edit modify_custom_fields needs custom field IDs"), nil
		}
		touched = append(sortedKeys(set), removed...)
	}
	changes := linkChanges{}
	for _, id := range ids {
		state, found := states[id]
		if !found {
			return t.block(req, "document %d was not found, so its tier could not be checked", id), nil
		}
		if t.pol.tierOf(state.tags) == tierRestricted {
			if !modify || slices.ContainsFunc(touched, func(f int) bool { return !t.pol.restrictedView.writable[f] }) {
				return t.block(req, "document %d is restricted and read-only%s", id, t.writableHint()), nil
			}
		}
		if len(touched) == 0 {
			continue
		}
		before, ok := customFieldValues(state.customFields)
		if !ok {
			return t.block(req, "could not read the current custom fields of document %d", id), nil
		}
		for _, f := range touched {
			changes.add(f, before[f], set[f], t.pol.restrictedView)
		}
	}
	return t.checkLinks(req, changes)
}

// customFieldsSet reads modify_custom_fields' add_custom_fields, or an
// upload's custom_fields: a list of IDs (no value) or an object of ID to value.
func customFieldsSet(v any) (map[int]any, bool) {
	ids, ok := customFieldIDs(v)
	if !ok {
		return nil, false
	}
	set := map[int]any{}
	for _, id := range ids {
		set[id] = nil
	}
	if obj, isObj := v.(map[string]any); isObj {
		for key, value := range obj {
			id, _ := strconv.Atoi(strings.TrimSpace(key))
			set[id] = value
		}
	}
	return set, true
}

// --- Document links ---

// linkChanges maps each document whose link is added (true) or removed
// (false) by a write. Paperless keeps document links symmetrical, so such a
// change also writes the linked document's custom field.
type linkChanges map[int]bool

// add records the difference between two values of a custom field. Only
// document links are lists of numbers.
func (c linkChanges) add(field int, before, after any, view *restrictedView) {
	if view.writable[field] {
		return
	}
	old, _ := asIntList(before)
	now, ok := asIntList(after)
	if _, isList := after.([]any); isList && !ok {
		now = []int{0} // unreadable: no document has ID 0, so this is refused
	}
	for _, id := range now {
		if !slices.Contains(old, id) {
			c[id] = true
		}
	}
	for _, id := range old {
		if !slices.Contains(now, id) && !c[id] {
			c[id] = false
		}
	}
}

// checkLinks refuses to add or remove links to restricted documents. Links
// that stay as they are never get here.
func (t *policyTransport) checkLinks(req *http.Request, changes linkChanges) (*http.Response, error) {
	if len(changes) == 0 {
		return nil, nil
	}
	ids := sortedKeys(changes)
	states, resp, err := t.lookupStates(req, ids, false)
	if err != nil || resp != nil {
		return resp, err
	}
	for _, id := range ids {
		state, found := states[id]
		if found && t.pol.tierOf(state.tags) == tierRestricted || !found && changes[id] {
			return t.block(req, "a document link to document %d may not be added or removed: it is restricted or was not found, and the change would also write to it", id), nil
		}
	}
	return nil, nil
}

// --- Responses ---

// hideRestricted reduces every restricted document in a response. Documents
// are found by where the endpoint puts them, so a response without content
// (fields=…) is covered too.
func (t *policyTransport) hideRestricted(req *http.Request, segs []string, v any, excluded bool) (changed bool, blocked *http.Response, err error) {
	root, _ := v.(map[string]any)
	docs := collectDocuments(v, nil)
	add := func(items any) {
		list, _ := items.([]any)
		for _, item := range list {
			if doc, ok := item.(map[string]any); ok {
				docs = append(docs, doc)
			}
		}
	}
	switch {
	case len(segs) == 1 && segs[0] == "search":
		// Before anything else: these are replaced, not filtered.
		return true, nil, t.replaceSearchDocuments(req, root)
	case len(segs) == 1 && (segs[0] == "documents" || segs[0] == "trash"):
		add(root["results"])
		if excluded && root != nil {
			root["restricted_excluded"] = true
			changed = true
		}
	case len(segs) == 2 && segs[0] == "documents":
		if _, ok := parseID(segs[1]); ok && root != nil {
			docs = append(docs, root)
		}
	}
	if len(docs) == 0 {
		return changed, nil, nil
	}

	var lookup []int
	duplicates := func(doc map[string]any) []any { list, _ := doc["duplicate_documents"].([]any); return list }
	for _, doc := range docs {
		if _, ok := documentTags(doc); !ok {
			if id, ok := asInt(doc["id"]); ok {
				lookup = append(lookup, id)
			}
		}
		for _, d := range duplicates(doc) {
			if obj, ok := d.(map[string]any); ok {
				if id, ok := asInt(obj["id"]); ok {
					lookup = append(lookup, id)
				}
			}
		}
	}
	states, blocked, err := t.lookupStates(req, lookup, false)
	if err != nil || blocked != nil {
		return false, blocked, err
	}
	restricted := func(id any) bool {
		n, ok := asInt(id)
		s, found := states[n]
		return !ok || !found || t.pol.tierOf(s.tags) == tierRestricted
	}
	for _, doc := range docs {
		if doc["restricted"] == true {
			continue // listed twice above, already reduced
		}
		tags, ok := documentTags(doc)
		if (ok && t.pol.tierOf(tags) == tierRestricted) || (!ok && restricted(doc["id"])) {
			t.pol.restrictedView.scrubRestricted(doc)
			changed = true
			continue
		}
		// A duplicate has the same file, so naming a restricted one would
		// reveal its text.
		if list := duplicates(doc); len(list) > 0 {
			kept := []any{}
			for _, d := range list {
				if obj, ok := d.(map[string]any); ok && !restricted(obj["id"]) {
					kept = append(kept, d)
				}
			}
			doc["duplicate_documents"] = kept
			changed = true
		}
	}
	return changed, nil, nil
}

func documentTags(doc map[string]any) ([]int, bool) {
	raw, has := doc["tags"]
	if !has {
		return nil, false
	}
	return asIntList(raw)
}

// replaceSearchDocuments swaps the documents of a global search for those of a
// list request that leaves restricted documents out. The endpoint returns at
// most three documents, so merely dropping a restricted one would show that it
// matched.
func (t *policyTransport) replaceSearchDocuments(req *http.Request, root map[string]any) error {
	if root == nil {
		return nil
	}
	old, _ := root["documents"].([]any)
	q := req.URL.Query()
	key := "text"
	if q.Get("db_only") != "" {
		key = "title__icontains"
	}
	status, _, body, err := t.get(req, "/api/documents/", url.Values{
		key: {q.Get("query")}, "tags__id__none": {joinIntsComma(sortedKeys(t.pol.restricted))},
		"page_size": {"3"}, "fields": {"id,title,created"},
	})
	if err != nil {
		return err
	}
	found := []any{}
	if status == http.StatusOK {
		v, err := decodeJSON(body)
		if err != nil {
			return fmt.Errorf("policy: search lookup: unexpected response format")
		}
		page, _ := v.(map[string]any)
		results, _ := page["results"].([]any)
		for _, r := range results {
			if doc, ok := r.(map[string]any); ok {
				found = append(found, map[string]any{"id": doc["id"], "title": doc["title"], "created": doc["created"]})
			}
		}
	}
	root["documents"] = found
	if total, ok := asInt(root["total"]); ok {
		root["total"] = total - len(old) + len(found)
	}
	root["restricted_excluded"] = true
	return nil
}

// --- Lookups ---

// lookupRoot is lookupDocument with custom fields that also accepts the ID of
// a file version, which it maps to the document it belongs to.
func (t *policyTransport) lookupRoot(req *http.Request, id int) (*documentState, *http.Response, error) {
	state, resp, err := t.lookupDocument(req, id, true)
	if err != nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		return state, resp, err
	}
	status, _, body, err := t.get(req, fmt.Sprintf("/api/documents/%d/root/", id), nil)
	if err != nil {
		return nil, nil, err
	}
	v, _ := decodeJSON(body)
	obj, _ := v.(map[string]any)
	rootID, ok := asInt(obj["root_id"])
	if status != http.StatusOK || !ok || rootID == id {
		return nil, resp, nil // the document's own 404
	}
	return t.lookupDocument(req, rootID, true)
}
