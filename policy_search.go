package main

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// A search in the text of documents tells whether a document contains
// something, and repeated searches that extend a known piece character by
// character read the text out. The policy filter therefore limits every such
// search to the full tier. Documents of the other tiers are still found by
// title, sender, tags, dates and the other metadata.

// metadataListParams are document list parameters that depend only on
// metadata, or that shape the response. Everything else counts as a text
// search, so a filter of a later paperless-ngx version fails closed.
var metadataListParams = map[string]bool{
	"page": true, "page_size": true, "ordering": true, "fields": true, "truncate_content": true, "full_perms": true,
	"include_selection_data": true,
	"id":                     true, "id__in": true, "title_search": true, "archive_serial_number": true,
	"created": true, "added": true, "modified": true,
	"is_tagged": true, "is_in_inbox": true, "has_duplicates": true, "mime_type": true, "shared_by__id": true,
	"has_custom_fields": true, "custom_field_query": true,
}

// metadataListPrefixes are the families of filters on metadata.
var metadataListPrefixes = []string{
	"title__", "archive_serial_number__", "created__", "added__", "modified__", "original_filename__", "checksum__",
	"correspondent__", "document_type__", "storage_path__", "tags__", "owner__", "custom_fields__",
}

func isMetadataParam(key string) bool {
	return metadataListParams[key] || slices.ContainsFunc(metadataListPrefixes, func(p string) bool { return strings.HasPrefix(key, p) })
}

// limitTextSearch changes the query of a document list request that searches
// in document text so that it finds full-tier documents only. paperless-ngx
// applies the tag filters to search results and counts too. limited reports
// that the query was changed.
func (t *policyTransport) limitTextSearch(req *http.Request, params url.Values) (limited bool, blocked *http.Response, err error) {
	for key := range params {
		limited = limited || !isMetadataParam(key)
	}
	if !limited {
		return false, nil, nil
	}
	for _, key := range []string{"more_like_id", "more_like"} {
		for _, value := range params[key] {
			// The results would show what the source document is about.
			id, ok := parseID(value)
			if !ok {
				return false, t.block(req, "%s must be a document ID", key), nil
			}
			tiers, resp, err := t.lookupTiers(req, []int{id})
			if err != nil || resp != nil {
				return false, resp, err
			}
			if tr := tiers[id]; tr != tierFull {
				return false, t.block(req, "similar documents are only available for documents in the full tier; document %d is not (tier: %s)", id, tr), nil
			}
		}
	}

	given := map[string][]int{}
	for _, key := range []string{"tags__id__all", "tags__id__in", "tags__id__none"} {
		ids, ok := lastIDList(params[key])
		if !ok {
			return false, t.block(req, "%s must be a list of tag IDs", key), nil
		}
		given[key] = ids
	}
	set := func(key string, ids []int) { params.Set(key, joinIntsComma(ids)) }

	// tierOf: a full tag, and neither a metadata nor a restricted one.
	none := given["tags__id__none"]
	for _, id := range slices.Concat(sortedKeys(t.pol.restricted), sortedKeys(t.pol.metadata)) {
		if !slices.Contains(none, id) {
			none = append(none, id)
		}
	}
	set("tags__id__none", none)

	// "Any of" is a single filter, so the caller's own list has to go
	// elsewhere or already ask for full tags only.
	isFull := func(id int) bool { return t.pol.full[id] }
	notFull := func(id int) bool { return !t.pol.full[id] }
	full, all, anyOf := sortedKeys(t.pol.full), given["tags__id__all"], given["tags__id__in"]
	switch {
	case slices.ContainsFunc(all, isFull):
	case len(full) == 1:
		set("tags__id__all", append(all, full[0]))
	case len(anyOf) == 0:
		set("tags__id__in", full)
	case !slices.ContainsFunc(anyOf, notFull):
	case len(anyOf) == 1:
		set("tags__id__all", append(all, anyOf[0]))
		set("tags__id__in", full)
	default:
		return false, t.block(req, "a search in document text can't be combined with a list of alternative tags (tags__id__in): search once per tag"), nil
	}
	return true, nil, nil
}

// lastIDList reads a list-of-IDs parameter the way paperless-ngx does: the
// last value counts. paperless-ngx ignores the whole filter when a part isn't
// a number, so that is an error here.
func lastIDList(values []string) ([]int, bool) {
	if len(values) == 0 || values[len(values)-1] == "" {
		return nil, true
	}
	var ids []int
	for part := range strings.SplitSeq(values[len(values)-1], ",") {
		id, ok := parseID(strings.TrimSpace(part))
		if !ok {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

// checkSelectionData refuses counts for a selection by document text. The
// counts can't be limited to the full tier the way a list can.
func (t *policyTransport) checkSelectionData(req *http.Request, body []byte) *http.Response {
	obj, ok := t.jsonObject(req, body)
	if !ok {
		return t.block(req, "the request body must be a JSON object")
	}
	raw, has := obj["filters"]
	if !has || raw == nil {
		return nil
	}
	filters, ok := raw.(map[string]any)
	if !ok {
		return t.block(req, "filters must be a JSON object")
	}
	for key := range filters {
		if !isMetadataParam(key) {
			return t.block(req, "selecting documents by their text is not allowed (filter %q): the counts would show what the text of other documents contains", key)
		}
	}
	return nil
}

// completeFields adds id and tags to a fields parameter. paperless-ngx
// returns only the fields it names, and without them the filter couldn't
// tell the tier of a document in the response.
func completeFields(params url.Values) {
	given := params["fields"]
	if len(given) == 0 || given[len(given)-1] == "" {
		return // paperless-ngx returns every field
	}
	fields := strings.Split(given[len(given)-1], ",")
	for _, f := range []string{"id", "tags"} {
		if !slices.Contains(fields, f) {
			fields = append(fields, f)
		}
	}
	params.Set("fields", strings.Join(fields, ","))
}

// replaceSearchDocuments swaps the documents of a global search for those of
// list requests: full-tier documents that contain the words, then documents
// of every tier with the words in the title. The endpoint returns at most
// three documents, so merely dropping one would show that its text matched.
// Restricted documents are left out when they are shown in reduced form.
func (t *policyTransport) replaceSearchDocuments(req *http.Request, root map[string]any) (*http.Response, error) {
	const limit = 3
	q := req.URL.Query()
	reduced := t.pol.restrictedView != nil
	found := []any{}
	search := func(params url.Values) (*http.Response, error) {
		params.Set("page_size", strconv.Itoa(limit))
		if reduced {
			params.Set("fields", "id,title,created")
		}
		status, _, body, err := t.get(req, "/api/documents/", params)
		if err != nil {
			return nil, err
		}
		if status == http.StatusBadRequest {
			return nil, nil // words the search can't parse: no hits
		}
		if status != http.StatusOK {
			return t.block(req, "the documents of the search could not be checked (lookup status %d)", status), nil
		}
		v, err := decodeJSON(body)
		if err != nil {
			return nil, fmt.Errorf("policy: search lookup: unexpected response format")
		}
		page, _ := v.(map[string]any)
		results, _ := page["results"].([]any)
		for _, r := range results {
			doc, ok := r.(map[string]any)
			if !ok || len(found) == limit || slices.ContainsFunc(found, func(f any) bool { return jsonEqual(f.(map[string]any)["id"], doc["id"]) }) {
				continue
			}
			delete(doc, "__search_hit__")
			found = append(found, doc)
		}
		return nil, nil
	}

	titleParams := url.Values{"title__icontains": {q.Get("query")}}
	if reduced {
		titleParams.Set("tags__id__none", joinIntsComma(sortedKeys(t.pol.restricted)))
	}
	if q.Get("db_only") == "" {
		textParams := url.Values{"text": {q.Get("query")}}
		if _, resp, err := t.limitTextSearch(req, textParams); err != nil || resp != nil {
			return resp, err
		}
		if resp, err := search(textParams); err != nil || resp != nil {
			return resp, err
		}
		root["metadata_tier_excluded"] = true
	}
	if len(found) < limit {
		if resp, err := search(titleParams); err != nil || resp != nil {
			return resp, err
		}
	}

	old, _ := root["documents"].([]any)
	root["documents"] = found
	if total, ok := asInt(root["total"]); ok {
		root["total"] = total - len(old) + len(found)
	}
	if reduced {
		root["restricted_excluded"] = true
	}
	return nil, nil
}

// removeUnidentifiedText removes document text from every object that has some
// but no ID to look its tier up with.
func removeUnidentifiedText(v any) (changed bool) {
	switch x := v.(type) {
	case map[string]any:
		if !hasIntegerID(x) {
			for _, key := range []string{"content", "__search_hit__"} {
				if _, has := x[key]; has {
					delete(x, key)
					changed = true
				}
			}
		}
		for _, child := range x {
			changed = removeUnidentifiedText(child) || changed
		}
	case []any:
		for _, child := range x {
			changed = removeUnidentifiedText(child) || changed
		}
	}
	return changed
}
