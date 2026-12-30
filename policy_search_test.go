package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// callToolRPC calls a tool the way an MCP client does and returns the response
// as JSON text.
func callToolRPC(t *testing.T, c *Client, tool string, args map[string]any) string {
	t.Helper()
	msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(NewServer(c, nil).HandleMessage(context.Background(), msg))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// requests returns the logged requests for a path, decoded.
func (fp *fakePaperless) requests(t *testing.T, path string) []url.Values {
	t.Helper()
	fp.mu.Lock()
	defer fp.mu.Unlock()
	var out []url.Values
	for _, entry := range fp.log {
		_, target, _ := strings.Cut(entry, " ")
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if u.Path == path {
			out = append(out, u.Query())
		}
	}
	return out
}

// Issue #20: extending a known piece of text one character at a time must not
// tell whether a document outside the full tier contains it.
func TestPolicyTextSearchFindsFullTierOnly(t *testing.T) {
	fp := newFakePaperless(t)
	// A metadata tag wins over a full one.
	fp.docs[7] = &fakeDoc{ID: 7, Title: "Payslip", Tags: []int{tagInternal, tagConfidential}, Content: "Payslip electricity " + secretMarker}
	c := fp.policyClient(t)
	for _, tc := range []struct {
		query string
		want  []int
	}{
		// The metadata-tier and the untagged document contain these.
		{"content__icontains=iban+de0", nil},
		{"content__istartswith=tax", nil},
		{"text=" + secretMarker, nil},
		{"text=assessment&title__icontains=tax", nil},
		// The full-tier document is still found.
		{"text=electricity", []int{docFull}},
		{"content__icontains=amount+due", []int{docFull}},
		{"query=anything", []int{docFull}},
	} {
		status, data := send(t, c, "GET", "/api/documents/?"+tc.query, nil, "")
		if status != http.StatusOK || !slices.Equal(resultIDs(t, data), append([]int{}, tc.want...)) {
			t.Errorf("%s: status %d, found %v, want %v", tc.query, status, resultIDs(t, data), tc.want)
		}
		if decodeObject(t, data)["metadata_tier_excluded"] != true {
			t.Errorf("%s: the response doesn't say that documents were left out", tc.query)
		}
	}
}

// Which list parameters count as a text search. The unknown ones must.
func TestPolicyTextSearchParameters(t *testing.T) {
	fp := newFakePaperless(t)
	c := fp.policyClient(t)
	for query, limited := range map[string]bool{
		"":                              false,
		"page=2&page_size=5&fields=id":  false,
		"title_search=tax":              false,
		"title__icontains=tax":          false,
		"correspondent__id=1":           false,
		"document_type__name__iexact=x": false,
		"created__date__gte=2026-01-01": false,
		"archive_serial_number=7":       false,
		"custom_field_query=%5B201%2C%22exists%22%2Ctrue%5D":              false,
		"custom_fields__icontains=x":                                      false,
		"tags__id__all=103&ordering=-created&include_selection_data=true": false,

		"content__iendswith=x": true,
		"content__iexact=x":    true,
		"title_content=x":      true,
		"search=x":             true, // DRF's search filter covers the text
		"query=x":              true,
		"more_like_id=1":       true,
		"a_future_filter=x":    true,
		"content=x":            true,
		"Text=x":               true,
	} {
		fp.resetLog()
		status, data := send(t, c, "GET", "/api/documents/?"+query, nil, "")
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", query, status, data)
			continue
		}
		reqs := fp.requests(t, "/api/documents/")
		sent := reqs[len(reqs)-1]
		if got := sent.Get("tags__id__in") == "101,102" && sent.Get("tags__id__none") == "105,103,104"; got != limited {
			t.Errorf("%s: limited %v, want %v (sent %v)", query, got, limited, sent)
		}
		if _, noted := decodeObject(t, data)["metadata_tier_excluded"]; noted != limited {
			t.Errorf("%s: noted %v, want %v", query, noted, limited)
		}
	}
}

// The caller's own tag filters stay in force.
func TestPolicyTextSearchKeepsTagFilters(t *testing.T) {
	const both = "101,102"
	for _, tc := range []struct {
		name, query             string
		fullTags                string // empty: the two of testPolicyEnv
		wantAll, wantIn, reason string
	}{
		{name: "all", query: "tags__id__all=110", wantAll: "110", wantIn: both},
		{name: "all with a full tag", query: "tags__id__all=101,110&tags__id__in=103,110", wantAll: "101,110", wantIn: "103,110"},
		{name: "any of one", query: "tags__id__in=110&tags__id__all=106", wantAll: "106,110", wantIn: both},
		{name: "any of the full tags", query: "tags__id__in=102", wantIn: "102"},
		{name: "any of several", query: "tags__id__in=101,110", reason: "search once per tag"},
		{name: "any of several, one full tag", query: "tags__id__in=103,110", fullTags: "dp:public", wantAll: "101", wantIn: "103,110"},
		{name: "last value counts", query: "tags__id__in=101&tags__id__in=110", wantAll: "110", wantIn: both},
		{name: "unreadable any", query: "tags__id__in=x", reason: "tags__id__in must be a list of tag IDs"},
		{name: "unreadable all", query: "tags__id__all=101,", reason: "tags__id__all must be a list of tag IDs"},
		{name: "unreadable none", query: "tags__id__none=1.5", reason: "tags__id__none must be a list of tag IDs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := newFakePaperless(t)
			env := testPolicyEnv()
			if tc.fullTags != "" {
				env[envPolicyFullTags] = tc.fullTags
			}
			c := fp.clientWith(t, env)
			status, data := send(t, c, "GET", "/api/documents/?text=bill&"+tc.query, nil, "")
			if tc.reason != "" {
				assertBlocked(t, fp, status, data, "GET", "/api/documents/", tc.reason)
				return
			}
			sent := fp.requests(t, "/api/documents/")[0]
			if status != http.StatusOK || sent.Get("tags__id__all") != tc.wantAll || sent.Get("tags__id__in") != tc.wantIn {
				t.Errorf("status %d, sent %v; want all %q, any of %q", status, sent, tc.wantAll, tc.wantIn)
			}
		})
	}
}

func TestPolicyMoreLikeNeedsFullTier(t *testing.T) {
	fp := newFakePaperless(t)
	c := fp.policyClient(t)
	for query, reason := range map[string]string{
		"more_like_id=2":                "document 2 is not (tier: metadata)",
		"more_like_id=4":                "document 4 is not (tier: metadata)",
		"more_like_id=999":              "document 999 is not (tier: metadata)",
		"more_like_id=1&more_like_id=2": "document 2 is not",
		"more_like_id=1_0":              "more_like_id must be a document ID",
	} {
		status, data := send(t, c, "GET", "/api/documents/?"+query, nil, "")
		if status != http.StatusForbidden || !bytes.Contains(data, []byte(reason)) {
			t.Errorf("%s: %d %s, want 403 with %q", query, status, data, reason)
		}
	}
	for _, sent := range fp.requests(t, "/api/documents/") {
		if sent.Has("more_like_id") {
			t.Errorf("a refused request was sent: %v", sent)
		}
	}
}

func TestPolicyGlobalSearch(t *testing.T) {
	fp := newFakePaperless(t)
	// Paperless's own answer: it found the word in hidden text.
	fp.gets = map[string]any{"/api/search/": map[string]any{"total": 3, "tags": []any{map[string]any{"id": 110, "name": "bill"}},
		"documents": []any{map[string]any{"id": docMetadata, "title": "Tax assessment"}, map[string]any{"id": docUntagged, "title": "Unclassified letter"}}}}
	c := fp.policyClient(t)
	for _, tc := range []struct {
		query    string
		want     []float64
		textNote bool
	}{
		{"query=iban", nil, true},                                  // only in the text of document 2
		{"query=tax", []float64{docMetadata}, true},                // in its title
		{"query=electricity", []float64{docFull}, true},            // in text and title: listed once
		{"query=electricity&db_only=1", []float64{docFull}, false}, // titles only
		{"query=amount&db_only=1", nil, false},
	} {
		_, data := send(t, c, "GET", "/api/search/?"+tc.query, nil, "")
		got := decodeObject(t, data)
		var ids []float64
		for _, d := range got["documents"].([]any) {
			doc := d.(map[string]any)
			ids = append(ids, doc["id"].(float64))
			if _, has := doc["__search_hit__"]; has {
				t.Errorf("%s: unexpected search hit data: %v", tc.query, doc)
			}
		}
		if !slices.Equal(ids, tc.want) || got["total"] != float64(1+len(tc.want)) {
			t.Errorf("%s: documents %v, total %v; want %v and %d", tc.query, ids, got["total"], tc.want, 1+len(tc.want))
		}
		if _, noted := got["metadata_tier_excluded"]; noted != tc.textNote {
			t.Errorf("%s: noted %v, want %v", tc.query, noted, tc.textNote)
		}
		if bytes.Contains(data, []byte(secretMarker)) {
			t.Errorf("%s leaks: %s", tc.query, data)
		}
	}
}

func TestPolicyAutocompleteBlocked(t *testing.T) {
	fp := newFakePaperless(t)
	c := fp.policyClient(t)
	status, data := send(t, c, "GET", "/api/search/autocomplete/?term=ib", nil, "")
	assertBlocked(t, fp, status, data, "GET", "/api/search/autocomplete/", "autocomplete is not allowed")
}

func TestPolicySelectionDataByText(t *testing.T) {
	const path = "/api/documents/selection_data/"
	for key, blocked := range map[string]bool{
		"title__icontains": false, "title_search": false, "tags__id__all": false,
		"text": true, "query": true, "more_like_id": true, "content__icontains": true, "a_future_filter": true,
	} {
		fp := newFakePaperless(t)
		status, data := send(t, fp.policyClient(t), "POST", path, map[string]any{"all": true, "filters": map[string]any{key: "1"}}, "")
		if blocked {
			assertBlocked(t, fp, status, data, "POST", path, fmt.Sprintf("selecting documents by their text is not allowed (filter %q)", key))
		} else {
			assertPassed(t, fp, status, data, "POST", path)
		}
	}
	fp := newFakePaperless(t)
	status, data := send(t, fp.policyClient(t), "POST", path, []byte("all=true&filters.text=x"), "application/x-www-form-urlencoded")
	assertBlocked(t, fp, status, data, "POST", path, "must be a JSON object")
}

// The tools pass the note on.
func TestPolicyTextSearchThroughTools(t *testing.T) {
	fp := newFakePaperless(t)
	c := fp.policyClient(t)
	for tool, args := range map[string]map[string]any{
		"document_list": {"content": "IBAN"},
		"search_global": {"query": "IBAN"},
	} {
		if out := callToolRPC(t, c, tool, args); !strings.Contains(out, "metadata_tier_excluded") || strings.Contains(out, "Tax assessment") {
			t.Errorf("%s: %s", tool, out)
		}
	}
	if out := callToolRPC(t, c, "document_list", map[string]any{"title": "tax"}); !strings.Contains(out, "Tax assessment") {
		t.Errorf("a title search no longer finds the document: %s", out)
	}
}

// Issue #24: a request that leaves out the ID must not get text back.
func TestPolicyFieldsWithoutID(t *testing.T) {
	fp := newRestrictedPaperless(t)
	for name, env := range map[string]map[string]string{"restricted hidden": testPolicyEnv(), "restricted visible": restrictedEnv()} {
		t.Run(name, func(t *testing.T) {
			c := fp.clientWith(t, env)
			for _, path := range []string{
				"/api/documents/2/?fields=content,title", "/api/documents/4/?fields=content", "/api/documents/5/?fields=content,title",
				"/api/documents/?fields=content", "/api/documents/?fields=content,title,versions,user_can_change",
				"/api/documents/2/?fields=id&fields=content",
			} {
				status, data := send(t, c, "GET", path, nil, "")
				if status != http.StatusOK || bytes.Contains(data, []byte(secretMarker)) || bytes.Contains(data, []byte("Diagnosis")) {
					t.Errorf("%s: %d %s", path, status, data)
				}
			}
			_, data := send(t, c, "GET", "/api/documents/1/?fields=content,title", nil, "")
			if doc := decodeObject(t, data); doc["title"] == nil || !strings.Contains(fmt.Sprint(doc["content"]), publicMarker) {
				t.Errorf("full-tier document = %v, want title and text", doc)
			}
		})
	}
}

// Text of an object without an ID is removed even if Paperless sends it.
func TestPolicyUnidentifiedDocumentLosesText(t *testing.T) {
	for _, id := range []any{nil, "2", 1.5} {
		doc := map[string]any{"title": "x", "content": secretMarker, "__search_hit__": map[string]any{"highlights": secretMarker}}
		if id != nil {
			doc["id"] = id
		}
		fp := newFakePaperless(t)
		fp.gets = map[string]any{"/api/documents/2/": doc, "/api/documents/": paginatedResponse([]any{doc}, 1), "/api/trash/": paginatedResponse([]any{doc}, 1)}
		c := fp.policyClient(t)
		for path := range fp.gets {
			status, data := send(t, c, "GET", path, nil, "")
			if status != http.StatusOK || bytes.Contains(data, []byte(secretMarker)) || !bytes.Contains(data, []byte(`"title"`)) {
				t.Errorf("id %v, %s: %d %s", id, path, status, data)
			}
		}
	}
}

// Issue #21: text that may not be read may not be replaced either.
func TestPolicyContentWrite(t *testing.T) {
	for _, tc := range []struct {
		doc  int
		body map[string]any
		pass bool
	}{
		{docFull, map[string]any{"content": "corrected"}, true},
		{docMetadata, map[string]any{"title": "Tax 2025"}, true},
		{docMetadata, map[string]any{"content": "x"}, false},
		{docMetadata, map[string]any{"content": "", "title": "x"}, false},
		{docMetadata, map[string]any{"content": nil}, false},
		{docUntagged, map[string]any{"content": "x"}, false},
	} {
		for _, method := range []string{"PATCH", "PUT"} {
			fp := newFakePaperless(t)
			path := fmt.Sprintf("/api/documents/%d/", tc.doc)
			status, data := send(t, fp.policyClient(t), method, path, tc.body, "")
			if tc.pass {
				assertPassed(t, fp, status, data, method, path)
			} else {
				assertBlocked(t, fp, status, data, method, path, fmt.Sprintf("the text (content) of document %d may not be changed (tier: metadata)", tc.doc))
			}
		}
	}
}
