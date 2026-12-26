package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Documents and fields of the restricted view tests.
const (
	docRestricted = 5
	fieldAmount   = 204 // shown
	fieldStatus   = 205 // shown and writable
	fieldLinks    = 206 // a document link, not shown

	restrictedMarker = "RESTRICTED-SECRET-91c4"
)

func restrictedEnv() map[string]string {
	return merge(testPolicyEnv(), map[string]string{
		envPolicyRestrictedVisible:  "true",
		envPolicyRestrictedFields:   "Amount due",
		envPolicyRestrictedWritable: "Reimbursement status",
	})
}

// newRestrictedPaperless is newFakePaperless plus a restricted document with
// the marker in everything the agent must not see.
func newRestrictedPaperless(t *testing.T) *fakePaperless {
	fp := newFakePaperless(t)
	fp.fields[fieldAmount] = "Amount due"
	fp.fields[fieldStatus] = "Reimbursement status"
	fp.fields[fieldLinks] = "Related documents"
	fp.docs[docRestricted] = &fakeDoc{ID: docRestricted, Title: "Title " + restrictedMarker, Tags: []int{tagRestricted, tagInvoice},
		Content: "Diagnosis " + restrictedMarker,
		CustomFields: []map[string]any{
			{"field": fieldSummary, "value": "Summary " + restrictedMarker},
			{"field": fieldAmount, "value": "EUR120.00"},
			{"field": fieldStatus, "value": "To submit"},
			{"field": fieldLinks, "value": []int{docFull}},
		},
		Extra: map[string]any{
			"created": "2026-11-02", "added": "2026-11-03T08:00:00Z",
			"original_file_name": restrictedMarker + ".pdf", "archived_file_name": restrictedMarker + ".pdf",
			"storage_path": 3, "owner": 1, "archive_serial_number": 77, "a_future_key": restrictedMarker,
			"versions": []any{map[string]any{"id": docRestricted, "checksum": restrictedMarker}},
			"notes":    []any{map[string]any{"id": 9, "note": restrictedMarker}},
		},
	}
	fp.docs[docFull].Extra = map[string]any{"duplicate_documents": []any{
		map[string]any{"id": docRestricted, "title": restrictedMarker, "deleted_at": nil},
		map[string]any{"id": docUntagged, "title": "Unclassified letter", "deleted_at": nil},
	}}
	return fp
}

func (fp *fakePaperless) clientWith(t *testing.T, env map[string]string) *Client {
	t.Helper()
	opts, err := configurePolicy(context.Background(), getenvFrom(env), fp.srv.URL, "test-token", http.DefaultTransport, io.Discard)
	if err != nil {
		t.Fatalf("configurePolicy: %s", err)
	}
	fp.resetLog()
	return NewClient(fp.srv.URL, "test-token", opts...)
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("not a JSON object: %s", data)
	}
	return m
}

func resultIDs(t *testing.T, data []byte) []int {
	t.Helper()
	ids := []int{}
	results, _ := decodeObject(t, data)["results"].([]any) // null when empty
	for _, r := range results {
		ids = append(ids, int(r.(map[string]any)["id"].(float64)))
	}
	slices.Sort(ids)
	return ids
}

func TestRestrictedDocumentKeys(t *testing.T) {
	want := map[string]any{
		"id": float64(docRestricted), "restricted": true, "created": "2026-11-02", "added": "2026-11-03T08:00:00Z",
		"correspondent": nil, "document_type": nil, "tags": []any{float64(tagRestricted), float64(tagInvoice)},
		"custom_fields": []any{
			map[string]any{"field": float64(fieldAmount), "value": "EUR120.00"},
			map[string]any{"field": float64(fieldStatus), "value": "To submit"},
		},
	}
	equal := func(got map[string]any) {
		t.Helper()
		if !jsonEqual(got, want) {
			t.Errorf("document = %v,\nwant %v", got, want)
		}
	}
	fp := newRestrictedPaperless(t)
	c := fp.clientWith(t, restrictedEnv())
	_, data := send(t, c, "GET", "/api/documents/5/", nil, "")
	equal(decodeObject(t, data))
	_, data = send(t, c, "GET", fmt.Sprintf("/api/documents/?tags__id__all=%d&ordering=-created&page_size=25", tagRestricted), nil, "")
	list := decodeObject(t, data)
	if ids := resultIDs(t, data); !slices.Contains(ids, docRestricted) || list["restricted_excluded"] != nil {
		t.Errorf("tag filter: ids %v, restricted_excluded %v; want the restricted document listed", ids, list["restricted_excluded"])
	}
	for _, r := range list["results"].([]any) {
		if doc := r.(map[string]any); doc["id"] == float64(docRestricted) {
			equal(doc)
		}
	}

	// Without tags or content in the response, the tier is looked up.
	_, data = send(t, c, "GET", "/api/documents/5/?fields=title,versions,id", nil, "")
	if got := decodeObject(t, data); len(got) != 2 || got["restricted"] != true {
		t.Errorf("fields without tags: %v, want id and the marker only", got)
	}
	// Even an answer without an ID is reduced.
	_, data = send(t, c, "GET", "/api/documents/5/?fields=title", nil, "")
	if bytes.Contains(data, []byte(restrictedMarker)) {
		t.Errorf("fields=title leaks: %s", data)
	}

	// In lists, documents are recognised by place: these answers have neither
	// text nor a search hit, and the trash's have no tags either.
	fp.gets = map[string]any{"/api/trash/": paginatedResponse([]any{
		map[string]any{"id": docRestricted, "title": restrictedMarker}, map[string]any{"id": docMetadata, "title": "Kept"}}, 2)}
	for _, path := range []string{"/api/documents/?fields=id,title,original_file_name", "/api/trash/"} {
		_, data = send(t, c, "GET", path, nil, "")
		if !slices.Contains(resultIDs(t, data), docRestricted) || bytes.Contains(data, []byte(restrictedMarker)) || !bytes.Contains(data, []byte(`"title"`)) {
			t.Errorf("%s: want the restricted document without its title, others with it: %s", path, data)
		}
	}

	// Titles only when switched on.
	c = fp.clientWith(t, merge(restrictedEnv(), map[string]string{envPolicyRestrictedTitles: "true"}))
	want["title"] = "Title " + restrictedMarker
	_, data = send(t, c, "GET", "/api/documents/5/", nil, "")
	equal(decodeObject(t, data))
}

func TestRestrictedOffIsUnchanged(t *testing.T) {
	fp := newRestrictedPaperless(t)
	c := fp.clientWith(t, testPolicyEnv())
	_, data := send(t, c, "GET", "/api/documents/5/", nil, "")
	doc := decodeObject(t, data)
	if doc["restricted"] != nil || doc["original_file_name"] == nil || doc["content"] != nil {
		t.Errorf("document = %v, want ordinary metadata", doc)
	}
	_, data = send(t, c, "GET", "/api/documents/?text=diagnosis", nil, "")
	if ids := resultIDs(t, data); !slices.Equal(ids, []int{docRestricted}) || decodeObject(t, data)["restricted_excluded"] != nil {
		t.Errorf("ids = %v, want the search untouched", ids)
	}
	if status, _ := send(t, c, "GET", "/api/search/autocomplete/?term=x", nil, ""); status != http.StatusOK {
		t.Errorf("autocomplete: %d, want 200", status)
	}
}

// TestRestrictedListFilters checks which list requests may return restricted
// documents: only those that depend on nothing but their visible keys.
func TestRestrictedListFilters(t *testing.T) {
	fp := newRestrictedPaperless(t)
	plain := fp.clientWith(t, restrictedEnv())
	titles := fp.clientWith(t, merge(restrictedEnv(), map[string]string{envPolicyRestrictedTitles: "true"}))
	q := func(query string) string { return "custom_field_query=" + url.QueryEscape(query) }
	for _, tc := range []struct {
		c     *Client
		query string
		shown bool
	}{
		{plain, "", true},
		{plain, "page=1&page_size=50&truncate_content=true&fields=id,tags", true},
		{plain, "id__in=5&created__date__gte=2026-01-01&correspondent__id=1&document_type__id__in=2&tags__id__in=105", true},
		{plain, "custom_fields__id__all=204,205", true},
		{plain, q(`["Reimbursement status", "exact", "To submit"]`), true},
		{plain, q(`["AND", [[204, "gt", 100], ["NOT", ["Reimbursement status", "exists", false]]]]`), true},
		{plain, "ordering=custom_field_204", true},
		{titles, "title__icontains=t", true},
		{titles, "ordering=title", true},

		{plain, "text=diagnosis", false},
		{plain, "query=content:diagnosis", false},
		{plain, "title_search=title", false},
		{titles, "title_search=title", false}, // not worth telling apart from text
		{plain, "title__icontains=t", false},
		{plain, "content__icontains=diagnosis", false},
		{plain, "title_content=diagnosis", false},
		{plain, "custom_fields__icontains=x", false},
		{plain, "custom_fields__id__all=203", false},
		{plain, "custom_fields__id__in=204,203", false},
		{plain, "has_custom_fields=true", false},
		{plain, q(`["Summary", "icontains", "x"]`), false},
		{plain, q(`["OR", [["Amount due", "gt", 1], [203, "icontains", "x"]]]`), false},
		{plain, q(`["NOT", [203, "exists", true]]`), false},
		{plain, q(`[true, "exists", true]`), false},
		{plain, q(`not json`), false},
		{plain, "ordering=title", false},
		{plain, "ordering=custom_field_203", false},
		{plain, "ordering=created&ordering=title", false},
		{plain, "original_filename__icontains=x", false},
		{plain, "checksum__iexact=x", false},
		{plain, "archive_serial_number=77", false},
		{plain, "storage_path__id=3", false},
		{plain, "owner__id=1", false},
		{plain, "mime_type=application/pdf", false},
		{plain, "modified__date__gte=2026-01-01", false},
		{plain, "include_selection_data=true", false},
		{plain, "a_future_filter=x", false},
	} {
		fp.resetLog()
		status, data := send(t, tc.c, "GET", "/api/documents/?"+tc.query, nil, "")
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", tc.query, status, data)
			continue
		}
		_, noted := decodeObject(t, data)["restricted_excluded"]
		sent := strings.Contains(fp.log[0], "tags__id__none=105")
		if sent == tc.shown || noted == tc.shown {
			t.Errorf("%s: excluded %v, noted %v; want shown %v", tc.query, sent, noted, tc.shown)
		}
		if !tc.shown && slices.Contains(resultIDs(t, data), docRestricted) {
			t.Errorf("%s: returned the restricted document", tc.query)
		}
		if bytes.Contains(data, []byte(restrictedMarker)) && tc.c == plain {
			t.Errorf("%s: leaks: %s", tc.query, data)
		}
	}

	// An own tags__id__none is kept.
	fp.resetLog()
	send(t, plain, "GET", "/api/documents/?text=a&tags__id__none=110,+9", nil, "")
	if want := "tags__id__none=105%2C110%2C9"; !strings.Contains(fp.log[0], want) {
		t.Errorf("request %s, want %s", fp.log[0], want)
	}
	for query, reason := range map[string]string{
		// Paperless would ignore a filter with a part that isn't a number.
		"text=a&tags__id__none=x":       "tags__id__none must be a list of tag IDs",
		"text=a;b":                      "query string is malformed",
		"has_duplicates=true":           "has_duplicates is not available",
		"more_like_id=5":                "document 5 is restricted or was not found",
		"more_like_id=1&more_like_id=5": "document 5 is restricted",
		"more_like_id=999":              "document 999 is restricted or was not found",
		"more_like_id=1_0":              "more_like_id must be a document ID",
	} {
		fp.resetLog()
		status, data := send(t, plain, "GET", "/api/documents/?"+query, nil, "")
		assertBlocked(t, fp, status, data, "GET", "", reason)
	}
	if status, data := send(t, plain, "GET", "/api/documents/?more_like_id=1", nil, ""); status != http.StatusOK || slices.Contains(resultIDs(t, data), docRestricted) {
		t.Errorf("more_like_id=1: %d %s", status, data)
	}
}

func TestRestrictedGlobalSearch(t *testing.T) {
	fp := newRestrictedPaperless(t)
	fp.gets = map[string]any{"/api/search/": map[string]any{"total": 3, "tags": []any{map[string]any{"id": 110, "name": "bill"}},
		"documents": []any{map[string]any{"id": docRestricted, "title": restrictedMarker, "created": "2026-11-02"}, map[string]any{"id": docFull, "title": "Electricity bill"}}}}
	c := fp.clientWith(t, restrictedEnv())
	for query, want := range map[string]string{"query=bill": "text=bill", "query=bill&db_only=true": "title__icontains=bill"} {
		fp.resetLog()
		_, data := send(t, c, "GET", "/api/search/?"+query, nil, "")
		got := decodeObject(t, data)
		docs := got["documents"].([]any)
		if len(docs) != 1 || docs[0].(map[string]any)["id"] != float64(docFull) || got["total"] != float64(2) || got["restricted_excluded"] != true {
			t.Errorf("%s: %s, want only document 1 and total 2", query, data)
		}
		if len(fp.log) != 2 || !strings.Contains(fp.log[1], want) || !strings.Contains(fp.log[1], "tags__id__none=105") {
			t.Errorf("%s: requests %v, want a list without restricted documents", query, fp.log)
		}
	}
	status, data := send(t, c, "GET", "/api/search/autocomplete/?term=dia", nil, "")
	assertBlocked(t, fp, status, data, "GET", "/api/search/autocomplete/", "autocomplete is not available")
}

func TestRestrictedDuplicatesAreHidden(t *testing.T) {
	fp := newRestrictedPaperless(t)
	_, data := send(t, fp.clientWith(t, restrictedEnv()), "GET", "/api/documents/1/", nil, "")
	doc := decodeObject(t, data)
	list := doc["duplicate_documents"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != float64(docUntagged) || doc["content"] == nil {
		t.Errorf("document 1 = %v, want its text and only the unrestricted duplicate", doc)
	}
}

func TestRestrictedRequests(t *testing.T) {
	edit := func(method string, params map[string]any, docs ...int) map[string]any {
		return map[string]any{"documents": docs, "method": method, "parameters": params}
	}
	fields := func(add any, remove ...int) map[string]any {
		return map[string]any{"add_custom_fields": add, "remove_custom_fields": append([]int{}, remove...)}
	}
	patchLinks := func(links ...int) map[string]any {
		return map[string]any{"custom_fields": []any{
			map[string]any{"field": fieldPrivacyClass, "value": "internal"}, map[string]any{"field": fieldLinks, "value": links}}}
	}
	const bulk = "/api/documents/bulk_edit/"
	const readOnly = "document 5 is restricted and read-only"
	const link = "a document link to document 5 may not be added or removed"
	for _, tc := range []struct {
		name, method, path string
		body               any
		wantReason         string // empty: passes
	}{
		{"metadata", "GET", "/api/documents/5/metadata/", nil, "metadata of document 5 are not available (tier: restricted)"},
		{"metadata of a version", "GET", "/api/documents/50/metadata/", nil, "are not available (tier: restricted)"},
		{"notes", "GET", "/api/documents/5/notes/", nil, "notes of document 5"},
		{"share links", "GET", "/api/documents/5/share_links/", nil, "share_links of document 5"},
		{"download", "GET", "/api/documents/5/download/", nil, "tier: restricted"},
		{"history", "GET", "/api/documents/5/history/", nil, "tier: restricted"},
		{"notes of another", "GET", "/api/documents/2/notes/", nil, ""},
		{"AI suggestions", "GET", "/api/documents/1/ai_suggestions/", nil, "AI suggestions are not available"},
		{"trash list", "GET", "/api/trash/", nil, ""},
		{"trash action", "POST", "/api/trash/", map[string]any{"action": "restore", "documents": []int{3}}, "trash is not allowed"},

		{"patch", "PATCH", "/api/documents/5/", map[string]any{"title": "x"}, readOnly + " (only these custom fields may be changed, with bulk_edit modify_custom_fields: 205 (Reimbursement status))"},
		{"patch writable field", "PATCH", "/api/documents/5/", map[string]any{"custom_fields": []any{map[string]any{"field": fieldStatus, "value": "x"}}}, readOnly},
		{"delete", "DELETE", "/api/documents/5/", nil, readOnly},
		{"add note", "POST", "/api/documents/5/notes/", map[string]any{"note": "x"}, readOnly},
		{"rotate", "POST", "/api/documents/rotate/", map[string]any{"documents": []int{2, 5}, "degrees": 90}, readOnly},
		{"bulk delete", "POST", "/api/documents/delete/", map[string]any{"documents": []int{5}}, readOnly},
		{"bulk delete of another", "POST", "/api/documents/delete/", map[string]any{"documents": []int{2}}, ""},
		{"bulk delete unknown", "POST", "/api/documents/delete/", map[string]any{"documents": []int{999}}, "document 999 was not found"},
		{"bulk delete unreadable", "POST", "/api/documents/delete/", map[string]any{"documents": []any{true}}, "documents must be a list"},
		{"add ordinary tag", "POST", bulk, edit("add_tag", map[string]any{"tag": tagInvoice}, 5), readOnly},
		{"share link", "POST", "/api/share_links/", map[string]any{"document": 5}, "tier: restricted"},

		{"set writable field", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{"205": "Submitted"}), 5, 2), ""},
		{"remove writable field", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{}, fieldStatus), 5), ""},
		{"set shown field", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{"204": "EUR1"}), 5), readOnly},
		{"set writable and other", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{"205": "Submitted", "203": "x"}), 5), readOnly},
		{"remove hidden field", "POST", bulk, edit("modify_custom_fields", fields([]int{}, fieldSummary), 5), readOnly},
		{"set protected field", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{"201": "public"}), 5), "is protected"},

		{"selection data", "POST", "/api/documents/selection_data/", map[string]any{"documents": []int{5}}, readOnly},
		{"selection data of another", "POST", "/api/documents/selection_data/", map[string]any{"documents": []int{2}}, ""},
		{"selection data by filter", "POST", "/api/documents/selection_data/", map[string]any{"all": true, "filters": map[string]any{"content__icontains": "x"}}, "selecting documents by filter (all)"},

		// Links write to the linked document too.
		{"patch adds link", "PATCH", "/api/documents/1/", patchLinks(5), link},
		{"patch adds link next to an unreadable one", "PATCH", "/api/documents/1/", map[string]any{"custom_fields": []any{
			map[string]any{"field": fieldPrivacyClass, "value": "internal"}, map[string]any{"field": fieldLinks, "value": []any{true}}}}, "may not be added or removed"},
		{"patch adds other link", "PATCH", "/api/documents/1/", patchLinks(2), ""},
		{"patch keeps link", "PATCH", "/api/documents/6/", map[string]any{"custom_fields": []any{map[string]any{"field": fieldLinks, "value": []int{5, 1}}}}, ""},
		{"patch removes link", "PATCH", "/api/documents/6/", map[string]any{"custom_fields": []any{map[string]any{"field": fieldLinks, "value": []int{}}}}, link},
		{"patch removes link field", "PATCH", "/api/documents/6/", map[string]any{"custom_fields": []any{}}, link},
		{"patch without fields", "PATCH", "/api/documents/6/", map[string]any{"title": "x"}, ""},
		{"bulk adds link", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{"206": []int{5}}), 1), link},
		{"bulk keeps link", "POST", bulk, edit("modify_custom_fields", fields(map[string]any{"206": []int{5, 1}}), 6), ""},
		{"bulk removes link field", "POST", bulk, edit("modify_custom_fields", fields([]int{}, fieldLinks), 6), link},

		// The definitions of the shown fields are fixed.
		{"rename shown field", "PATCH", "/api/custom_fields/204/", map[string]any{"name": "x"}, "custom field 204 (Amount due) is protected"},
		{"take a shown field's name", "PATCH", "/api/custom_fields/203/", map[string]any{"name": "Amount due"}, `the custom field name "Amount due"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := newRestrictedPaperless(t)
			fp.docs[6] = &fakeDoc{ID: 6, Title: "Claim", Tags: []int{tagConfidential},
				CustomFields: []map[string]any{{"field": fieldLinks, "value": []int{docRestricted}}}}
			// 50 is a file version of the restricted document.
			fp.docs[50] = &fakeDoc{ID: 50, Deleted: true}
			fp.gets = map[string]any{"/api/documents/50/root/": map[string]any{"root_id": docRestricted}}
			c := fp.clientWith(t, restrictedEnv())
			status, data := send(t, c, tc.method, tc.path, tc.body, "")
			if tc.wantReason == "" {
				assertPassed(t, fp, status, data, tc.method, tc.path)
			} else {
				assertBlocked(t, fp, status, data, tc.method, tc.path, tc.wantReason)
			}
			if bytes.Contains(data, []byte(restrictedMarker)) {
				t.Errorf("leaks: %s", data)
			}
		})
	}
}

func TestRestrictedUploadLinks(t *testing.T) {
	fp := newRestrictedPaperless(t)
	c := fp.clientWith(t, restrictedEnv())
	upload := filepath.Join(t.TempDir(), "scan.pdf")
	if err := os.WriteFile(upload, []byte("%PDF-1.4"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, blocked := range map[int]bool{docRestricted: true, docFull: false} {
		text := allText(callTool(t, handleDocumentUpload(c), map[string]any{
			"file_path": upload, "custom_fields": map[string]any{fmt.Sprint(fieldLinks): []any{float64(link)}}}))
		if strings.Contains(text, "policy: a document link") != blocked {
			t.Errorf("upload with a link to %d: %s, want blocked %v", link, text, blocked)
		}
	}
}

// TestRestrictedNoLeakThroughAnyTool calls every tool serve offers for the
// restricted document and for its neighbours.
func TestRestrictedNoLeakThroughAnyTool(t *testing.T) {
	fp := newRestrictedPaperless(t)
	fp.gets = map[string]any{
		"/api/search/": map[string]any{"total": 1, "documents": []any{map[string]any{"id": docRestricted, "title": restrictedMarker}}},
		"/api/share_links/": paginatedResponse([]any{
			map[string]any{"id": 1, "document": docRestricted, "slug": restrictedMarker}}, 1),
		"/api/share_link_bundles/": paginatedResponse([]any{
			map[string]any{"id": 1, "documents": []int{docFull, docRestricted}, "slug": restrictedMarker}}, 1),
	}
	srv := remoteToolSet(fp.clientWith(t, restrictedEnv()), 1, slog.New(slog.DiscardHandler))
	tools := srv.ListTools()
	for _, doc := range []int{docRestricted, docFull} {
		var calls []leakCall
		for _, name := range slices.Sorted(maps.Keys(tools)) {
			calls = append(calls, leakCall{name, leakArgs(tools[name].Tool, doc, "")})
		}
		calls = append(calls, extraLeakCalls(doc)...)
		calls = append(calls,
			leakCall{"document_list", map[string]any{"text": "diagnosis", "full_content": true}},
			leakCall{"document_custom_fields_modify", map[string]any{"documents": []int{doc}, "set": map[string]any{fmt.Sprint(fieldStatus): "Submitted"}}})
		for i, call := range calls {
			msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
				"params": map[string]any{"name": call.tool, "arguments": call.args}})
			out, err := json.Marshal(srv.HandleMessage(context.Background(), msg))
			if err != nil {
				t.Fatal(err)
			}
			if leakScan(out, restrictedMarker)[restrictedMarker] {
				t.Errorf("%s %v leaks: %.600s", call.tool, call.args, out)
			}
			if call.tool == "document_custom_fields_modify" && call.args["set"] != nil && bytes.Contains(out, []byte(`"isError":true`)) {
				t.Errorf("setting a writable field on document %d failed: %.600s", doc, out)
			}
		}
	}
}

// TestPolicyHidesShareLinkSlugs covers issue #14, with the restricted view off.
func TestPolicyHidesShareLinkSlugs(t *testing.T) {
	fp := newFakePaperless(t)
	// 50 is a file version of the full-tier document.
	fp.docs[50] = &fakeDoc{ID: 50, Deleted: true}
	link := func(id int, doc any) map[string]any {
		return map[string]any{"id": id, "document": doc, "slug": fmt.Sprintf("slug-%d", id)}
	}
	fp.gets = map[string]any{
		"/api/documents/50/root/":       map[string]any{"root_id": docFull},
		"/api/share_links/":             paginatedResponse([]any{link(1, docFull), link(2, docMetadata), link(3, 50), link(4, 999), link(5, nil)}, 5),
		"/api/share_links/2/":           link(2, docMetadata),
		"/api/documents/1/share_links/": []any{link(1, docFull)},
		"/api/documents/2/share_links/": []any{link(2, docMetadata)},
		"/api/share_link_bundles/": paginatedResponse([]any{
			map[string]any{"id": 6, "documents": []int{docFull}, "slug": "slug-6"},
			map[string]any{"id": 7, "documents": []int{docFull, docMetadata}, "slug": "slug-7"},
			map[string]any{"id": 8, "documents": []int{}, "slug": "slug-8"}}, 3),
	}
	c := fp.policyClient(t)
	for path, want := range map[string][]int{
		"/api/share_links/": {1, 3}, "/api/share_links/2/": {}, "/api/share_link_bundles/": {6},
		"/api/documents/1/share_links/": {1}, "/api/documents/2/share_links/": {},
	} {
		status, data := send(t, c, "GET", path, nil, "")
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", path, status, data)
		}
		for id := 1; id <= 8; id++ {
			if got := bytes.Contains(data, fmt.Appendf(nil, `"slug-%d"`, id)); got != slices.Contains(want, id) {
				t.Errorf("%s: slug of link %d shown: %v, want links %v; body %s", path, id, got, want, data)
			}
		}
	}
}
