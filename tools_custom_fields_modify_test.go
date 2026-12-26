package main

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestCustomFieldsModify(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    map[string]any
		wantAdd map[string]any
		wantRem []any
	}{
		{"set", map[string]any{"set": map[string]any{"3": "INV-1", "7": 12.5}},
			map[string]any{"3": "INV-1", "7": 12.5}, []any{}},
		{"set as JSON text, null value", map[string]any{"set": `{" 03 ": null}`, "remove": []any{}},
			map[string]any{"3": nil}, []any{}},
		{"remove", map[string]any{"remove": []any{float64(4)}, "set": map[string]any{}},
			map[string]any{}, []any{float64(4)}},
		{"both", map[string]any{"set": map[string]any{"3": []any{float64(9)}}, "remove": "[4]"},
			map[string]any{"3": []any{float64(9)}}, []any{float64(4)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got captured
			rh := newRouteHandler(t)
			rh.Handle("POST", "/api/documents/bulk_edit/", captureHandler(t, &got, 200, map[string]any{"task_id": "t"}))
			tc.args["documents"] = []any{float64(1), float64(2)}
			assertNotError(t, callTool(t, handleCustomFieldsModify(testClientAndServer(t, rh)), tc.args))
			want := map[string]any{
				"documents": []any{float64(1), float64(2)}, "method": "modify_custom_fields",
				"parameters": map[string]any{"add_custom_fields": tc.wantAdd, "remove_custom_fields": tc.wantRem},
			}
			if !reflect.DeepEqual(got.body, want) {
				t.Errorf("body = %v, want %v", got.body, want)
			}
		})
	}
}

func TestCustomFieldsModifyRefused(t *testing.T) {
	docs := []any{float64(1)}
	set := map[string]any{"3": "x"}
	for _, tc := range []struct {
		name, want string
		args       map[string]any
	}{
		{"no documents", "documents is required", map[string]any{"set": set}},
		{"all", "doesn't support all", map[string]any{"all": true, "set": set}},
		{"filters", "doesn't support filters", map[string]any{"documents": docs, "filters": map[string]any{"title": "x"}, "set": set}},
		{"nothing to do", "nothing to change", map[string]any{"documents": docs}},
		{"set is a list", "set must be an object", map[string]any{"documents": docs, "set": []any{float64(3)}}},
		{"field name", `"Invoice number" is not a custom field id`, map[string]any{"documents": docs, "set": map[string]any{"Invoice number": "x"}}},
		{"field twice", "names custom field 3 twice", map[string]any{"documents": docs, "set": map[string]any{"3": "x", "03": "y"}}},
		{"set and remove", "custom field 3 is in both", map[string]any{"documents": docs, "set": set, "remove": []any{float64(3)}}},
		{"remove twice", "remove lists 4 twice", map[string]any{"documents": docs, "remove": []any{float64(4), float64(4)}}},
		{"remove by name", "remove must be an array of integers", map[string]any{"documents": docs, "remove": []any{"Invoice"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertErrorContains(t, callTool(t, handleCustomFieldsModify(NewClient("http://unused", "unused")), tc.args), tc.want)
		})
	}
}

func TestCustomFieldsModifyWait(t *testing.T) {
	fastPolling(t)
	client, _ := bulkWaitServer(t, "pending", "success")
	result := callTool(t, handleCustomFieldsModify(client), map[string]any{
		"documents": []any{float64(1)}, "set": map[string]any{"3": "x"}, "wait": true,
	})
	assertNotError(t, result)
	if m := resultJSON(t, result); m["task"].(map[string]any)["status"] != "success" {
		t.Errorf("result = %v, want the finished task", m)
	}
}

// TestDocumentLinkHint covers the bare 403 for a document link value whose
// target the user may not change.
func TestDocumentLinkHint(t *testing.T) {
	rh := newRouteHandler(t)
	refuse := jsonHandler(t, http.StatusForbidden, map[string]string{"detail": "Insufficient permissions."})
	rh.Handle("POST", "/api/documents/bulk_edit/", refuse)
	rh.Handle("PATCH", "/api/documents/1/", refuse)
	client := testClientAndServer(t, rh)
	docs := []any{float64(1)}
	const hint = "change permission on every linked document"

	for name, result := range map[string]string{
		"modify":      allText(callTool(t, handleCustomFieldsModify(client), map[string]any{"documents": docs, "set": map[string]any{"3": []any{float64(9)}}})),
		"modify wait": allText(callTool(t, handleCustomFieldsModify(client), map[string]any{"documents": docs, "set": map[string]any{"3": []any{float64(9)}}, "wait": true})),
		"update":      allText(callTool(t, handleDocumentUpdate(client), map[string]any{"id": float64(1), "custom_fields": `[{"field": 3, "value": [9]}]`})),
	} {
		if !strings.Contains(result, hint) || !strings.Contains(result, "403") {
			t.Errorf("%s: %q, want the 403 with a hint about linked documents", name, result)
		}
	}
	if text := allText(callTool(t, handleDocumentUpdate(client), map[string]any{"id": float64(1), "title": "x"})); strings.Contains(text, hint) {
		t.Errorf("hint given without custom fields: %q", text)
	}
}

// allText joins every text content of a result (a hint is a separate one).
func allText(r *mcp.CallToolResult) string {
	var parts []string
	for _, c := range r.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}
