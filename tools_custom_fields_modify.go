package main

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// document_custom_fields_modify is document_bulk_edit's modify_custom_fields
// on its own: explicit documents only and no other bulk method, so serve can
// offer it without opening the rest of document_bulk_edit.

func registerCustomFieldsModifyTool(srv *server.MCPServer, client *Client) {
	srv.AddTool(
		mcp.NewTool("document_custom_fields_modify",
			append([]mcp.ToolOption{
				mcp.WithDescription("Set or remove single custom fields on one or more documents. Every other custom field stays as it is, unlike document_update, whose custom_fields replaces the whole set. All listed documents get the same change. Needs change permission on every document, and on the documents a document link field points to. The server queues a bulk task and returns its task_id at once; missing permissions (a 403) and invalid values (a 400) fail the call itself, with nothing changed. Pass wait: true to wait for the task; when it has finished the change is done."),
				withJSONArray("documents", mcp.Description("Array of document IDs"), mcp.Required(), mcp.Items(map[string]any{"type": "integer"})),
				withJSONObject("set", mcp.Description("Object mapping custom field id to its new value, e.g. {\"3\": \"INV-1\", \"7\": 12.5}. A field the document doesn't have yet is added; null keeps or adds the field with no value. A select field takes the option id, not its label (custom_field_list shows both)")),
				withJSONArray("remove", mcp.Description("Array of custom field IDs to remove from the documents, with their values"), mcp.Items(map[string]any{"type": "integer"})),
			}, waitToolOptions()...)...,
		),
		handleCustomFieldsModify(client),
	)
}

func handleCustomFieldsModify(client *Client) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if errRes := rejectSelectionArgs(request, "document_custom_fields_modify"); errRes != nil {
			return errRes, nil
		}
		documents, errRes := getDocumentIDs(request)
		if errRes != nil {
			return errRes, nil
		}
		set, errRes := customFieldsToSet(request)
		if errRes != nil {
			return errRes, nil
		}
		remove, _, err := getJSONInts(request, "remove")
		if err != nil {
			return errResult(err.Error()), nil
		}
		if len(set) == 0 && len(remove) == 0 {
			return errResult("nothing to change; give set, remove or both"), nil
		}
		if d, dup := firstDuplicate(remove); dup {
			return errResult(fmt.Sprintf("remove lists %d twice", d)), nil
		}
		for _, id := range remove {
			if _, both := set[strconv.Itoa(id)]; both {
				return errResult(fmt.Sprintf("custom field %d is in both set and remove; pick one", id)), nil
			}
		}
		if remove == nil {
			remove = []int{} // required upstream, may be empty
		}
		wait, timeout, errRes := getWaitOptions(request)
		if errRes != nil {
			return errRes, nil
		}

		path := "/api/documents/bulk_edit/"
		resp, err := client.Post(ctx, path, map[string]any{
			"documents":  documents,
			"method":     "modify_custom_fields",
			"parameters": map[string]any{"add_custom_fields": set, "remove_custom_fields": remove},
		})
		return respondWithWait(ctx, client, request, wait, timeout, resp, err, "POST", path, nil, documentLinkHint)
	}
}

// customFieldsToSet reads set: field ids normalised to plain numbers, values
// left to the server.
func customFieldsToSet(request mcp.CallToolRequest) (map[string]any, *mcp.CallToolResult) {
	set := map[string]any{}
	if !argIsSet(request.GetArguments()["set"]) {
		return set, nil
	}
	v, _, err := getJSONArg(request, "set")
	if err != nil {
		return nil, errResult(err.Error())
	}
	given, ok := v.(map[string]any)
	if !ok {
		return nil, errResult(`set must be an object mapping custom field id to value, e.g. {"3": "INV-1"}`)
	}
	for key, value := range given {
		id, err := strconv.Atoi(strings.TrimSpace(key))
		if err != nil || id < 1 {
			return nil, errResult(fmt.Sprintf("set: %q is not a custom field id; use the id from custom_field_list, not the name", key))
		}
		if _, dup := set[strconv.Itoa(id)]; dup {
			return nil, errResult(fmt.Sprintf("set names custom field %d twice", id))
		}
		set[strconv.Itoa(id)] = value
	}
	return set, nil
}

// documentLinkHint explains the bare 403 paperless-ngx gives when a document
// link value names a document the user may not change
// (validate_documentlink_targets). The trailing period tells it apart from
// the 403 for the edited document itself.
var documentLinkHint = apiHint{
	status: http.StatusForbidden,
	phrase: "Insufficient permissions.",
	text:   "If the custom fields include a document link, this can mean that a linked document isn't visible to you or that you may not change it: paperless-ngx needs change permission on every linked document, also on links that stay as they are. Leave that field out by changing single fields with document_custom_fields_modify, or ask for permission on the linked documents.",
}
