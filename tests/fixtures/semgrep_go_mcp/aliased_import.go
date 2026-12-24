package tools

import (
	"context"
	"net/http"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
)

// The package is imported under another name.
func aliased(ctx context.Context, request mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
	// ruleid: agentsec-go-mcp-tool-arg-to-http-request
	resp, err := http.DefaultClient.Get(request.GetString("url", ""))
	if err != nil {
		return nil, err
	}
	return mcpgo.NewToolResultText(resp.Status), nil
}
