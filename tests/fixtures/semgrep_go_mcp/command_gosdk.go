package tools

import (
	"context"
	"encoding/json"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type RunArgs struct {
	Command string `json:"command"`
	Dir     string `json:"dir"`
}

// The official go-sdk: a typed handler, the struct field is the model's argument.
func run(ctx context.Context, req *mcp.CallToolRequest, args RunArgs) (*mcp.CallToolResult, any, error) {
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, err := exec.CommandContext(ctx, args.Command).CombinedOutput()
	_ = err
	return &mcp.CallToolResult{}, string(out), nil
}

// The same handler registered as a function literal.
func register(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "sh"}, func(ctx context.Context, req *mcp.CallToolRequest, args RunArgs) (*mcp.CallToolResult, any, error) {
		// ruleid: agentsec-go-mcp-tool-arg-to-command
		out, _ := exec.Command("sh", "-c", args.Command).Output()
		return &mcp.CallToolResult{}, string(out), nil
	})
}

// FP-bait: the typed argument only chooses the directory, the program is fixed.
func fixed(ctx context.Context, req *mcp.CallToolRequest, args RunArgs) (*mcp.CallToolResult, any, error) {
	cmd := exec.CommandContext(ctx, "git", "status")
	// ok: agentsec-go-mcp-tool-arg-to-command
	cmd.Dir = args.Dir
	out, _ := cmd.Output()
	return &mcp.CallToolResult{}, string(out), nil
}

// The go-sdk's untyped handler: the arguments arrive as raw JSON.
func rawHandler(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args RunArgs
	if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
		return nil, err
	}
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	_, err := exec.CommandContext(ctx, args.Command).CombinedOutput()
	return &mcp.CallToolResult{}, err
}
