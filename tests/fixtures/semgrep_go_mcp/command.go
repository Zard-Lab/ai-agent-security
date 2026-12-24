package tools

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/mark3labs/mcp-go/mcp"
)

var allowed = map[string]bool{"git": true, "ls": true}

// mark3labs/mcp-go: the program to run comes from the tool argument.
func runTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog, _ := request.RequireString("program")
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, err := exec.Command(prog, "--version").Output()
	_ = err
	return mcp.NewToolResultText(string(out)), nil
}

// A shell script built from the argument.
func shellTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	script := request.GetString("script", "")
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.CommandContext(ctx, "sh", "-c", script).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// Taint through a local variable and a concatenation.
func chainedTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := request.GetArguments()
	name := args["name"].(string)
	line := "echo " + name
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command("bash", "-c", line).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// FP-bait: a fixed program with a fixed script never sees the argument.
func fixedTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	_, _ = request.RequireString("ignored")
	// ok: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command("git", "status").Output()
	return mcp.NewToolResultText(string(out)), nil
}

// FP-bait: the argument itself runs, after an allow-list check that returns.
func allowListTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog, _ := request.RequireString("program")
	if !allowed[prog] {
		return mcp.NewToolResultError("not allowed"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog, "--version").Output()
	return mcp.NewToolResultText(string(out)), nil
}

// FP-bait: a function that is not a tool handler may run what it likes.
func notAHandler(name string) {
	// ok: agentsec-go-mcp-tool-arg-to-command
	_ = exec.Command(name).Run()
}

// ---- path ----

// Tool argument as a file path.
func readTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	path, _ := request.RequireString("path")
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(path)
	return mcp.NewToolResultText(string(data)), nil
}

// Joined under a base folder still escapes with "..".
func writeTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	full := filepath.Join("/srv/data", name)
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	_ = os.WriteFile(full, []byte("x"), 0o600)
	return mcp.NewToolResultText("ok"), nil
}

// FP-bait: only the base name survives.
func baseTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(filepath.Join("/srv/data", filepath.Base(name)))
	return mcp.NewToolResultText(string(data)), nil
}

// FP-bait: a containment helper decides the path.
func safeTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	p, err := safeResolvePath("/srv/data", name)
	if err != nil {
		return mcp.NewToolResultError("bad path"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(p)
	return mcp.NewToolResultText(string(data)), nil
}

func safeResolvePath(root, name string) (string, error) { return filepath.Join(root, name), nil }

// FP-bait: fixed path.
func fixedPathTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	_, _ = request.RequireString("ignored")
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile("/etc/app/config.json")
	return mcp.NewToolResultText(string(data)), nil
}

// ---- ssrf ----

func fetchTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	url, _ := request.RequireString("url")
	// ruleid: agentsec-go-mcp-tool-arg-to-http-request
	resp, err := http.Get(url)
	if err != nil {
		return mcp.NewToolResultError("x"), nil
	}
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}

func reqTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target := request.GetString("target", "")
	// ruleid: agentsec-go-mcp-tool-arg-to-http-request
	req, _ := http.NewRequestWithContext(ctx, "GET", target, nil)
	_ = req
	return mcp.NewToolResultText("ok"), nil
}

// FP-bait: the host is fixed, the argument is only a query value.
func apiTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	q := request.GetString("q", "")
	_ = q
	// ok: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get("https://api.example.com/search")
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}

// FP-bait: a validator vets the URL first.
func vettedTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	good, err := validateURL(u)
	if err != nil {
		return mcp.NewToolResultError("blocked"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(good)
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}

func validateURL(u string) (string, error) { return u, nil }
