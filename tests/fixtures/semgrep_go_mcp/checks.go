package tools

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

var allowedPrograms = []string{"git", "ls"}

// ---- allow-list guard clauses ----

// The checked argument itself runs, after a guard clause that returns.
func allowListGuard(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog := request.GetString("program", "")
	if !allowed[prog] {
		return mcp.NewToolResultError("not allowed"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog).Output()
	return mcp.NewToolResultText(string(out)), nil
}

func allowListCommaOk(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog := request.GetString("program", "")
	if _, ok := allowed[prog]; !ok {
		return mcp.NewToolResultError("not allowed"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog).Output()
	return mcp.NewToolResultText(string(out)), nil
}

func allowListSlice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog := request.GetString("program", "")
	if !slices.Contains(allowedPrograms, prog) {
		return mcp.NewToolResultError("not allowed"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// The check only logs, so the argument still runs.
func allowListOnlyLogs(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog := request.GetString("program", "")
	if !allowed[prog] {
		log.Printf("unexpected program %s", prog)
	}
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// A different argument was checked.
func allowListOtherArgument(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog := request.GetString("program", "")
	profile := request.GetString("profile", "")
	if !allowed[profile] {
		return mcp.NewToolResultError("not allowed"), nil
	}
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// The command runs before the check.
func allowListTooLate(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	prog := request.GetString("program", "")
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command(prog).Output()
	if !allowed[prog] {
		return mcp.NewToolResultError("not allowed"), nil
	}
	return mcp.NewToolResultText(string(out)), nil
}

// ---- validators that return only an error or a bool ----

func errorOnlyValidator(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	if err := checkAllowed(u); err != nil {
		return mcp.NewToolResultError("blocked"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(u)
	return mcp.NewToolResultText(resp.Status), nil
}

func errorOnlyValidatorTwoSteps(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	err := checkAllowed(u)
	if err != nil {
		return mcp.NewToolResultError("blocked"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(u)
	return mcp.NewToolResultText(resp.Status), nil
}

func boolValidator(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	if !isAllowedHost(u) {
		return mcp.NewToolResultError("blocked"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(u)
	return mcp.NewToolResultText(resp.Status), nil
}

// The validator's answer is thrown away.
func validatorIgnored(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	_ = checkAllowed(u)
	// ruleid: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(u)
	return mcp.NewToolResultText(resp.Status), nil
}

// An unrelated call that can fail is not a check.
func unrelatedErrorCheck(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	if err := checkoutBranch(u); err != nil {
		return mcp.NewToolResultError("x"), nil
	}
	// ruleid: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(u)
	return mcp.NewToolResultText(resp.Status), nil
}

func checkAllowed(u string) error    { return nil }
func isAllowedHost(u string) bool    { return true }
func checkoutBranch(u string) error  { return nil }
func containerPath(n string) string  { return "/containers/" + n }
func unsafeJoin(a, b string) string  { return a + "/" + b }
func pathWithinRoot(n string) string { return n }

// ---- helper names that only look like a check ----

func lookalikeContainer(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(containerPath(name))
	return mcp.NewToolResultText(string(data)), nil
}

func lookalikeUnsafe(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(unsafeJoin("/srv", name))
	return mcp.NewToolResultText(string(data)), nil
}

func realContainment(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(pathWithinRoot(name))
	return mcp.NewToolResultText(string(data)), nil
}

// ---- the containment checks the rule's own message recommends ----

func relCheck(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	full := filepath.Join("/srv/data", request.GetString("name", ""))
	rel, err := filepath.Rel("/srv/data", full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return mcp.NewToolResultError("outside"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(full)
	return mcp.NewToolResultText(string(data)), nil
}

func isLocalCheck(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	if !filepath.IsLocal(name) {
		return mcp.NewToolResultError("outside"), nil
	}
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(filepath.Join("/srv/data", name))
	return mcp.NewToolResultText(string(data)), nil
}

// The relative path is computed and never looked at.
func relIgnored(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	full := filepath.Join("/srv/data", request.GetString("name", ""))
	rel, _ := filepath.Rel("/srv/data", full)
	log.Println(rel)
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(full)
	return mcp.NewToolResultText(string(data)), nil
}

// ---- shell forms ----

func absoluteShell(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	script := request.GetString("script", "")
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command("/bin/sh", "-c", script).Output()
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	_ = exec.Command("cmd", "/C", script).Run()
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	_ = exec.Command("bash", "-lc", "echo "+strconv.Quote(script)).Run()
	return mcp.NewToolResultText(string(out)), nil
}

// FP-bait: a fixed program, the argument is one argv element.
func argvElement(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	// ok: agentsec-go-mcp-tool-arg-to-command
	out, _ := exec.Command("git", "-c", name).Output()
	// ok: agentsec-go-mcp-tool-arg-to-command
	_ = exec.Command("sh", "-c", "echo "+shellescape.Quote(name)).Run()
	return mcp.NewToolResultText(string(out)), nil
}

// ---- other handler shapes ----

type FileArgs struct {
	Path string `json:"path"`
}

// mcp-go typed handler (mcp.NewTypedToolHandler).
func typedHandler(ctx context.Context, request mcp.CallToolRequest, args FileArgs) (*mcp.CallToolResult, error) {
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(args.Path)
	return mcp.NewToolResultText(string(data)), nil
}

// mcp-go structured handler (mcp.NewStructuredToolHandler).
func structuredHandler(ctx context.Context, request mcp.CallToolRequest, args FileArgs) (FileArgs, error) {
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	_, err := os.ReadFile(args.Path)
	return args, err
}

// FP-bait: a typed handler that keeps only the base name.
func typedHandlerSafe(ctx context.Context, request mcp.CallToolRequest, args FileArgs) (*mcp.CallToolResult, error) {
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(filepath.Join("/srv/data", filepath.Base(args.Path)))
	return mcp.NewToolResultText(string(data)), nil
}

func boundArguments(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args FileArgs
	if err := request.BindArguments(&args); err != nil {
		return nil, err
	}
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(args.Path)
	return mcp.NewToolResultText(string(data)), nil
}

// FP-bait: the struct was filled from the app's own config, not the request.
func ownConfig(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var cfg FileArgs
	if err := json.Unmarshal(defaultConfig, &cfg); err != nil {
		return nil, err
	}
	// ok: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(cfg.Path)
	return mcp.NewToolResultText(string(data)), nil
}

// ---- split then index: an element of the caller's input is still the caller's input ----

func splitThenIndexCommand(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	fields := strings.Fields(request.GetString("cmdline", ""))
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	_ = exec.Command(fields[0], fields[1:]...).Run()
	return mcp.NewToolResultText("ok"), nil
}

func splitThenIndexPath(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	parts := strings.Split(request.GetString("p", ""), ",")
	// ruleid: agentsec-go-mcp-tool-arg-to-file-path
	data, _ := os.ReadFile(parts[0])
	return mcp.NewToolResultText(string(data)), nil
}

func splitThenIndexURL(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	urls := strings.Split(request.GetString("u", ""), ",")
	// ruleid: agentsec-go-mcp-tool-arg-to-http-request
	resp, _ := http.Get(urls[0])
	_ = resp
	return mcp.NewToolResultText("ok"), nil
}

// ---- known false positive: a lookup used by value ----
// The value comes from a fixed map, so this is safe, but an index expression cannot be told from
// fields[0] above without types, so it fires. Pinned so a change that clears it is noticed; the
// supported allow-list form is the guard clause on the key (allowListGuard, allowListCommaOk).

func lookupByValue(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	bin, ok := binaries[name]
	if !ok {
		return mcp.NewToolResultError("not allowed"), nil
	}
	// ruleid: agentsec-go-mcp-tool-arg-to-command
	_ = exec.Command(bin).Run()
	return mcp.NewToolResultText("ok"), nil
}

var binaries = map[string]string{"git": "/usr/bin/git"}
