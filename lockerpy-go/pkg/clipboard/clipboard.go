// Package clipboard copies the last JSON value of a decrypted payload to the
// system clipboard. Text is passed through stdin, never through argv.
package clipboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

var errInvalid = errors.New("decrypted content is not valid UTF-8 JSON")

// ExtractLastValue is the equivalent of `jq -r 'to_entries | .[-1].value'`
// without a trailing newline. Object key order of the document is respected.
// Errors never include any decrypted content.
func ExtractLastValue(content []byte) (string, error) {
	content = bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(content) {
		return "", errInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	tok, err := dec.Token()
	if err != nil {
		return "", errInvalid
	}
	delim, ok := tok.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return "", errors.New("JSON must be a non-empty object or array")
	}

	var last json.RawMessage
	for dec.More() {
		if delim == '{' {
			if _, err := dec.Token(); err != nil { // key
				return "", errInvalid
			}
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", errInvalid
		}
		last = raw
	}
	if _, err := dec.Token(); err != nil { // closing delimiter
		return "", errInvalid
	}
	if _, err := dec.Token(); err != io.EOF { // no trailing data
		return "", errInvalid
	}
	if last == nil {
		return "", errors.New("JSON must be a non-empty object or array")
	}

	if len(last) > 0 && last[0] == '"' {
		var s string
		if err := json.Unmarshal(last, &s); err != nil {
			return "", errInvalid
		}
		return strings.TrimSuffix(s, "\n"), nil // drop only one final newline
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, last, "", "  "); err != nil {
		return "", errInvalid
	}
	return buf.String(), nil
}

// Copy sends text to the system clipboard.
func Copy(text string) error {
	var args []string
	switch {
	case runtime.GOOS == "darwin" && have("pbcopy"):
		args = []string{"pbcopy"}
	case os.Getenv("WAYLAND_DISPLAY") != "" && have("wl-copy"):
		args = []string{"wl-copy"}
	case have("xclip"):
		args = []string{"xclip", "-selection", "clipboard"}
	default:
		return errors.New("no clipboard tool found (install xclip or wl-clipboard)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// xclip stays in the background to serve the selection, so stdout/stderr
	// must stay unpiped (nil = /dev/null) or Run would hang.
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Run(); err != nil {
		return errors.New(args[0] + " failed")
	}
	return nil
}

// CopyLastValue extracts and copies in one step.
func CopyLastValue(content []byte) error {
	s, err := ExtractLastValue(content)
	if err != nil {
		return err
	}
	return Copy(s)
}

func have(bin string) bool { _, err := exec.LookPath(bin); return err == nil }
