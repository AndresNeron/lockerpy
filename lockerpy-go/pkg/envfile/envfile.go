// Package envfile is a small dotenv reader (KEY=VALUE, "export" prefix,
// quotes, comments, ${VAR} expansion) so the binary needs no dependencies.
package envfile

import (
	"bufio"
	"os"
	"strings"
)

// Parse reads dotenv text into an ordered list of key/value pairs.
func Parse(text string) [][2]string {
	var out [][2]string
	local := map[string]string{}
	lookup := func(k string) string {
		if v, ok := local[k]; ok {
			return v
		}
		return os.Getenv(k)
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		switch {
		case len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"':
			val = unescape(val[1 : len(val)-1])
			val = os.Expand(val, lookup)
		case len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'':
			val = val[1 : len(val)-1] // literal
		default:
			if i := strings.Index(val, " #"); i >= 0 { // inline comment
				val = strings.TrimSpace(val[:i])
			}
			val = os.Expand(val, lookup)
		}
		local[key] = val
		out = append(out, [2]string{key, val})
	}
	return out
}

func unescape(s string) string {
	r := strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\\`, `\`)
	return r.Replace(s)
}

// Load reads path and sets variables that are not already in the environment
// (same default as python-dotenv's load_dotenv).
func Load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, kv := range Parse(string(b)) {
		if _, exists := os.LookupEnv(kv[0]); !exists {
			os.Setenv(kv[0], kv[1])
		}
	}
	return nil
}
