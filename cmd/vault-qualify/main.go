// Standalone selected native backend qualification. No production approval.
package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

//go:embed test-plan.json
var planJSON []byte
var manifestLine = regexp.MustCompile(`^([0-9a-f]{64})  (.+)$`)
var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var outcomeRE = regexp.MustCompile(`(?m)^\s*--- (PASS|FAIL|SKIP): (Test[^\s]+) \(`)
var passRE = regexp.MustCompile(`(?m)^PASS\s*$`)

const maxLog = 16 << 20

type outcome struct {
	Exit       int      `json:"exit"`
	Status     string   `json:"status"`
	Passed     []string `json:"passed"`
	Skipped    []string `json:"skipped"`
	Failed     []string `json:"failed"`
	Missing    []string `json:"missing"`
	Duplicates []string `json:"duplicates"`
}

func assess(log string, required []string, code int) outcome {
	o := outcome{Exit: code, Status: "FAIL", Passed: []string{}, Skipped: []string{}, Failed: []string{}, Missing: []string{}, Duplicates: []string{}}
	seen := map[string]bool{}
	allowed := map[string]bool{}
	for _, n := range required {
		allowed[n] = true
	}
	unexpected := false
	for _, m := range outcomeRE.FindAllStringSubmatch(log, -1) {
		if seen[m[2]] {
			o.Duplicates = append(o.Duplicates, m[2])
		}
		seen[m[2]] = true
		if !allowed[strings.SplitN(m[2], "/", 2)[0]] {
			unexpected = true
		}
		switch m[1] {
		case "PASS":
			o.Passed = append(o.Passed, m[2])
		case "SKIP":
			o.Skipped = append(o.Skipped, m[2])
		case "FAIL":
			o.Failed = append(o.Failed, m[2])
		}
	}
	for _, name := range required {
		if !seen[name] {
			o.Missing = append(o.Missing, name)
		}
	}
	for _, s := range [][]string{o.Passed, o.Skipped, o.Failed, o.Missing, o.Duplicates} {
		sort.Strings(s)
	}
	if code == 0 && !unexpected && len(o.Missing)+len(o.Duplicates)+len(o.Failed) == 0 && len(passRE.FindAllString(log, -1)) == 1 {
		o.Status = "PASS"
		if len(o.Skipped) > 0 {
			o.Status = "INCOMPLETE"
		}
	}
	return o
}
func digest(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), e
}
func safePath(base, name string) (string, error) {
	p := base
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, ":\\\x00") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", fmt.Errorf("unsafe manifest path: %q", name)
		}
		p = filepath.Join(p, part)
		st, e := os.Lstat(p)
		if e != nil {
			return "", e
		}
		if st.Mode()&os.ModeSymlink != 0 || st.Mode()&os.ModeIrregular != 0 || isReparse(st) {
			return "", fmt.Errorf("linked or irregular path: %s", name)
		}
	}
	st, e := os.Stat(p)
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file: %s", name)
	}
	return p, nil
}
func verify(base, target, suffix string) (map[string]string, map[string]any, string, error) {
	mp, e := safePath(base, "SHA256SUMS.txt")
	if e != nil {
		return nil, nil, "", e
	}
	st, e := os.Stat(mp)
	if e != nil || st.Size() > 8<<20 {
		return nil, nil, "", errors.New("invalid manifest size")
	}
	raw, e := os.ReadFile(mp)
	if e != nil {
		return nil, nil, "", e
	}
	manifestHash := fmt.Sprintf("%x", sha256.Sum256(raw))
	hashes := map[string]string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n"), "\n") {
		m := manifestLine.FindStringSubmatch(line)
		if m == nil {
			return nil, nil, "", errors.New("invalid manifest line")
		}
		name := m[2]
		key := strings.ToLower(name)
		if seen[key] {
			return nil, nil, "", errors.New("duplicate manifest path")
		}
		seen[key] = true
		path, e := safePath(base, name)
		if e != nil {
			return nil, nil, "", e
		}
		h, e := digest(path)
		if e != nil || h != m[1] {
			return nil, nil, "", fmt.Errorf("package hash mismatch: %s", name)
		}
		hashes[name] = h
	}
	// Match the offline reference's exact coverage, including unlisted files.
	if e := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 || isReparse(st) {
			return fmt.Errorf("linked package entry: %s", path)
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !st.Mode().IsRegular() || (rel != "SHA256SUMS.txt" && hashes[rel] == "") {
			return fmt.Errorf("unlisted or irregular package entry: %s", rel)
		}
		return nil
	}); e != nil {
		return nil, nil, "", e
	}
	for _, n := range []string{"VERIFICATION.json", "vault-qualify" + suffix, "guardian-native.test" + suffix, "nx2-native.test" + suffix} {
		if hashes[n] == "" {
			return nil, nil, "", fmt.Errorf("missing required manifest entry: %s", n)
		}
	}
	var metadata map[string]any
	b, e := os.ReadFile(filepath.Join(base, "VERIFICATION.json"))
	if e != nil {
		return nil, nil, "", e
	}
	if e = json.Unmarshal(b, &metadata); e != nil {
		return nil, nil, "", e
	}
	if metadata["synthetic_only"] != true || metadata["production_ready"] != false || metadata["nx2_operational_route_enabled"] != false || metadata["platform"] != target || !commitRE.MatchString(fmt.Sprint(metadata["commit"])) {
		return nil, nil, "", errors.New("not the matching gated laboratory package")
	}
	return hashes, metadata, manifestHash, nil
}

type limitWriter struct {
	buf      []byte
	overflow bool
}

func (w *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	remaining := maxLog - len(w.buf)
	if n > remaining {
		w.overflow = true
		p = p[:remaining]
	}
	w.buf = append(w.buf, p...)
	return n, nil
}
func cleanEnv() []string {
	var out []string
	for _, v := range os.Environ() {
		key, _, _ := strings.Cut(v, "=")
		k := strings.ToUpper(key)
		if strings.HasPrefix(k, "VAULT_") || strings.HasPrefix(k, "EVA_") || strings.HasPrefix(k, "NX2_") {
			continue
		}
		out = append(out, v)
	}
	return out
}
func run(base, bin string, required []string) (string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	w := &limitWriter{}
	cmd := exec.CommandContext(ctx, filepath.Join(base, bin), "-test.short", "-test.v", "-test.count=1", "-test.run", "^("+strings.Join(required, "|")+")$")
	cmd.Dir = base
	cmd.Env = cleanEnv()
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	code := 0
	if err != nil {
		code = 1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		if code == 0 {
			code = 1
		}
	}
	if ctx.Err() != nil {
		code = 124
	}
	if w.overflow {
		code = 125
	}
	log := strings.ReplaceAll(string(w.buf), "\r\n", "\n")
	if err != nil {
		log += "\nRUNNER ERROR: " + err.Error() + "\n"
	}
	if w.overflow {
		log += "\nOUTPUT LIMIT EXCEEDED\n"
	}
	return log, code
}
func zipReport(out string) error {
	f, e := os.OpenFile(out+".zip", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	z := zip.NewWriter(f)
	entries, e := os.ReadDir(out)
	if e == nil {
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				e = errors.New("unexpected evidence entry")
				break
			}
			var w io.Writer
			w, e = z.Create(entry.Name())
			if e != nil {
				break
			}
			var r *os.File
			r, e = os.Open(filepath.Join(out, entry.Name()))
			if e != nil {
				break
			}
			_, e = io.Copy(w, r)
			r.Close()
			if e != nil {
				break
			}
		}
	}
	e = errors.Join(e, z.Close(), f.Close())
	if e != nil {
		_ = os.Remove(out + ".zip")
	}
	return e
}

// Resolve the existing output parent so aliases cannot point back into the package.
func externalOutput(base, out string) error {
	parent, err := filepath.EvalSymlinks(filepath.Dir(out))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, filepath.Join(parent, filepath.Base(out)))
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("evidence must be outside application directory")
	}
	return nil
}
func execute(out string) int {
	exe, e := os.Executable()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	base, e := filepath.EvalSymlinks(filepath.Dir(exe))
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	if out == "" {
		out = filepath.Join(filepath.Dir(base), "TITANIUM-BACKEND-"+time.Now().UTC().Format("20060102T150405Z")+fmt.Sprintf("-%d", os.Getpid()))
	}
	out, e = filepath.Abs(out)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	if e = externalOutput(base, out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	if e = os.Mkdir(out, 0700); e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	report := map[string]any{"schema": 1, "scope": "selected-native-backend-only", "time_utc": time.Now().UTC().Format(time.RFC3339), "goos": runtime.GOOS, "goarch": runtime.GOARCH, "production_approval": false, "synthetic_only": true, "desktop_qualified": false, "status": "FAIL", "limitations": []string{"Local consistency, not attestation or upstream authentication.", "GUI, runtime provenance, portable codec and independent review remain separate.", "Windows GUARDIAN publication remains disabled."}}
	host, target, e := nativeTarget()
	if e == nil {
		report["native_target"] = target
		var hashes map[string]string
		var metadata map[string]any
		var mh string
		hashes, metadata, mh, e = verify(base, target, suffix)
		if e == nil {
			report["metadata"] = metadata
			report["manifest_sha256"] = mh
			report["manifest_entries"] = len(hashes)
			report["execution_sha256"] = map[string]string{"vault-qualify" + suffix: hashes["vault-qualify"+suffix], "guardian-native.test" + suffix: hashes["guardian-native.test"+suffix], "nx2-native.test" + suffix: hashes["nx2-native.test"+suffix]}
			var plans map[string]map[string][]string
			e = json.Unmarshal(planJSON, &plans)
			if e == nil {
				tests := map[string]outcome{}
				report["tests"] = tests
				status := "PASS"
				for _, name := range []string{"guardian", "nx2"} {
					required := plans[host][name]
					if len(required) == 0 {
						e = errors.New("missing test plan")
						break
					}
					log, code := run(base, name+"-native.test"+suffix, required)
					if e = os.WriteFile(filepath.Join(out, name+".log"), []byte(log), 0600); e != nil {
						break
					}
					o := assess(log, required, code)
					tests[name] = o
					if o.Status == "FAIL" {
						status = "FAIL"
					} else if o.Status == "INCOMPLETE" && status == "PASS" {
						status = "INCOMPLETE"
					}
					fmt.Printf("%s: %s (%d named passes)\n", name, o.Status, len(o.Passed))
				}
				if e == nil {
					_, _, finalHash, postErr := verify(base, target, suffix)
					if postErr != nil {
						e = fmt.Errorf("postflight integrity: %w", postErr)
					} else if finalHash != mh {
						e = errors.New("package changed during qualification")
					} else {
						report["status"] = status
					}
				}
			}
		}
	}
	if e != nil {
		report["error"] = e.Error()
	}
	raw, e := json.MarshalIndent(report, "", "  ")
	if e == nil {
		e = os.WriteFile(filepath.Join(out, "report.json"), append(raw, '\n'), 0600)
	}
	if e == nil {
		e = zipReport(out)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	fmt.Println("Evidence ZIP:", out+".zip", "Status:", report["status"])
	switch report["status"] {
	case "PASS":
		return 0
	case "INCOMPLETE":
		return 2
	default:
		return 1
	}
}
func main() {
	out := flag.String("output", "", "fresh evidence directory (default: beside application directory)")
	flag.Parse()
	if flag.NArg() != 0 {
		os.Exit(2)
	}
	os.Exit(execute(*out))
}
