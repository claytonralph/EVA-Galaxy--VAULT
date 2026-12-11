// Package vault invokes the verified EVA-GALAXY VAULT 2.0 engine.
package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
)

const Version = "0.2.0"

var hashes = map[string]string{
	"windows/amd64": "c9cd26167743f96ca49358b279ab7aba2f25411721ede21d77e4d1c8d01c3aab",
	"linux/amd64":   "d12a16d2bac60ecce54506391ecabfabc0f5b9d8e47a90b200bb11945ac033a0",
	"darwin/amd64":  "73d9a0187c75afe3893f129da2d604953396f50c28e90d4f7ba348340723e8df",
	"darwin/arm64":  "5f3ae2638e9c8dc0137b9baee681fd7ffef3b9d869852e0f0019e2ed7eb1a824",
}

// Request is sent only through stdin. Never log this value; it contains secrets.
type Request struct {
	IdentityFile string   `json:"identity_file"`
	Unlock       string   `json:"unlock"`
	Password     string   `json:"password"`
	ContactFile  string   `json:"contact_file"`
	ArchiveFile  string   `json:"archive_file"`
	Files        []string `json:"files"`
}

// Options contains only non-secret operation parameters. Pins must be independently confirmed.
type Options struct {
	Mode, SenderPin, RecipientPin, Workspace string
	Compress, Pad                            bool
}

// Client requires a trusted local installation and a private, executable temporary directory.
// Active compromise of the calling account or OS is outside this protection.
type Client struct{ binary string }

func New(binary string, consent ...bool) (*Client, error) {
	if len(consent) > 1 || (len(consent) == 1 && !consent[0]) {
		return nil, errors.New("engine use declined or invalid options")
	}
	p, e := filepath.Abs(binary)
	if e != nil {
		return nil, e
	}
	c := &Client{p}
	if e = c.verify(); e != nil {
		return nil, e
	}
	return c, nil
}

// copyVerified hashes the exact bytes copied (or read if dst is nil).
func (c *Client) copyVerified(dst io.Writer) error {
	expected := hashes[runtime.GOOS+"/"+runtime.GOARCH]
	if expected == "" {
		return errors.New("unsupported platform")
	}
	f, e := os.Open(c.binary)
	if e != nil {
		return errors.New("engine unavailable")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 64<<20 {
		return errors.New("engine not a supported regular file")
	}
	h := sha256.New()
	var w io.Writer = h
	if dst != nil {
		w = io.MultiWriter(dst, h)
	}
	n, e := io.Copy(w, io.LimitReader(f, (64<<20)+1))
	if e != nil || n != st.Size() || n > 64<<20 || hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("engine integrity verification failed")
	}
	return nil
}
func (c *Client) verify() error { return c.copyVerified(nil) }

// Stage an exclusively created copy in a private temporary directory. The
// original installation path is never executed after its hash is checked.
// This mitigates substitution in that directory, not active same-account tampering.
func (c *Client) stage() (string, func(), error) {
	dir, e := os.MkdirTemp("", "eva-vault-engine-")
	if e != nil {
		return "", nil, errors.New("cannot create private engine workspace")
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	name := "vault-engine"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		cleanup()
		return "", nil, errors.New("cannot stage engine")
	}
	e = c.copyVerified(f)
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		cleanup()
		return "", nil, errors.New("staged engine integrity verification failed")
	}
	if runtime.GOOS != "windows" {
		if e = os.Chmod(path, 0500); e != nil {
			cleanup()
			return "", nil, errors.New("cannot protect staged engine")
		}
	}
	return path, cleanup, nil
}
func validPin(p string) bool { b, e := hex.DecodeString(p); return e == nil && len(b) == 32 }

// Run invokes only user-credential operations; it never selects fixture credentials.
// On interruption preserve the workspace and use VAULT recovery tools.
func (c *Client) Run(ctx context.Context, op string, req Request, opts Options) (map[string]any, error) {
	exchange := op == "exchange-create" || op == "exchange-verify" || op == "exchange-restore"
	switch op {
	case "identity-create", "identity-open", "contact-export", "contact-inspect", "exchange-create", "exchange-verify", "exchange-restore":
	default:
		return nil, errors.New("unsupported operation")
	}
	args := []string{"-op", op, "-private-lab", "-private-stdin"}
	needsIdentity := op == "identity-create" || op == "identity-open" || op == "contact-export" || op == "exchange-create" || (exchange && opts.Mode != "PERSONAL")
	if needsIdentity && (req.IdentityFile == "" || req.Unlock == "") {
		return nil, errors.New("user identity and unlock required")
	}
	if (op == "contact-export" || op == "contact-inspect") && req.ContactFile == "" {
		return nil, errors.New("contact path required")
	}
	if exchange {
		if opts.Mode != "PERSONAL" && opts.Mode != "QUANTUM" && opts.Mode != "FORTRESS" {
			return nil, errors.New("invalid mode")
		}
		if !validPin(opts.SenderPin) {
			return nil, errors.New("independently confirmed sender pin required")
		}
		if opts.Mode != "QUANTUM" && (req.Password == "" || req.Password == req.Unlock) {
			return nil, errors.New("distinct archive password required")
		}
		if opts.Mode == "QUANTUM" && req.Password != "" {
			return nil, errors.New("QUANTUM does not accept an archive password")
		}
		args = append(args, "-public-import", "-mode", opts.Mode, "-sender-pin", opts.SenderPin)
		if op == "exchange-create" {
			if len(req.Files) == 0 || opts.Workspace == "" {
				return nil, errors.New("files and workspace required")
			}
			if opts.Mode != "PERSONAL" {
				if !validPin(opts.RecipientPin) || req.ContactFile == "" {
					return nil, errors.New("recipient contact and independently confirmed pin required")
				}
				args = append(args, "-recipient-pin", opts.RecipientPin)
			}
			args = append(args, "-compress="+strconv.FormatBool(opts.Compress), "-pad="+strconv.FormatBool(opts.Pad))
		} else if req.ArchiveFile == "" || req.ContactFile == "" {
			return nil, errors.New("archive and sender contact required")
		}
		if op == "exchange-restore" && opts.Workspace == "" {
			return nil, errors.New("output workspace required")
		}
		if opts.Workspace != "" {
			args = append(args, "-workspace", opts.Workspace)
		}
	}
	if req.Files == nil {
		req.Files = []string{}
	}
	data, e := json.Marshal(req)
	if e != nil {
		return nil, errors.New("invalid request")
	}
	defer clear(data)
	engine, cleanup, e := c.stage()
	if e != nil {
		return nil, e
	}
	defer cleanup()
	cmd := exec.CommandContext(ctx, engine, args...)
	cmd.Stdin = bytes.NewReader(data)
	out, e := cmd.Output()
	if e != nil {
		return nil, errors.New("VAULT operation failed; preserve any recovery workspace")
	}
	var result map[string]any
	if json.Unmarshal(out, &result) != nil || result["operation"] != op || result["lab_only"] != true || result["production_ready"] != false || result["private_lab"] != true || result["public_import"] != exchange || result["error"] != nil && result["error"] != "" {
		return nil, errors.New("invalid or unsuccessful VAULT report")
	}
	return result, nil
}
