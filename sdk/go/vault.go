// Package vault invokes the verified EVA-GALAXY VAULT 1.0 experimental engine.
// Only public, non-confidential evaluation data is approved.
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

const Version = "0.1.0-experimental"

var hashes = map[string]string{
	"windows/amd64": "b2c55ccce4d6e90ecfc64937f5f4af0846da1d4bfae9fc6e6fefe6e8bfcb0c93",
	"linux/amd64":   "f9c21fee0c3380135fffddd61288a25fb43ff59e0d179527685464ebe3885833",
	"darwin/amd64":  "fa1afcb4fd8b0d7127f9b1c3d95c9c3f9483e4d61820ba6faddd0c03841ce8df",
	"darwin/arm64":  "9d340748ca239954d7d7747e8d5c3675acda228ab56b30ac41ce866587a41eb9",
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

// Client requires a trusted, stable local installation of the exact release executable.
type Client struct{ binary string }

func New(binary string, acknowledgeExperimental bool) (*Client, error) {
	if !acknowledgeExperimental {
		return nil, errors.New("experimental public-data-only acknowledgement required")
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
func (c *Client) verify() error {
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
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("engine not a regular file")
	}
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("engine integrity verification failed")
	}
	return nil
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
	if e := c.verify(); e != nil {
		return nil, e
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
	cmd := exec.CommandContext(ctx, c.binary, args...)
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
