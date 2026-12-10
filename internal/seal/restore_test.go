package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

func TestLabIntegratedRestoration(t *testing.T) {
	ctx := context.Background()
	// Public synthetic signing fixture, not a real identity.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil { t.Fatal(err) }
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	sign := func(msg []byte) ([]byte, error) {
		return sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
	}
	data, meta := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(data); err != nil { t.Fatal(err) }
	if _, err := rand.Read(meta); err != nil { t.Fatal(err) }
	a, b := []byte("public synthetic first"), bytes.Repeat([]byte{9}, (1<<20)+17)
	file := func(path string, p []byte) nexus.ContentEntry {
		return nexus.ContentEntry{PlannedEntry:nexus.PlannedEntry{Entry:nexus.Entry{Path:path},Bytes:uint64(len(p))},Digest:sha256.Sum256(p)}
	}
	entries := []nexus.ContentEntry{
		{PlannedEntry:nexus.PlannedEntry{Entry:nexus.Entry{Path:"dir",Directory:true}}},
		file("dir/a",a), file("b",b), file("empty",nil),
	}
	payload := append(bytes.Clone(a),b...)
	budget := nexus.RestoreBudget{Entries:4,TotalBytes:uint64(len(payload)),FileBytes:uint64(len(b))}
	wire, err := BuildLabCapsule(ctx,bytes.NewReader(payload),entries,budget,data,meta,pk,sign)
	if err != nil { t.Fatal(err) }
	bad := bytes.Clone(wire)
	bad[len(bad)-1] ^= 1
	other := sha256.Sum256([]byte("untrusted"))
	for _, tc := range []struct {
		name string
		wire, data, meta []byte
		pin *[32]byte
		budget nexus.RestoreBudget
		ok bool
	}{
		{"complete",wire,data,meta,&fp,budget,true},
		{"wrong-data-key",wire,meta,data,&fp,budget,false},
		{"wrong-metadata-key",wire,data,make([]byte,32),&fp,budget,false},
		{"wrong-pin",wire,data,meta,&other,budget,false},
		{"missing-pin",wire,data,meta,nil,budget,false},
		{"invalid-terminal",bad,data,meta,&fp,budget,false},
		{"truncated",wire[:len(wire)-1],data,meta,&fp,budget,false},
		{"trailing",append(bytes.Clone(wire),0),data,meta,&fp,budget,false},
		{"budget",wire,data,meta,&fp,nexus.RestoreBudget{},false},
	}{
		t.Run(tc.name,func(t *testing.T){
			parent:=t.TempDir()
			result, err:=RestoreLabCapsule(ctx,bytes.NewReader(tc.wire),tc.data,tc.meta,tc.pin,tc.budget,parent,"restored")
			if (err==nil)!=tc.ok||result.Published!=tc.ok||result.Residue!=""{t.Fatal(result,err)}
			list,err:=os.ReadDir(parent)
			if err!=nil{t.Fatal(err)}
			if !tc.ok{
				if len(list)!=0||result.Directory!=""{t.Fatal("unexpected output",result,list)}
				return
			}
			if len(list)!=1{t.Fatal(list)}
			for path,want:=range map[string][]byte{"dir/a":a,"b":b,"empty":nil}{
				got,err:=os.ReadFile(filepath.Join(result.Directory,filepath.FromSlash(path)))
				if err!=nil||!bytes.Equal(got,want){t.Fatal(path,err)}
			}
		})
	}
	t.Run("existing-destination",func(t *testing.T){
		parent:=t.TempDir()
		path:=filepath.Join(parent,"restored")
		if err:=os.WriteFile(path,[]byte("preserve"),0600);err!=nil{t.Fatal(err)}
		result,err:=RestoreLabCapsule(ctx,bytes.NewReader(wire),data,meta,&fp,budget,parent,"restored")
		if err==nil||result.Published{t.Fatal(result,err)}
		got,err:=os.ReadFile(path)
		if err!=nil||string(got)!="preserve"{t.Fatal(err)}
	})
	t.Run("cancelled",func(t *testing.T){
		parent:=t.TempDir()
		c,cancel:=context.WithCancel(ctx);cancel()
		result,err:=RestoreLabCapsule(c,bytes.NewReader(wire),data,meta,&fp,budget,parent,"restored")
		if err==nil||result.Published{t.Fatal(result,err)}
		list,err:=os.ReadDir(parent);if err!=nil||len(list)!=0{t.Fatal(list,err)}
	})
}
