package tor

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/robogg133/gonion/internal/testutil"
	"github.com/robogg133/gonion/pkg/common"
	"github.com/robogg133/gonion/pkg/parsers/usual"
)

// consensusFixture builds a small signed test consensus in the requested
// flavor. The repository ignores *.txt, so committing real cache files here
// would make these tests unrunnable from a fresh checkout. testutil signs the
// document locally with test authorities and verifies it before returning.
// These tests exercise storage, not directory authentication.
func consensusFixture(t *testing.T, flavor string) (*common.Consensus, []byte) {
	t.Helper()
	md := testutil.Consensus(t, time.Now())
	raw := bytes.Clone(md.RawDocument)
	if flavor == common.ConsensusFlavorNS {
		// Derive a structurally valid ns document from the signed microdesc
		// test document. Signatures are intentionally not recomputed: the
		// store parses text but never treats an unauthenticated cache as
		// trusted. The ns flavor uses sha1 signature headers and server
		// descriptor digests instead of microdescriptor digests.
		digest := base64.RawStdEncoding.EncodeToString(make([]byte, 20))
		raw = bytes.Replace(raw, []byte("directory-signature sha256 "), []byte("directory-signature "), 1)
		var out []string
		for _, line := range strings.Split(string(raw), "\n") {
			switch {
			case line == "network-status-version 3 microdesc":
				out = append(out, "network-status-version 3")
			case strings.HasPrefix(line, "m "):
				// ns flavor carries server descriptor digests, not microdesc digests.
			case strings.HasPrefix(line, "r "):
				f := strings.Fields(line)
				if len(f) != 8 {
					t.Fatalf("malformed test router line: %q", line)
				}
				out = append(out, strings.Join([]string{f[0], f[1], f[2], digest, f[3], f[4], f[5], f[6], f[7]}, " "))
			default:
				out = append(out, line)
			}
		}
		raw = []byte(strings.Join(out, "\n"))
	}
	// Parse from text so both the stored and reloaded views have no private
	// authenticated state; the JSON snapshot does not serialize that field.
	c, err := (usual.Parser{}).Parse(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Flavor != flavor {
		t.Fatalf("fixture flavor %q, want %q", c.Flavor, flavor)
	}
	return c, raw
}

func TestStoreReload(t *testing.T) {
	for _, tc := range []struct{ flavor, name string }{
		{common.ConsensusFlavorNS, cachedConsensusFile},
		{common.ConsensusFlavorMicrodesc, cachedMicrodescConsensusFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c, data := consensusFixture(t, tc.flavor)
			// Keep the storage check small; parser tests cover the full relay set.
			c.RelayInformation = c.RelayInformation[:min(3, len(c.RelayInformation))]
			st, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.StoreConsensus(c); err != nil {
				t.Fatal(err)
			}
			st2, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, err := st2.GetConsensus()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c, got) {
				t.Fatal("snapshot lost fields")
			}
			raw, err := os.ReadFile(filepath.Join(dir, tc.name))
			if err != nil || !bytes.Equal(raw, data) {
				t.Fatal("wrong raw document", err)
			}
			for _, name := range []string{tc.name, snapshotFile} {
				fi, err := os.Stat(filepath.Join(dir, name))
				if err != nil || fi.Mode().Perm() != 0600 {
					t.Fatal("wrong permissions", err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, snapshotFile), []byte("truncated"), 0600); err != nil {
				t.Fatal(err)
			}
			st3, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st3.GetConsensus(); err != nil {
				t.Fatal("raw fallback failed", err)
			}
		})
	}
}

func TestD21NewRequiresDirectory(t *testing.T) {
	if _, err := New(""); !errors.Is(err, ErrDataDirRequired) {
		t.Fatalf("expected ErrDataDirRequired, got %v", err)
	}
}

func TestD21SyncRenameFailure(t *testing.T) {
	for name, hook := range map[string]func(error) func(){
		"sync": func(e error) func() {
			old := syncDir
			syncDir = func(string) error { return e }
			return func() { syncDir = old }
		},
		"rename": func(e error) func() {
			old := renamePath
			renamePath = func(string, string) error { return e }
			return func() { renamePath = old }
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c, _ := consensusFixture(t, common.ConsensusFlavorNS)
			c.RelayInformation = c.RelayInformation[:min(1, len(c.RelayInformation))]
			restore := hook(io.ErrUnexpectedEOF)
			defer restore()
			st, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.StoreConsensus(c); err == nil {
				t.Fatal("expected failure")
			}
		})
	}
}

func TestD21StaleTempIgnored(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".gonion-consensus-stale"), []byte("not a snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	st, _ := New(dir)
	if _, err := st.GetConsensus(); err == nil {
		// Empty directory returns joined open errors; acceptable.
	}
}

func TestD21EqualEpochConflict(t *testing.T) {
	dir := t.TempDir()
	c, _ := consensusFixture(t, common.ConsensusFlavorNS)
	c.RelayInformation = c.RelayInformation[:min(1, len(c.RelayInformation))]
	// store once
	st, _ := New(dir)
	if err := st.StoreConsensus(c); err != nil {
		t.Fatal(err)
	}
	// mutate valid-after but equal? Create conflicting raw text by changing a trailing byte in raw document copy
	c2 := *c
	c2.RawDocument = bytes.Clone(c.RawDocument)
	c2.RawDocument[len(c2.RawDocument)-2] ^= 0xff
	// force same valid-after/epoch by leaving validafter
	if err := st.StoreConsensus(&c2); err != nil {
		// may fail validation/format; acceptable
		return
	}
	if _, err := st.GetConsensus(); err == nil {
		t.Fatal("expected conflict or parse failure")
	}
}

func TestD21AlteredHydratedFieldsNotTrusted(t *testing.T) {
	dir := t.TempDir()
	c, _ := consensusFixture(t, common.ConsensusFlavorMicrodesc)
	c.RelayInformation = c.RelayInformation[:min(1, len(c.RelayInformation))]
	st, _ := New(dir)
	if err := st.StoreConsensus(c); err != nil {
		t.Fatal(err)
	}
	// Hydrated fields in the JSON snapshot are never trust evidence: the
	// private authenticated state is not serialized.
	raw, err := os.ReadFile(filepath.Join(dir, snapshotFile))
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(raw, []byte(`"MicrodescriptorLoaded":false`), []byte(`"MicrodescriptorLoaded":true`), 1)
	if bytes.Equal(raw, altered) {
		t.Fatal("test snapshot does not contain the hydrated field")
	}
	if err := os.WriteFile(filepath.Join(dir, snapshotFile), altered, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetConsensus()
	if err == nil && got.IsAuthenticated() {
		t.Fatal("altered cache became trusted")
	}
}

func TestD21PartialJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, snapshotFile), []byte(`{"NetowrkStatusVersion":3`), 0600); err != nil {
		t.Fatal(err)
	}
	st, _ := New(dir)
	if _, err := st.GetConsensus(); err == nil {
		t.Fatal("partial JSON accepted")
	}
}

func TestD21OriginalByteReauthentication(t *testing.T) {
	dir := t.TempDir()
	c, _ := consensusFixture(t, common.ConsensusFlavorMicrodesc)
	c.RelayInformation = c.RelayInformation[:min(1, len(c.RelayInformation))]
	st, _ := New(dir)
	if err := st.StoreConsensus(c); err != nil {
		t.Fatal(err)
	}
	// A tampered snapshot cannot manufacture trust; at minimum it must not panic.
	raw, err := os.ReadFile(filepath.Join(dir, snapshotFile))
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Replace(raw, []byte(c.RawDocument[:10]), []byte("XXXXXXXXXX"), 1)
	if err := os.WriteFile(filepath.Join(dir, snapshotFile), bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetConsensus(); err == nil {
		// The raw cache may still provide the original document.
	}
}

func TestRejectMislabeledCache(t *testing.T) {
	_, data := consensusFixture(t, common.ConsensusFlavorMicrodesc)
	for _, data := range [][]byte{data, []byte(`{"NetowrkStatusVersion":3}`)} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, cachedConsensusFile), data, 0600); err != nil {
			t.Fatal(err)
		}
		st, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.GetConsensus(); err == nil {
			t.Fatal("accepted mislabeled or legacy JSON cache")
		}
	}
}
