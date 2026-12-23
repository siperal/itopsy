// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tgz(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "README.md", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func zipOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create(name)
	_, _ = w.Write(body)
	_ = zw.Close()
	return buf.Bytes()
}

func hexsum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// release serves a fake GitHub release: /<repo>/releases/latest redirects to
// the tag, /<repo>/releases/download/<tag>/<asset> serves assets.
func release(t *testing.T, repo, tag string, assets map[string][]byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/"+repo+"/releases/latest":
			http.Redirect(w, r, "/"+repo+"/releases/tag/"+tag, http.StatusFound)
		case r.URL.Path == "/"+repo+"/releases/tag/"+tag:
			fmt.Fprint(w, "release page")
		case strings.HasPrefix(r.URL.Path, "/"+repo+"/releases/download/"+tag+"/"):
			name := strings.TrimPrefix(r.URL.Path, "/"+repo+"/releases/download/"+tag+"/")
			b, ok := assets[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestFetchChecksumList(t *testing.T) {
	bin := []byte("#!/bin/sh\necho syft\n")
	linux := tgz(t, "syft", bin)
	win := zipOf(t, "syft.exe", []byte("MZ"))
	sums := fmt.Sprintf("%s  syft_1.2.3_linux_amd64.tar.gz\n%s  syft_1.2.3_windows_amd64.zip\n", hexsum(linux), hexsum(win))
	srv := release(t, "anchore/syft", "v1.2.3", map[string][]byte{
		"syft_1.2.3_linux_amd64.tar.gz": linux,
		"syft_1.2.3_windows_amd64.zip":  win,
		"syft_1.2.3_checksums.txt":      []byte(sums),
	})
	defer srv.Close()

	f := NewFetcher("test")
	f.GitHub = srv.URL
	tool, _ := Lookup("syft")
	dir := t.TempDir()
	res, err := f.Fetch(context.Background(), tool, "", []string{"linux/amd64", "windows/amd64"}, func(p string) string {
		return filepath.Join(dir, strings.ReplaceAll(p, "/", "_"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2 results, got %d", len(res))
	}
	if res[0].Version != "v1.2.3" || !res[0].Verified || res[0].SHA256 != hexsum(bin) {
		t.Fatalf("unexpected result %+v", res[0])
	}
	got, err := os.ReadFile(filepath.Join(dir, "linux_amd64", "syft"))
	if err != nil || !bytes.Equal(got, bin) {
		t.Fatalf("extracted file wrong: %v %q", err, got)
	}
	if st, _ := os.Stat(filepath.Join(dir, "linux_amd64", "syft")); st.Mode().Perm()&0o100 == 0 {
		t.Fatal("binary is not executable")
	}
	if _, err := os.Stat(filepath.Join(dir, "windows_amd64", "syft.exe")); err != nil {
		t.Fatal(err)
	}
}

func TestFetchChecksumMismatch(t *testing.T) {
	linux := tgz(t, "syft", []byte("evil"))
	srv := release(t, "anchore/syft", "v1.2.3", map[string][]byte{
		"syft_1.2.3_linux_amd64.tar.gz": linux,
		"syft_1.2.3_checksums.txt":      []byte(strings.Repeat("a", 64) + "  syft_1.2.3_linux_amd64.tar.gz\n"),
	})
	defer srv.Close()
	f := NewFetcher("test")
	f.GitHub = srv.URL
	tool, _ := Lookup("syft")
	dir := t.TempDir()
	_, err := f.Fetch(context.Background(), tool, "v1.2.3", []string{"linux/amd64"}, func(string) string { return dir })
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want checksum mismatch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "syft")); err == nil {
		t.Fatal("a file that failed verification was installed")
	}
}

func TestFetchSidecarAndRaw(t *testing.T) {
	rh := tgz(t, "rusthound-ce", []byte("ELF"))
	srv := release(t, "g0h4n/RustHound-CE", "v2.0.0", map[string][]byte{
		"rusthound-ce-Linux-gnu-x86_64.tar.gz":        rh,
		"rusthound-ce-Linux-gnu-x86_64.tar.gz.sha256": []byte(hexsum(rh) + "  rusthound-ce-Linux-gnu-x86_64.tar.gz\n"),
	})
	defer srv.Close()
	f := NewFetcher("test")
	f.GitHub = srv.URL
	tool, _ := Lookup("rusthound")
	res, err := f.Fetch(context.Background(), tool, "", []string{"linux/amd64"}, func(string) string { return t.TempDir() })
	if err != nil {
		t.Fatal(err)
	}
	if !res[0].Verified || res[0].File != "rusthound-ce" {
		t.Fatalf("unexpected %+v", res[0])
	}

	peassSrv := release(t, "peass-ng/PEASS-ng", "20260101-abc", map[string][]byte{"linpeas.sh": []byte("#!/bin/sh\n")})
	defer peassSrv.Close()
	f.GitHub = peassSrv.URL
	peass, _ := Lookup("peass")
	dir := t.TempDir()
	res, err = f.Fetch(context.Background(), peass, "", []string{"linux/amd64", "linux/arm64"}, func(p string) string {
		return filepath.Join(dir, strings.ReplaceAll(p, "/", "_"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].Verified || res[1].SHA256 != res[0].SHA256 {
		t.Fatalf("unexpected %+v", res)
	}
}

func TestFetchGrypeDB(t *testing.T) {
	archive := []byte("zstd archive bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/databases/v6/latest.json":
			fmt.Fprintf(w, `{"status":"active","schemaVersion":"v6.1.0","built":"2026-12-01T00:00:00Z","path":"vulnerability-db_v6.1.0.tar.zst","checksum":"sha256:%s"}`, hexsum(archive))
		case "/databases/v6/vulnerability-db_v6.1.0.tar.zst":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := NewFetcher("test")
	f.GrypeDBIndex = srv.URL + "/databases/v6/latest.json"
	tool, _ := Lookup(GrypeDB)
	dir := t.TempDir()
	res, err := f.Fetch(context.Background(), tool, "", nil, func(string) string { return dir })
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Version != "v6.1.0" || res[0].Built == "" || res[0].Platform != AnyPlatform || !res[0].Verified {
		t.Fatalf("unexpected %+v", res[0])
	}
}

func TestValidVersion(t *testing.T) {
	for _, ok := range []string{"v1.58.0", "20261216-710a5638", "v2.5.53"} {
		if ValidVersion(ok) != nil {
			t.Errorf("%s should be valid", ok)
		}
	}
	for _, bad := range []string{"", "../x", "v1/../../", "a b", "-rf"} {
		if ValidVersion(bad) == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestCatalogConsistency(t *testing.T) {
	for _, tool := range Catalog {
		if tool.Kind == KindSystem {
			continue
		}
		for _, p := range tool.PlatformList() {
			if !ValidPlatform(p) {
				t.Errorf("%s: unknown platform %s", tool.Name, p)
			}
		}
		if tool.Kind == KindBinary && tool.Repo == "" {
			t.Errorf("%s: binary tool without repository", tool.Name)
		}
	}
}
