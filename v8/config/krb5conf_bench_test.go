package config

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkConfigNewFromString(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := NewFromString(krb5Conf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConfigLoadWithIncludeDir(b *testing.B) {
	dir := b.TempDir()
	incDir := filepath.Join(dir, "krb5.conf.d")
	if err := os.Mkdir(incDir, 0o700); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(incDir, "01_defaults"),
		[]byte("[libdefaults]\n default_ccache_name = KCM:\n"),
		0o600,
	); err != nil {
		b.Fatal(err)
	}
	mainPath := filepath.Join(dir, "krb5.conf")
	content := "includedir " + incDir + "\n" + krb5Conf
	if err := os.WriteFile(mainPath, []byte(content), 0o600); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := Load(mainPath); err != nil {
			b.Fatal(err)
		}
	}
}
