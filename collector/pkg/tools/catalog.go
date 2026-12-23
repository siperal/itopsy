// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package tools describes the third-party programs the Itopsy agent runs
// (syft, grype, PEASS, RustHound-CE, nmap) and knows how to fetch them from
// their vendors' official releases and verify them.
//
// Itopsy never ships these programs. The hub downloads them on request from
// the UI (or an operator uploads them in an air-gapped network) and agents
// pull them from the hub. The standalone `itopsy-collector tools install`
// command uses the same catalog to fetch them straight from the vendor.
package tools

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
)

// Kind says how a tool reaches the agent.
type Kind string

const (
	// KindBinary is a program the hub stores and agents download.
	KindBinary Kind = "binary"
	// KindData is a data file the hub stores and agents import (grype DB).
	KindData Kind = "data"
	// KindSystem is an OS package each agent installs from its own package
	// repository (nmap): it is never downloaded by or served from the hub.
	KindSystem Kind = "system"
)

// Checksum says where the expected SHA-256 of a release asset comes from.
type Checksum string

const (
	// ChecksumList: the release publishes one checksums file for all assets.
	ChecksumList Checksum = "list"
	// ChecksumSidecar: every asset has a "<asset>.sha256" file next to it.
	ChecksumSidecar Checksum = "sidecar"
	// ChecksumIndex: the download index carries the checksum (grype DB).
	ChecksumIndex Checksum = "index"
	// ChecksumNone: the vendor publishes no checksum. The hub records the
	// hash of what it downloaded and agents verify against that.
	ChecksumNone Checksum = "none"
)

// Format of a release asset.
type Format string

const (
	FormatTarGz Format = "tar.gz"
	FormatZip   Format = "zip"
	FormatRaw   Format = "raw" // the asset is the file itself
)

// AnyPlatform is the platform of data files that every agent can use.
const AnyPlatform = "any"

// Platforms the catalog knows, in display order.
var Platforms = []string{"linux/amd64", "linux/arm64", "windows/amd64", "darwin/amd64", "darwin/arm64"}

// Asset is one downloadable file of a release.
type Asset struct {
	// Platforms the asset is installed on ("linux/amd64", ... or AnyPlatform).
	Platforms []string
	// Name of the release asset. "{v}" is replaced by the version without a
	// leading "v", "{tag}" by the full tag.
	Name   string
	Format Format
	// Member is the file to extract from an archive (matched by base name).
	Member string
	// File is the name the agent stores the program under, in its bin dir.
	File string
}

// Tool is one catalog entry.
type Tool struct {
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Homepage    string   `json:"homepage"`
	License     string   `json:"license"`
	Kind        Kind     `json:"kind"`
	Checksum    Checksum `json:"checksum"`
	// Collect is the collector switch (config `collect`) that needs the tool.
	Collect string `json:"collect"`
	// Note is shown in the UI (permissions, caveats).
	Note string `json:"note,omitempty"`

	// Repo is the GitHub "owner/name" the releases come from.
	Repo string `json:"repo,omitempty"`
	// ChecksumsName is the checksums asset for ChecksumList.
	ChecksumsName string  `json:"-"`
	Assets        []Asset `json:"-"`
}

// PlatformList returns the platforms the tool can be installed on.
func (t Tool) PlatformList() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range t.Assets {
		for _, p := range a.Platforms {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// AssetFor returns the asset installed on platform.
func (t Tool) AssetFor(platform string) (Asset, bool) {
	for _, a := range t.Assets {
		for _, p := range a.Platforms {
			if p == platform {
				return a, true
			}
		}
	}
	return Asset{}, false
}

// Files returns every file name the tool installs (used to locate them).
func (t Tool) Files() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range t.Assets {
		if !seen[a.File] {
			seen[a.File] = true
			out = append(out, a.File)
		}
	}
	return out
}

func (a Asset) assetName(tag string) string {
	return expand(a.Name, tag)
}

func expand(s, tag string) string {
	s = strings.ReplaceAll(s, "{tag}", tag)
	return strings.ReplaceAll(s, "{v}", strings.TrimPrefix(tag, "v"))
}

// anchore builds the entry for syft or grype: both use the same layout.
func anchore(name string, platforms []string) []Asset {
	var out []Asset
	for _, p := range platforms {
		goos, arch, _ := strings.Cut(p, "/")
		a := Asset{
			Platforms: []string{p},
			Name:      name + "_{v}_" + goos + "_" + arch + ".tar.gz",
			Format:    FormatTarGz,
			Member:    name,
			File:      name,
		}
		if goos == "windows" {
			a.Name = name + "_{v}_" + goos + "_" + arch + ".zip"
			a.Format, a.Member, a.File = FormatZip, name+".exe", name+".exe"
		}
		out = append(out, a)
	}
	return out
}

// Catalog lists every tool Itopsy can manage, in display order.
var Catalog = []Tool{
	{
		Name:          "syft",
		Title:         "Syft",
		Description:   "Generates a software bill of materials (SBOM) from the agent's file system.",
		Homepage:      "https://github.com/anchore/syft",
		License:       "Apache-2.0",
		Kind:          KindBinary,
		Checksum:      ChecksumList,
		Collect:       "syft",
		Repo:          "anchore/syft",
		ChecksumsName: "syft_{v}_checksums.txt",
		Assets:        anchore("syft", Platforms),
	},
	{
		Name:          "grype",
		Title:         "Grype",
		Description:   "Matches the SBOM against known vulnerabilities (with KEV and EPSS data).",
		Homepage:      "https://github.com/anchore/grype",
		License:       "Apache-2.0",
		Kind:          KindBinary,
		Checksum:      ChecksumList,
		Collect:       "grype",
		Repo:          "anchore/grype",
		ChecksumsName: "grype_{v}_checksums.txt",
		Assets:        anchore("grype", Platforms),
	},
	{
		Name:        GrypeDB,
		Title:       "Grype vulnerability database",
		Description: "The offline vulnerability database grype matches against. Agents import it, so they need no internet access.",
		Homepage:    "https://github.com/anchore/grype#grypes-database",
		License:     "Advisory data, vendor terms",
		Kind:        KindData,
		Checksum:    ChecksumIndex,
		Collect:     "grype",
		Note:        "About 250 MB. Refresh it regularly: findings are only as current as this database.",
		Assets: []Asset{{
			Platforms: []string{AnyPlatform},
			Format:    FormatRaw,
			File:      "grype-db.tar.zst",
		}},
	},
	{
		Name:        "rusthound",
		Title:       "RustHound-CE",
		Description: "Collects Active Directory objects, ACLs and sessions over LDAP (BloodHound CE format).",
		Homepage:    "https://github.com/g0h4n/RustHound-CE",
		License:     "MIT",
		Kind:        KindBinary,
		Checksum:    ChecksumSidecar,
		Collect:     "rusthound",
		Note:        "Needs domain credentials in the agent's rusthound settings.",
		Repo:        "g0h4n/RustHound-CE",
		Assets: []Asset{
			{Platforms: []string{"linux/amd64"}, Name: "rusthound-ce-Linux-gnu-x86_64.tar.gz", Format: FormatTarGz, Member: "rusthound-ce", File: "rusthound-ce"},
			{Platforms: []string{"linux/arm64"}, Name: "rusthound-ce-Linux-gnu-arm64.tar.gz", Format: FormatTarGz, Member: "rusthound-ce", File: "rusthound-ce"},
			{Platforms: []string{"windows/amd64"}, Name: "rusthound-ce-Windows-msvc-x86_64.zip", Format: FormatZip, Member: "rusthound-ce.exe", File: "rusthound-ce.exe"},
			{Platforms: []string{"darwin/amd64"}, Name: "rusthound-ce-macOS-x86_64.tar.gz", Format: FormatTarGz, Member: "rusthound-ce", File: "rusthound-ce"},
			{Platforms: []string{"darwin/arm64"}, Name: "rusthound-ce-macOS-arm64.tar.gz", Format: FormatTarGz, Member: "rusthound-ce", File: "rusthound-ce"},
		},
	},
	{
		Name:        "azurehound",
		Title:       "AzureHound",
		Description: "Collects Entra ID (Azure AD) users, groups, devices, applications, service principals and role assignments over Microsoft Graph.",
		Homepage:    "https://github.com/SpecterOps/AzureHound",
		License:     "GPL-3.0",
		Kind:        KindBinary,
		Checksum:    ChecksumSidecar,
		Collect:     "azurehound",
		Note:        "Needs an app registration with read access to the directory (Directory.Read.All). Reaches graph.microsoft.com, so the machine that runs it needs internet access.",
		Repo:        "SpecterOps/AzureHound",
		Assets: []Asset{
			{Platforms: []string{"linux/amd64"}, Name: "AzureHound_{tag}_linux_amd64.zip", Format: FormatZip, Member: "azurehound", File: "azurehound"},
			{Platforms: []string{"linux/arm64"}, Name: "AzureHound_{tag}_linux_arm64.zip", Format: FormatZip, Member: "azurehound", File: "azurehound"},
			{Platforms: []string{"windows/amd64"}, Name: "AzureHound_{tag}_windows_amd64.zip", Format: FormatZip, Member: "azurehound.exe", File: "azurehound.exe"},
			{Platforms: []string{"darwin/amd64"}, Name: "AzureHound_{tag}_darwin_amd64.zip", Format: FormatZip, Member: "azurehound", File: "azurehound"},
			{Platforms: []string{"darwin/arm64"}, Name: "AzureHound_{tag}_darwin_arm64.zip", Format: FormatZip, Member: "azurehound", File: "azurehound"},
		},
	},
	{
		Name:        "peass",
		Title:       "PEASS-ng (linPEAS / winPEAS)",
		Description: "Audits the local system for privilege-escalation paths, weak permissions and exposed credentials.",
		Homepage:    "https://github.com/peass-ng/PEASS-ng",
		License:     "MIT",
		Kind:        KindBinary,
		Checksum:    ChecksumNone,
		Collect:     "peass",
		Note:        "Endpoint protection often flags these scripts: allow them on the agents, or leave peass out of collect.",
		Repo:        "peass-ng/PEASS-ng",
		Assets: []Asset{
			{Platforms: []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"}, Name: "linpeas.sh", Format: FormatRaw, File: "linpeas.sh"},
			{Platforms: []string{"windows/amd64"}, Name: "winPEAS.bat", Format: FormatRaw, File: "winPEAS.bat"},
		},
	},
	{
		Name:        "nmap",
		Title:       "Nmap",
		Description: "Discovers hosts, open ports, service versions and operating systems on the agent's networks.",
		Homepage:    "https://nmap.org",
		License:     "Nmap Public Source License",
		Kind:        KindSystem,
		Collect:     "nmap",
		Note: "Installed by each agent from its own OS package repository (dnf, apt, zypper, apk, pacman or brew), " +
			"which also works with an internal mirror. On Windows install Nmap with Npcap from nmap.org.",
	},
}

// GrypeDB is the catalog name of the grype vulnerability database.
const GrypeDB = "grype-db"

// Lookup returns the catalog entry for name.
func Lookup(name string) (Tool, bool) {
	for _, t := range Catalog {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// CurrentPlatform is the platform the program runs on ("linux/amd64").
func CurrentPlatform() string { return runtime.GOOS + "/" + runtime.GOARCH }

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// ValidVersion reports whether v is a plausible release tag. Versions end up
// in download URLs, so anything unusual is refused.
func ValidVersion(v string) error {
	if !versionRe.MatchString(v) {
		return fmt.Errorf("invalid version %q", v)
	}
	return nil
}

// ValidPlatform reports whether p is one of Platforms or AnyPlatform.
func ValidPlatform(p string) bool {
	if p == AnyPlatform {
		return true
	}
	for _, x := range Platforms {
		if x == p {
			return true
		}
	}
	return false
}
