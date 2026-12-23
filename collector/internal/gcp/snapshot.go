// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Format names Itopsy's GCP snapshot, written by package gcpcollect (on an
// agent or the hub). One file covers the projects one identity collected,
// with the folders and organizations above them.
const (
	Format  = "itopsy-gcp"
	Version = 1
)

var (
	projectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// ResourceRe is an IAM policy holder: organizations/123, folders/456, projects/my-project.
	resourceRe = regexp.MustCompile(`^(organizations|folders)/[0-9]{1,30}$|^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// ValidProject reports whether s is a GCP project id.
func ValidProject(s string) bool { return projectRe.MatchString(s) }

type Snapshot struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Collected string `json:"collected"`
	// Identity is the service account the collector ran as.
	Identity        string           `json:"identity,omitempty"`
	Organizations   []Organization   `json:"organizations,omitempty"`
	Folders         []ResourceFolder `json:"folders,omitempty"`
	Projects        []Project        `json:"projects"`
	Policies        []Policy         `json:"policies,omitempty"`
	ServiceAccounts []ServiceAccount `json:"serviceAccounts,omitempty"`
	Instances       []Instance       `json:"instances,omitempty"`
	Firewalls       []Firewall       `json:"firewalls,omitempty"`
	Buckets         []Bucket         `json:"buckets,omitempty"`
	// Errors lists what could not be read, as "<what> <resource>: <error>",
	// the resource being organizations/…, folders/… or projects/<id>.
	Errors []string `json:"errors,omitempty"`
}

type Organization struct {
	Name   string `json:"name"`   // organizations/123
	Domain string `json:"domain"` // its display name: the primary domain
}

type ResourceFolder struct {
	Name        string `json:"name"` // folders/456
	DisplayName string `json:"displayName"`
	Parent      string `json:"parent"` // organizations/… or folders/…
}

type Project struct {
	ID     string `json:"id"` // project id
	Number string `json:"number"`
	Name   string `json:"name,omitempty"`
	Parent string `json:"parent,omitempty"` // organizations/… or folders/…; empty without an organization
	State  string `json:"state,omitempty"`
}

// Policy is the IAM policy of an organization, folder or project.
type Policy struct {
	Resource string    `json:"resource"`
	Bindings []Binding `json:"bindings"`
}

// Binding grants a role to members ("user:a@b.com", "serviceAccount:…",
// "group:…", "domain:…", "allUsers", "allAuthenticatedUsers"…).
type Binding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
	// Conditional bindings apply only sometimes (time, resource name…).
	Conditional bool `json:"conditional,omitempty"`
}

type ServiceAccount struct {
	Email    string `json:"email"`
	Project  string `json:"project"`
	Name     string `json:"name,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	// Keys are the user-managed keys (Google-managed ones rotate themselves).
	Keys []Key `json:"keys,omitempty"`
	// Bindings on the service account itself: who may act as it.
	Bindings []Binding `json:"bindings,omitempty"`
}

type Key struct {
	ID      string `json:"id"`
	Created string `json:"created"`
	Expires string `json:"expires,omitempty"`
}

type Instance struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Project     string   `json:"project"`
	Zone        string   `json:"zone"`
	Status      string   `json:"status"` // RUNNING, TERMINATED…
	MachineType string   `json:"machineType,omitempty"`
	InternalIPs []string `json:"internalIps,omitempty"`
	ExternalIPs []string `json:"externalIps,omitempty"`
	Networks    []string `json:"networks,omitempty"` // network names
	Tags        []string `json:"tags,omitempty"`
	// ServiceAccounts attached, with their OAuth scopes.
	ServiceAccounts []AttachedAccount `json:"serviceAccounts,omitempty"`
	OSLogin         *bool             `json:"osLogin,omitempty"`
	SerialPort      bool              `json:"serialPort,omitempty"`
}

type AttachedAccount struct {
	Email  string   `json:"email"`
	Scopes []string `json:"scopes,omitempty"`
}

type Firewall struct {
	Name         string     `json:"name"`
	Project      string     `json:"project"`
	Network      string     `json:"network"` // network name
	Direction    string     `json:"direction"`
	Priority     int        `json:"priority"`
	Disabled     bool       `json:"disabled,omitempty"`
	Allowed      []Protocol `json:"allowed,omitempty"`
	Denied       []Protocol `json:"denied,omitempty"`
	SourceRanges []string   `json:"sourceRanges,omitempty"`
	TargetTags   []string   `json:"targetTags,omitempty"`
	TargetSAs    []string   `json:"targetServiceAccounts,omitempty"`
	SourceTags   []string   `json:"sourceTags,omitempty"`
	SourceSAs    []string   `json:"sourceServiceAccounts,omitempty"`
}

// Protocol is "tcp", "udp", "icmp", "all" or a number, with ports (empty: all).
type Protocol struct {
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports,omitempty"`
}

type Bucket struct {
	Name     string `json:"name"`
	Project  string `json:"project"`
	Location string `json:"location,omitempty"`
	// PublicAccessPrevention is "enforced" or "inherited".
	PublicAccessPrevention string `json:"publicAccessPrevention,omitempty"`
	UniformAccess          bool   `json:"uniformAccess,omitempty"`
	// PublicRoles are the roles granted to allUsers or allAuthenticatedUsers;
	// nil when the bucket's IAM policy could not be read.
	PublicRoles []string `json:"publicRoles"`
	PolicyRead  bool     `json:"policyRead"`
}

// Parse reads and checks a snapshot.
func Parse(r io.Reader) (*Snapshot, error) {
	var s Snapshot
	if err := json.NewDecoder(io.LimitReader(r, 1<<30)).Decode(&s); err != nil {
		return nil, fmt.Errorf("gcp snapshot: %w", err)
	}
	if s.Format != Format {
		return nil, fmt.Errorf("gcp snapshot: format is %q, want %q (written by the Itopsy collector)", s.Format, Format)
	}
	if s.Version < 1 || s.Version > Version {
		return nil, fmt.Errorf("gcp snapshot: unsupported version %d", s.Version)
	}
	if len(s.Projects) == 0 {
		return nil, errors.New("gcp snapshot: no project")
	}
	for _, p := range s.Projects {
		if !projectRe.MatchString(p.ID) {
			return nil, fmt.Errorf("gcp snapshot: project id %q is invalid", p.ID)
		}
	}
	for _, o := range s.Organizations {
		if !resourceRe.MatchString(o.Name) {
			return nil, fmt.Errorf("gcp snapshot: organization %q is invalid", o.Name)
		}
	}
	for _, f := range s.Folders {
		if !resourceRe.MatchString(f.Name) {
			return nil, fmt.Errorf("gcp snapshot: folder %q is invalid", f.Name)
		}
	}
	for _, p := range s.Policies {
		if !resourceRe.MatchString(p.Resource) {
			return nil, fmt.Errorf("gcp snapshot: policy resource %q is invalid", p.Resource)
		}
	}
	return &s, nil
}
