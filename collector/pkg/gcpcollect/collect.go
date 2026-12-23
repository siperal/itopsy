// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcpcollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	snap "siperal.com/itopsy/collector/internal/gcp"
)

type crmProject struct {
	Name        string `json:"name"` // projects/<number>
	ProjectID   string `json:"projectId"`
	DisplayName string `json:"displayName"`
	Parent      string `json:"parent"`
	State       string `json:"state"`
}

type crmFolder struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Parent      string `json:"parent"`
}

type iamPolicy struct {
	Bindings []struct {
		Role      string   `json:"role"`
		Members   []string `json:"members"`
		Condition *struct {
			Expression string `json:"expression"`
		} `json:"condition"`
	} `json:"bindings"`
}

func (p iamPolicy) bindings() []snap.Binding {
	var out []snap.Binding
	for _, b := range p.Bindings {
		out = append(out, snap.Binding{Role: b.Role, Members: b.Members, Conditional: b.Condition != nil})
	}
	return out
}

type gceInstance struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Zone              string `json:"zone"`
	Status            string `json:"status"`
	MachineType       string `json:"machineType"`
	NetworkInterfaces []struct {
		Network       string `json:"network"`
		NetworkIP     string `json:"networkIP"`
		AccessConfigs []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
		IPv6AccessConfigs []struct {
			ExternalIPv6 string `json:"externalIpv6"`
		} `json:"ipv6AccessConfigs"`
	} `json:"networkInterfaces"`
	Tags struct {
		Items []string `json:"items"`
	} `json:"tags"`
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
	Metadata struct {
		Items []struct {
			Key   string  `json:"key"`
			Value *string `json:"value"`
		} `json:"items"`
	} `json:"metadata"`
}

type gceFirewall struct {
	Name      string `json:"name"`
	Network   string `json:"network"`
	Direction string `json:"direction"`
	Priority  *int   `json:"priority"`
	Disabled  bool   `json:"disabled"`
	Allowed   []struct {
		IPProtocol string   `json:"IPProtocol"`
		Ports      []string `json:"ports"`
	} `json:"allowed"`
	Denied []struct {
		IPProtocol string   `json:"IPProtocol"`
		Ports      []string `json:"ports"`
	} `json:"denied"`
	SourceRanges          []string `json:"sourceRanges"`
	SourceTags            []string `json:"sourceTags"`
	SourceServiceAccounts []string `json:"sourceServiceAccounts"`
	TargetTags            []string `json:"targetTags"`
	TargetServiceAccounts []string `json:"targetServiceAccounts"`
}

type gcsBucket struct {
	Name             string `json:"name"`
	Location         string `json:"location"`
	IAMConfiguration struct {
		PublicAccessPrevention   string `json:"publicAccessPrevention"`
		UniformBucketLevelAccess struct {
			Enabled bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
	} `json:"iamConfiguration"`
}

type iamServiceAccount struct {
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	Disabled    bool   `json:"disabled"`
}

type iamKey struct {
	Name            string `json:"name"`
	ValidAfterTime  string `json:"validAfterTime"`
	ValidBeforeTime string `json:"validBeforeTime"`
}

// last is the part after the last slash of a resource URL.
func last(s string) string { return s[strings.LastIndex(s, "/")+1:] }

var policyBody = map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}

// Collect reads the projects. Denied calls are recorded in Snapshot.Errors;
// failing to sign in or to find any project is fatal.
func (c *Client) Collect(ctx context.Context) (*snap.Snapshot, error) {
	rm, ce, st, ia := c.o.Endpoints.ResourceManager, c.o.Endpoints.Compute, c.o.Endpoints.Storage, c.o.Endpoints.IAM
	s := &snap.Snapshot{Format: snap.Format, Version: snap.Version, Collected: time.Now().UTC().Format(time.RFC3339)}
	fail := func(what, resource string, err error) {
		s.Errors = append(s.Errors, fmt.Sprintf("%s %s: %v", what, resource, err))
	}

	var projects []crmProject
	if len(c.o.Projects) > 0 {
		for _, id := range c.o.Projects {
			var p crmProject
			if err := c.call(ctx, http.MethodGet, rm+"/v3/projects/"+url.PathEscape(id), nil, &p); err != nil {
				// A project the identity cannot read is recorded; anything
				// else (sign-in, network) stops the run.
				var ae *APIError
				if !errors.As(err, &ae) || (ae.Status != http.StatusForbidden && ae.Status != http.StatusNotFound) {
					return nil, fmt.Errorf("gcp: read project %s: %w", id, err)
				}
				fail("project", "projects/"+id, err)
				continue
			}
			projects = append(projects, p)
		}
	} else {
		var err error
		if projects, err = list[crmProject](ctx, c, rm+"/v3/projects:search", "projects"); err != nil {
			return nil, fmt.Errorf("gcp: list projects: %w", err)
		}
	}
	for _, p := range projects {
		if p.State != "" && p.State != "ACTIVE" {
			continue
		}
		s.Projects = append(s.Projects, snap.Project{ID: p.ProjectID, Number: last(p.Name), Name: p.DisplayName, Parent: p.Parent, State: p.State})
	}
	if len(s.Projects) == 0 {
		return nil, errors.New("gcp: the identity sees no active project: give it the Viewer and Security Reviewer roles on the projects (or the organization)")
	}
	s.Identity = c.Identity(ctx)

	// Folders and organizations above the projects, and their IAM policies.
	seen := map[string]bool{}
	var walk func(parent string)
	walk = func(parent string) {
		if parent == "" || seen[parent] {
			return
		}
		seen[parent] = true
		switch {
		case strings.HasPrefix(parent, "folders/"):
			var f crmFolder
			if err := c.call(ctx, http.MethodGet, rm+"/v3/"+parent, nil, &f); err != nil {
				fail("folder", parent, err)
				s.Folders = append(s.Folders, snap.ResourceFolder{Name: parent, DisplayName: parent})
				return
			}
			s.Folders = append(s.Folders, snap.ResourceFolder{Name: f.Name, DisplayName: f.DisplayName, Parent: f.Parent})
			walk(f.Parent)
		case strings.HasPrefix(parent, "organizations/"):
			var o struct {
				DisplayName string `json:"displayName"`
			}
			if err := c.call(ctx, http.MethodGet, rm+"/v3/"+parent, nil, &o); err != nil {
				fail("organization", parent, err)
			}
			s.Organizations = append(s.Organizations, snap.Organization{Name: parent, Domain: o.DisplayName})
		}
	}
	for _, p := range s.Projects {
		walk(p.Parent)
	}
	var holders []string
	for _, o := range s.Organizations {
		holders = append(holders, o.Name)
	}
	for _, f := range s.Folders {
		holders = append(holders, f.Name)
	}
	for _, p := range s.Projects {
		holders = append(holders, "projects/"+p.ID)
	}
	for _, h := range holders {
		var pol iamPolicy
		if err := c.call(ctx, http.MethodPost, rm+"/v3/"+h+":getIamPolicy", policyBody, &pol); err != nil {
			fail("iamPolicy", h, err)
			continue
		}
		s.Policies = append(s.Policies, snap.Policy{Resource: h, Bindings: pol.bindings()})
	}

	for _, p := range s.Projects {
		c.collectProject(ctx, s, p.ID, ce, st, ia, fail)
	}

	sort.Strings(s.Errors)
	sort.Slice(s.Instances, func(i, j int) bool {
		return s.Instances[i].Project+s.Instances[i].Name < s.Instances[j].Project+s.Instances[j].Name
	})
	slog.Info("gcp projects collected", "projects", len(s.Projects), "instances", len(s.Instances), "serviceAccounts", len(s.ServiceAccounts),
		"buckets", len(s.Buckets), "errors", len(s.Errors))
	return s, nil
}

func (c *Client) collectProject(ctx context.Context, s *snap.Snapshot, project, ce, st, ia string, fail func(string, string, error)) {
	res := "projects/" + project
	pp := url.PathEscape(project)
	// An API that is not enabled holds nothing: not an error.
	failUnless := func(what string, err error) {
		if !ServiceDisabled(err) {
			fail(what, res, err)
		}
	}

	if accts, err := list[iamServiceAccount](ctx, c, ia+"/v1/projects/"+pp+"/serviceAccounts?pageSize=100", "accounts"); err != nil {
		failUnless("serviceAccounts", err)
	} else {
		for _, a := range accts {
			sa := snap.ServiceAccount{Email: a.Email, Project: project, Name: a.DisplayName, Disabled: a.Disabled}
			base := ia + "/v1/projects/" + pp + "/serviceAccounts/" + url.PathEscape(a.Email)
			var keys struct {
				Keys []iamKey `json:"keys"`
			}
			if err := c.call(ctx, http.MethodGet, base+"/keys?keyTypes=USER_MANAGED", nil, &keys); err != nil {
				fail("serviceAccountKeys", res, err)
			}
			for _, k := range keys.Keys {
				sa.Keys = append(sa.Keys, snap.Key{ID: last(k.Name), Created: k.ValidAfterTime, Expires: k.ValidBeforeTime})
			}
			var pol iamPolicy
			if err := c.call(ctx, http.MethodPost, base+":getIamPolicy", policyBody, &pol); err != nil {
				fail("serviceAccountPolicy", res, err)
			}
			sa.Bindings = pol.bindings()
			s.ServiceAccounts = append(s.ServiceAccounts, sa)
		}
	}

	instErr := c.pages(ctx, ce+"/compute/v1/projects/"+pp+"/aggregated/instances?returnPartialSuccess=true", func(raw json.RawMessage) error {
		var page struct {
			Items map[string]struct {
				Instances []gceInstance `json:"instances"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, z := range page.Items {
			for _, in := range z.Instances {
				s.Instances = append(s.Instances, instance(project, in))
			}
		}
		return nil
	})
	if instErr != nil {
		failUnless("instances", instErr)
	}
	if fws, err := list[gceFirewall](ctx, c, ce+"/compute/v1/projects/"+pp+"/global/firewalls", "items"); err != nil {
		failUnless("firewalls", err)
	} else {
		for _, f := range fws {
			fw := snap.Firewall{Name: f.Name, Project: project, Network: last(f.Network), Direction: f.Direction, Priority: 1000,
				Disabled: f.Disabled, SourceRanges: f.SourceRanges, TargetTags: f.TargetTags, TargetSAs: f.TargetServiceAccounts,
				SourceTags: f.SourceTags, SourceSAs: f.SourceServiceAccounts}
			if f.Priority != nil {
				fw.Priority = *f.Priority
			}
			for _, a := range f.Allowed {
				fw.Allowed = append(fw.Allowed, snap.Protocol{Protocol: a.IPProtocol, Ports: a.Ports})
			}
			for _, d := range f.Denied {
				fw.Denied = append(fw.Denied, snap.Protocol{Protocol: d.IPProtocol, Ports: d.Ports})
			}
			s.Firewalls = append(s.Firewalls, fw)
		}
	}

	if buckets, err := list[gcsBucket](ctx, c, st+"/storage/v1/b?project="+url.QueryEscape(project)+"&projection=noAcl", "items"); err != nil {
		failUnless("buckets", err)
	} else {
		for _, b := range buckets {
			bk := snap.Bucket{Name: b.Name, Project: project, Location: b.Location,
				PublicAccessPrevention: b.IAMConfiguration.PublicAccessPrevention, UniformAccess: b.IAMConfiguration.UniformBucketLevelAccess.Enabled}
			var pol iamPolicy
			if err := c.call(ctx, http.MethodGet, st+"/storage/v1/b/"+url.PathEscape(b.Name)+"/iam", nil, &pol); err != nil {
				fail("bucketPolicy", res, fmt.Errorf("%s: %w", b.Name, err))
			} else {
				bk.PolicyRead, bk.PublicRoles = true, []string{}
				for _, bd := range pol.Bindings {
					for _, m := range bd.Members {
						if m == "allUsers" || m == "allAuthenticatedUsers" {
							bk.PublicRoles = append(bk.PublicRoles, bd.Role+" ("+m+")")
						}
					}
				}
			}
			s.Buckets = append(s.Buckets, bk)
		}
	}
}

func instance(project string, in gceInstance) snap.Instance {
	out := snap.Instance{ID: in.ID, Name: in.Name, Project: project, Zone: last(in.Zone), Status: in.Status, MachineType: last(in.MachineType), Tags: in.Tags.Items}
	for _, n := range in.NetworkInterfaces {
		if n.NetworkIP != "" {
			out.InternalIPs = append(out.InternalIPs, n.NetworkIP)
		}
		for _, a := range n.AccessConfigs {
			if a.NatIP != "" {
				out.ExternalIPs = append(out.ExternalIPs, a.NatIP)
			}
		}
		for _, a := range n.IPv6AccessConfigs {
			if a.ExternalIPv6 != "" {
				out.ExternalIPs = append(out.ExternalIPs, a.ExternalIPv6)
			}
		}
		out.Networks = append(out.Networks, last(n.Network))
	}
	for _, sa := range in.ServiceAccounts {
		out.ServiceAccounts = append(out.ServiceAccounts, snap.AttachedAccount{Email: sa.Email, Scopes: sa.Scopes})
	}
	for _, m := range in.Metadata.Items {
		v := ""
		if m.Value != nil {
			v = strings.ToLower(*m.Value)
		}
		switch m.Key {
		case "enable-oslogin":
			b := v == "true"
			out.OSLogin = &b
		case "serial-port-enable":
			out.SerialPort = v == "true" || v == "1"
		}
	}
	return out
}
