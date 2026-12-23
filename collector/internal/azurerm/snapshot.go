// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurerm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Format names Itopsy's Azure resource snapshot, written by package
// azurecollect (on an agent or the hub). One file covers the subscriptions
// one identity sees in one tenant.
const (
	Format  = "itopsy-azure"
	Version = 1
)

var guidRe = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

type Snapshot struct {
	Format          string           `json:"format"`
	Version         int              `json:"version"`
	Collected       string           `json:"collected"`
	TenantID        string           `json:"tenantId"`
	Subscriptions   []Subscription   `json:"subscriptions"`
	ResourceGroups  []ResourceGroup  `json:"resourceGroups"`
	VMs             []VM             `json:"vms"`
	NICs            []NIC            `json:"nics"`
	PublicIPs       []PublicIP       `json:"publicIps"`
	NSGs            []NSG            `json:"nsgs"`
	VNets           []VNet           `json:"vnets"`
	StorageAccounts []StorageAccount `json:"storageAccounts"`
	KeyVaults       []KeyVault       `json:"keyVaults"`
	RoleDefinitions []RoleDefinition `json:"roleDefinitions"`
	RoleAssignments []RoleAssignment `json:"roleAssignments"`
	// Errors lists what could not be read, as "<what> <subscription id>: <error>".
	Errors []string `json:"errors,omitempty"`
}

type Subscription struct {
	ID    string `json:"id"` // the subscription id (GUID)
	Name  string `json:"name"`
	State string `json:"state,omitempty"`
}

// Resource fields shared by every ARM resource. IDs are ARM resource ids.
type Resource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
}

type ResourceGroup struct {
	Resource
}

type VM struct {
	Resource
	Size       string    `json:"size,omitempty"`
	OSType     string    `json:"osType,omitempty"`
	PowerState string    `json:"powerState,omitempty"` // running, deallocated, stopped…
	NICs       []string  `json:"nics,omitempty"`
	Identity   *Identity `json:"identity,omitempty"`
}

// Identity is a resource's managed identities: their service principals.
type Identity struct {
	SystemAssigned string   `json:"systemAssigned,omitempty"` // principal id
	UserAssigned   []string `json:"userAssigned,omitempty"`   // principal ids
}

type NIC struct {
	ID        string     `json:"id"`
	VM        string     `json:"vm,omitempty"`
	NSG       string     `json:"nsg,omitempty"`
	IPConfigs []IPConfig `json:"ipConfigs,omitempty"`
}

type IPConfig struct {
	PrivateIP string `json:"privateIp,omitempty"`
	PublicIP  string `json:"publicIp,omitempty"` // public IP resource id
	Subnet    string `json:"subnet,omitempty"`
}

type PublicIP struct {
	ID      string `json:"id"`
	Address string `json:"address,omitempty"`
	SKU     string `json:"sku,omitempty"` // Basic: open without an NSG; Standard: closed
}

type NSG struct {
	Resource
	Rules []NSGRule `json:"rules,omitempty"`
}

// NSGRule is a custom security rule. Ports are "22", "1000-2000" or "*".
type NSGRule struct {
	Name      string   `json:"name"`
	Priority  int      `json:"priority"`
	Direction string   `json:"direction"` // Inbound | Outbound
	Access    string   `json:"access"`    // Allow | Deny
	Protocol  string   `json:"protocol"`  // Tcp | Udp | Icmp | *
	Sources   []string `json:"sources,omitempty"`
	Ports     []string `json:"ports,omitempty"`
}

type VNet struct {
	Resource
	AddressSpace []string `json:"addressSpace,omitempty"`
	Subnets      []Subnet `json:"subnets,omitempty"`
}

type Subnet struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix,omitempty"`
	NSG    string `json:"nsg,omitempty"`
}

type StorageAccount struct {
	Resource
	AllowBlobPublicAccess *bool  `json:"allowBlobPublicAccess,omitempty"`
	PublicNetworkAccess   string `json:"publicNetworkAccess,omitempty"`
	DefaultAction         string `json:"defaultAction,omitempty"` // network rules: Allow | Deny
	HTTPSOnly             *bool  `json:"httpsOnly,omitempty"`
	MinTLS                string `json:"minTls,omitempty"`
	SharedKeyAccess       *bool  `json:"sharedKeyAccess,omitempty"`
}

type KeyVault struct {
	Resource
	RBAC                bool   `json:"rbac,omitempty"`
	SoftDelete          *bool  `json:"softDelete,omitempty"`
	PurgeProtection     *bool  `json:"purgeProtection,omitempty"`
	PublicNetworkAccess string `json:"publicNetworkAccess,omitempty"`
	DefaultAction       string `json:"defaultAction,omitempty"`
}

// RoleDefinition is an Azure RBAC role, keyed by its GUID.
type RoleDefinition struct {
	ID         string   `json:"id"` // GUID
	Name       string   `json:"name"`
	Custom     bool     `json:"custom,omitempty"`
	Actions    []string `json:"actions,omitempty"`
	NotActions []string `json:"notActions,omitempty"`
}

type RoleAssignment struct {
	ID            string `json:"id"`
	Scope         string `json:"scope"`
	PrincipalID   string `json:"principalId"`
	PrincipalType string `json:"principalType,omitempty"` // User | Group | ServicePrincipal | ForeignGroup
	RoleID        string `json:"roleId"`                  // role definition GUID
}

// Parse reads and checks a snapshot.
func Parse(r io.Reader) (*Snapshot, error) {
	var s Snapshot
	if err := json.NewDecoder(io.LimitReader(r, 1<<30)).Decode(&s); err != nil {
		return nil, fmt.Errorf("azure snapshot: %w", err)
	}
	if s.Format != Format {
		return nil, fmt.Errorf("azure snapshot: format is %q, want %q (written by the Itopsy collector)", s.Format, Format)
	}
	if s.Version < 1 || s.Version > Version {
		return nil, fmt.Errorf("azure snapshot: unsupported version %d", s.Version)
	}
	if !guidRe.MatchString(s.TenantID) {
		return nil, errors.New("azure snapshot: tenantId must be the tenant's GUID")
	}
	for _, sub := range s.Subscriptions {
		if !guidRe.MatchString(sub.ID) {
			return nil, fmt.Errorf("azure snapshot: subscription id %q is not a GUID", sub.ID)
		}
	}
	return &s, nil
}
