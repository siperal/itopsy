// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurecollect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	snap "siperal.com/itopsy/collector/internal/azurerm"
)

// API versions of the list operations used.
const (
	apiSubscriptions = "2022-12-01"
	apiResources     = "2021-04-01"
	apiCompute       = "2024-07-01"
	apiNetwork       = "2024-05-01"
	apiStorage       = "2023-05-01"
	apiKeyVault      = "2023-07-01"
	apiAuthorization = "2022-04-01"
)

type ref struct {
	ID string `json:"id"`
}

func refID(r *ref) string {
	if r == nil {
		return ""
	}
	return r.ID
}

type armSubscription struct {
	SubscriptionID string `json:"subscriptionId"`
	DisplayName    string `json:"displayName"`
	State          string `json:"state"`
	TenantID       string `json:"tenantId"`
}

type armResource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Location string `json:"location"`
}

type armVM struct {
	armResource
	Identity *struct {
		PrincipalID            string `json:"principalId"`
		UserAssignedIdentities map[string]struct {
			PrincipalID string `json:"principalId"`
		} `json:"userAssignedIdentities"`
	} `json:"identity"`
	Properties struct {
		HardwareProfile struct {
			VMSize string `json:"vmSize"`
		} `json:"hardwareProfile"`
		StorageProfile struct {
			OSDisk struct {
				OSType string `json:"osType"`
			} `json:"osDisk"`
		} `json:"storageProfile"`
		NetworkProfile struct {
			NetworkInterfaces []ref `json:"networkInterfaces"`
		} `json:"networkProfile"`
		InstanceView *struct {
			Statuses []struct {
				Code string `json:"code"`
			} `json:"statuses"`
		} `json:"instanceView"`
	} `json:"properties"`
}

type armNIC struct {
	ID         string `json:"id"`
	Properties struct {
		VirtualMachine       *ref `json:"virtualMachine"`
		NetworkSecurityGroup *ref `json:"networkSecurityGroup"`
		IPConfigurations     []struct {
			Properties struct {
				PrivateIPAddress string `json:"privateIPAddress"`
				PublicIPAddress  *ref   `json:"publicIPAddress"`
				Subnet           *ref   `json:"subnet"`
			} `json:"properties"`
		} `json:"ipConfigurations"`
	} `json:"properties"`
}

type armPublicIP struct {
	ID  string `json:"id"`
	SKU struct {
		Name string `json:"name"`
	} `json:"sku"`
	Properties struct {
		IPAddress string `json:"ipAddress"`
	} `json:"properties"`
}

type armNSG struct {
	armResource
	Properties struct {
		SecurityRules []struct {
			Name       string `json:"name"`
			Properties struct {
				Priority              int      `json:"priority"`
				Direction             string   `json:"direction"`
				Access                string   `json:"access"`
				Protocol              string   `json:"protocol"`
				SourceAddressPrefix   string   `json:"sourceAddressPrefix"`
				SourceAddressPrefixes []string `json:"sourceAddressPrefixes"`
				DestinationPortRange  string   `json:"destinationPortRange"`
				DestinationPortRanges []string `json:"destinationPortRanges"`
			} `json:"properties"`
		} `json:"securityRules"`
	} `json:"properties"`
}

type armVNet struct {
	armResource
	Properties struct {
		AddressSpace struct {
			AddressPrefixes []string `json:"addressPrefixes"`
		} `json:"addressSpace"`
		Subnets []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Properties struct {
				AddressPrefix        string `json:"addressPrefix"`
				NetworkSecurityGroup *ref   `json:"networkSecurityGroup"`
			} `json:"properties"`
		} `json:"subnets"`
	} `json:"properties"`
}

type armStorage struct {
	armResource
	Properties struct {
		AllowBlobPublicAccess    *bool  `json:"allowBlobPublicAccess"`
		PublicNetworkAccess      string `json:"publicNetworkAccess"`
		SupportsHTTPSTrafficOnly *bool  `json:"supportsHttpsTrafficOnly"`
		MinimumTLSVersion        string `json:"minimumTlsVersion"`
		AllowSharedKeyAccess     *bool  `json:"allowSharedKeyAccess"`
		NetworkACLs              *struct {
			DefaultAction string `json:"defaultAction"`
		} `json:"networkAcls"`
	} `json:"properties"`
}

type armKeyVault struct {
	armResource
	Properties struct {
		EnableRBACAuthorization bool   `json:"enableRbacAuthorization"`
		EnableSoftDelete        *bool  `json:"enableSoftDelete"`
		EnablePurgeProtection   *bool  `json:"enablePurgeProtection"`
		PublicNetworkAccess     string `json:"publicNetworkAccess"`
		NetworkACLs             *struct {
			DefaultAction string `json:"defaultAction"`
		} `json:"networkAcls"`
	} `json:"properties"`
}

type armRoleDefinition struct {
	Name       string `json:"name"` // GUID
	Properties struct {
		RoleName    string `json:"roleName"`
		Type        string `json:"type"`
		Permissions []struct {
			Actions    []string `json:"actions"`
			NotActions []string `json:"notActions"`
		} `json:"permissions"`
	} `json:"properties"`
}

type armRoleAssignment struct {
	ID         string `json:"id"`
	Properties struct {
		Scope            string `json:"scope"`
		PrincipalID      string `json:"principalId"`
		PrincipalType    string `json:"principalType"`
		RoleDefinitionID string `json:"roleDefinitionId"`
	} `json:"properties"`
}

// lastSegment is the GUID at the end of a role definition id.
func lastSegment(id string) string {
	return id[strings.LastIndex(id, "/")+1:]
}

// Collect reads the subscriptions. Denied calls are recorded in
// Snapshot.Errors; failing to sign in or to list subscriptions is fatal.
func (c *Client) Collect(ctx context.Context) (*snap.Snapshot, error) {
	subs, err := list[armSubscription](ctx, c, "/subscriptions?api-version="+apiSubscriptions)
	if err != nil {
		return nil, fmt.Errorf("azure: list subscriptions: %w", err)
	}
	s := &snap.Snapshot{Format: snap.Format, Version: snap.Version, Collected: time.Now().UTC().Format(time.RFC3339), TenantID: c.o.TenantID}
	want := map[string]bool{}
	for _, id := range c.o.Subscriptions {
		want[strings.ToLower(id)] = true
	}
	for _, sub := range subs {
		if len(want) > 0 && !want[strings.ToLower(sub.SubscriptionID)] {
			continue
		}
		if s.TenantID == "" {
			s.TenantID = sub.TenantID
		}
		if sub.TenantID != "" && !strings.EqualFold(sub.TenantID, s.TenantID) {
			continue // a subscription of another tenant (guest access)
		}
		s.Subscriptions = append(s.Subscriptions, snap.Subscription{ID: sub.SubscriptionID, Name: sub.DisplayName, State: sub.State})
	}
	if len(want) > 0 && len(s.Subscriptions) < len(want) {
		s.Errors = append(s.Errors, fmt.Sprintf("subscriptions: %d of the %d configured are not visible to this identity", len(want)-len(s.Subscriptions), len(want)))
	}
	if len(s.Subscriptions) == 0 {
		return nil, errors.New("azure: the identity sees no subscription: give it the Reader role on the subscriptions to collect")
	}
	roles := map[string]snap.RoleDefinition{}
	assignments := map[string]bool{}
	for _, sub := range s.Subscriptions {
		c.collectSubscription(ctx, s, sub.ID, roles, assignments)
	}
	for _, r := range roles {
		s.RoleDefinitions = append(s.RoleDefinitions, r)
	}
	sort.Slice(s.RoleDefinitions, func(i, j int) bool { return s.RoleDefinitions[i].ID < s.RoleDefinitions[j].ID })
	sort.Strings(s.Errors)
	slog.Info("azure subscriptions collected", "tenant", s.TenantID, "subscriptions", len(s.Subscriptions), "vms", len(s.VMs),
		"storage", len(s.StorageAccounts), "keyvaults", len(s.KeyVaults), "assignments", len(s.RoleAssignments), "errors", len(s.Errors))
	return s, nil
}

func (c *Client) collectSubscription(ctx context.Context, s *snap.Snapshot, sub string, roles map[string]snap.RoleDefinition, seen map[string]bool) {
	base := "/subscriptions/" + sub
	fail := func(what string, err error) { s.Errors = append(s.Errors, fmt.Sprintf("%s %s: %v", what, sub, err)) }
	res := func(r armResource) snap.Resource { return snap.Resource{ID: r.ID, Name: r.Name, Location: r.Location} }

	if rgs, err := list[armResource](ctx, c, base+"/resourcegroups?api-version="+apiResources); err != nil {
		fail("resourceGroups", err)
	} else {
		for _, rg := range rgs {
			s.ResourceGroups = append(s.ResourceGroups, snap.ResourceGroup{Resource: res(rg)})
		}
	}

	vms, err := list[armVM](ctx, c, base+"/providers/Microsoft.Compute/virtualMachines?api-version="+apiCompute)
	if err != nil {
		fail("virtualMachines", err)
	}
	power := map[string]string{}
	if len(vms) > 0 {
		// The power state is only in the instance view.
		if st, err := list[armVM](ctx, c, base+"/providers/Microsoft.Compute/virtualMachines?api-version="+apiCompute+"&statusOnly=true"); err != nil {
			fail("virtualMachines(status)", err)
		} else {
			for _, v := range st {
				if v.Properties.InstanceView == nil {
					continue
				}
				for _, x := range v.Properties.InstanceView.Statuses {
					if p, ok := strings.CutPrefix(x.Code, "PowerState/"); ok {
						power[strings.ToLower(v.ID)] = p
					}
				}
			}
		}
	}
	for _, v := range vms {
		vm := snap.VM{Resource: res(v.armResource), Size: v.Properties.HardwareProfile.VMSize, OSType: v.Properties.StorageProfile.OSDisk.OSType,
			PowerState: power[strings.ToLower(v.ID)]}
		for _, n := range v.Properties.NetworkProfile.NetworkInterfaces {
			vm.NICs = append(vm.NICs, n.ID)
		}
		if id := v.Identity; id != nil && (id.PrincipalID != "" || len(id.UserAssignedIdentities) > 0) {
			vm.Identity = &snap.Identity{SystemAssigned: id.PrincipalID}
			for _, u := range id.UserAssignedIdentities {
				if u.PrincipalID != "" {
					vm.Identity.UserAssigned = append(vm.Identity.UserAssigned, u.PrincipalID)
				}
			}
			sort.Strings(vm.Identity.UserAssigned)
		}
		s.VMs = append(s.VMs, vm)
	}

	if nics, err := list[armNIC](ctx, c, base+"/providers/Microsoft.Network/networkInterfaces?api-version="+apiNetwork); err != nil {
		fail("networkInterfaces", err)
	} else {
		for _, n := range nics {
			nic := snap.NIC{ID: n.ID, VM: refID(n.Properties.VirtualMachine), NSG: refID(n.Properties.NetworkSecurityGroup)}
			for _, ip := range n.Properties.IPConfigurations {
				nic.IPConfigs = append(nic.IPConfigs, snap.IPConfig{PrivateIP: ip.Properties.PrivateIPAddress,
					PublicIP: refID(ip.Properties.PublicIPAddress), Subnet: refID(ip.Properties.Subnet)})
			}
			s.NICs = append(s.NICs, nic)
		}
	}
	if pips, err := list[armPublicIP](ctx, c, base+"/providers/Microsoft.Network/publicIPAddresses?api-version="+apiNetwork); err != nil {
		fail("publicIPAddresses", err)
	} else {
		for _, p := range pips {
			s.PublicIPs = append(s.PublicIPs, snap.PublicIP{ID: p.ID, Address: p.Properties.IPAddress, SKU: p.SKU.Name})
		}
	}
	if nsgs, err := list[armNSG](ctx, c, base+"/providers/Microsoft.Network/networkSecurityGroups?api-version="+apiNetwork); err != nil {
		fail("networkSecurityGroups", err)
	} else {
		for _, g := range nsgs {
			nsg := snap.NSG{Resource: res(g.armResource)}
			for _, r := range g.Properties.SecurityRules {
				p := r.Properties
				rule := snap.NSGRule{Name: r.Name, Priority: p.Priority, Direction: p.Direction, Access: p.Access, Protocol: p.Protocol,
					Sources: p.SourceAddressPrefixes, Ports: p.DestinationPortRanges}
				if p.SourceAddressPrefix != "" {
					rule.Sources = append(rule.Sources, p.SourceAddressPrefix)
				}
				if p.DestinationPortRange != "" {
					rule.Ports = append(rule.Ports, p.DestinationPortRange)
				}
				nsg.Rules = append(nsg.Rules, rule)
			}
			s.NSGs = append(s.NSGs, nsg)
		}
	}
	if vnets, err := list[armVNet](ctx, c, base+"/providers/Microsoft.Network/virtualNetworks?api-version="+apiNetwork); err != nil {
		fail("virtualNetworks", err)
	} else {
		for _, v := range vnets {
			vn := snap.VNet{Resource: res(v.armResource), AddressSpace: v.Properties.AddressSpace.AddressPrefixes}
			for _, sn := range v.Properties.Subnets {
				vn.Subnets = append(vn.Subnets, snap.Subnet{ID: sn.ID, Name: sn.Name, Prefix: sn.Properties.AddressPrefix, NSG: refID(sn.Properties.NetworkSecurityGroup)})
			}
			s.VNets = append(s.VNets, vn)
		}
	}
	if accts, err := list[armStorage](ctx, c, base+"/providers/Microsoft.Storage/storageAccounts?api-version="+apiStorage); err != nil {
		fail("storageAccounts", err)
	} else {
		for _, a := range accts {
			p := a.Properties
			sa := snap.StorageAccount{Resource: res(a.armResource), AllowBlobPublicAccess: p.AllowBlobPublicAccess, PublicNetworkAccess: p.PublicNetworkAccess,
				HTTPSOnly: p.SupportsHTTPSTrafficOnly, MinTLS: p.MinimumTLSVersion, SharedKeyAccess: p.AllowSharedKeyAccess}
			if p.NetworkACLs != nil {
				sa.DefaultAction = p.NetworkACLs.DefaultAction
			}
			s.StorageAccounts = append(s.StorageAccounts, sa)
		}
	}
	if vaults, err := list[armKeyVault](ctx, c, base+"/providers/Microsoft.KeyVault/vaults?api-version="+apiKeyVault); err != nil {
		fail("vaults", err)
	} else {
		for _, v := range vaults {
			p := v.Properties
			kv := snap.KeyVault{Resource: res(v.armResource), RBAC: p.EnableRBACAuthorization, SoftDelete: p.EnableSoftDelete,
				PurgeProtection: p.EnablePurgeProtection, PublicNetworkAccess: p.PublicNetworkAccess}
			if p.NetworkACLs != nil {
				kv.DefaultAction = p.NetworkACLs.DefaultAction
			}
			s.KeyVaults = append(s.KeyVaults, kv)
		}
	}
	if defs, err := list[armRoleDefinition](ctx, c, base+"/providers/Microsoft.Authorization/roleDefinitions?api-version="+apiAuthorization); err != nil {
		fail("roleDefinitions", err)
	} else {
		for _, d := range defs {
			if _, ok := roles[d.Name]; ok {
				continue
			}
			rd := snap.RoleDefinition{ID: d.Name, Name: d.Properties.RoleName, Custom: d.Properties.Type == "CustomRole"}
			for _, p := range d.Properties.Permissions {
				rd.Actions = append(rd.Actions, p.Actions...)
				rd.NotActions = append(rd.NotActions, p.NotActions...)
			}
			roles[d.Name] = rd
		}
	}
	if ras, err := list[armRoleAssignment](ctx, c, base+"/providers/Microsoft.Authorization/roleAssignments?api-version="+apiAuthorization); err != nil {
		fail("roleAssignments", err)
	} else {
		for _, a := range ras {
			// Assignments at a management group show up under every subscription below it.
			if seen[strings.ToLower(a.ID)] {
				continue
			}
			seen[strings.ToLower(a.ID)] = true
			p := a.Properties
			s.RoleAssignments = append(s.RoleAssignments, snap.RoleAssignment{ID: a.ID, Scope: p.Scope, PrincipalID: p.PrincipalID,
				PrincipalType: p.PrincipalType, RoleID: lastSegment(p.RoleDefinitionID)})
		}
	}
}
