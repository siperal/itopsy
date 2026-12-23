// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurecollect

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	tenant = "11111111-1111-1111-1111-111111111111"
	sub    = "22222222-2222-2222-2222-222222222222"
	other  = "33333333-3333-3333-3333-333333333333"
	rg     = "/subscriptions/" + sub + "/resourceGroups/prod"
)

// fakeAzure answers the token endpoint, IMDS and the ARM list calls.
func fakeAzure(t *testing.T) (*httptest.Server, *int32) {
	var throttled, tokens int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /"+tenant+"/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f, _ := url.ParseQuery(string(body))
		if f.Get("client_secret") != "s3cret" || f.Get("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}`)
			return
		}
		atomic.AddInt32(&tokens, 1)
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3599}`)
	})
	mux.HandleFunc("GET /metadata/identity/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"access_token":"tok","expires_in":"3599"}`)
	})
	arm := func(path, body string) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, strings.ReplaceAll(body, "NEXT", "http://"+r.Host))
		})
	}
	arm("/subscriptions", `{"value":[{"subscriptionId":"`+sub+`","displayName":"Production","state":"Enabled","tenantId":"`+tenant+`"},
	                                 {"subscriptionId":"`+other+`","displayName":"Partner","state":"Enabled","tenantId":"44444444-4444-4444-4444-444444444444"}]}`)
	p := "/subscriptions/" + sub
	arm(p+"/resourcegroups", `{"value":[{"id":"`+rg+`","name":"prod","location":"westeurope"}]}`)
	mux.HandleFunc("GET "+p+"/providers/Microsoft.Compute/virtualMachines", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Get("statusOnly") == "true":
			fmt.Fprint(w, `{"value":[{"id":"`+rg+`/providers/Microsoft.Compute/virtualMachines/web01","properties":{"instanceView":{"statuses":[{"code":"ProvisioningState/succeeded"},{"code":"PowerState/running"}]}}}]}`)
		case r.URL.Query().Get("page") == "2":
			fmt.Fprint(w, `{"value":[{"id":"`+rg+`/providers/Microsoft.Compute/virtualMachines/db01","name":"db01","properties":{"networkProfile":{"networkInterfaces":[]}}}]}`)
		default:
			fmt.Fprint(w, `{"value":[{"id":"`+rg+`/providers/Microsoft.Compute/virtualMachines/web01","name":"web01","location":"westeurope",
			  "identity":{"type":"SystemAssigned, UserAssigned","principalId":"aaaaaaaa-0000-0000-0000-000000000001","userAssignedIdentities":{"/x/id1":{"principalId":"aaaaaaaa-0000-0000-0000-000000000002"}}},
			  "properties":{"hardwareProfile":{"vmSize":"Standard_B2s"},"storageProfile":{"osDisk":{"osType":"Linux"}},
			  "networkProfile":{"networkInterfaces":[{"id":"`+rg+`/providers/Microsoft.Network/networkInterfaces/web01-nic"}]}}}],
			  "nextLink":"http://`+r.Host+r.URL.Path+`?api-version=x&page=2"}`)
		}
	})
	mux.HandleFunc("GET "+p+"/providers/Microsoft.Network/networkInterfaces", func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&throttled, 1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"value":[{"id":"`+rg+`/providers/Microsoft.Network/networkInterfaces/web01-nic","properties":{
		  "virtualMachine":{"id":"`+rg+`/providers/Microsoft.Compute/virtualMachines/web01"},
		  "networkSecurityGroup":{"id":"`+rg+`/providers/Microsoft.Network/networkSecurityGroups/web-nsg"},
		  "ipConfigurations":[{"properties":{"privateIPAddress":"10.1.0.4","publicIPAddress":{"id":"`+rg+`/providers/Microsoft.Network/publicIPAddresses/web01-ip"},"subnet":{"id":"`+rg+`/providers/Microsoft.Network/virtualNetworks/vnet/subnets/default"}}}]}}]}`)
	})
	arm(p+"/providers/Microsoft.Network/publicIPAddresses", `{"value":[{"id":"`+rg+`/providers/Microsoft.Network/publicIPAddresses/web01-ip","sku":{"name":"Standard"},"properties":{"ipAddress":"20.0.0.10"}}]}`)
	arm(p+"/providers/Microsoft.Network/networkSecurityGroups", `{"value":[{"id":"`+rg+`/providers/Microsoft.Network/networkSecurityGroups/web-nsg","name":"web-nsg","properties":{"securityRules":[
	  {"name":"ssh","properties":{"priority":100,"direction":"Inbound","access":"Allow","protocol":"Tcp","sourceAddressPrefix":"*","destinationPortRange":"22"}},
	  {"name":"web","properties":{"priority":110,"direction":"Inbound","access":"Allow","protocol":"Tcp","sourceAddressPrefixes":["Internet"],"destinationPortRanges":["80","443"]}}]}}]}`)
	arm(p+"/providers/Microsoft.Network/virtualNetworks", `{"value":[{"id":"`+rg+`/providers/Microsoft.Network/virtualNetworks/vnet","name":"vnet","properties":{"addressSpace":{"addressPrefixes":["10.1.0.0/16"]},
	  "subnets":[{"id":"`+rg+`/providers/Microsoft.Network/virtualNetworks/vnet/subnets/default","name":"default","properties":{"addressPrefix":"10.1.0.0/24"}}]}}]}`)
	arm(p+"/providers/Microsoft.Storage/storageAccounts", `{"value":[{"id":"`+rg+`/providers/Microsoft.Storage/storageAccounts/prodsa","name":"prodsa","properties":{"allowBlobPublicAccess":true,"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Allow"},"supportsHttpsTrafficOnly":true,"minimumTlsVersion":"TLS1_0"}}]}`)
	mux.HandleFunc("GET "+p+"/providers/Microsoft.KeyVault/vaults", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":"AuthorizationFailed","message":"no access to vaults"}}`)
	})
	arm(p+"/providers/Microsoft.Authorization/roleDefinitions", `{"value":[{"name":"8e3af657-a8ff-443c-a75c-2fe8c4bcb635","properties":{"roleName":"Owner","type":"BuiltInRole","permissions":[{"actions":["*"],"notActions":[]}]}}]}`)
	arm(p+"/providers/Microsoft.Authorization/roleAssignments", `{"value":[
	  {"id":"/subscriptions/`+sub+`/providers/Microsoft.Authorization/roleAssignments/r1","properties":{"scope":"/subscriptions/`+sub+`","principalId":"aaaaaaaa-0000-0000-0000-000000000001","principalType":"ServicePrincipal","roleDefinitionId":"/subscriptions/`+sub+`/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}},
	  {"id":"/subscriptions/`+sub+`/providers/Microsoft.Authorization/roleAssignments/r1","properties":{"scope":"/subscriptions/`+sub+`","principalId":"dup","roleDefinitionId":"x/y"}}]}`)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func TestCollect(t *testing.T) {
	srv, tokens := fakeAzure(t)
	c, err := NewClient(Options{TenantID: tenant, ClientID: "app", ClientSecret: "s3cret", ARMEndpoint: srv.URL, LoginEndpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Subscriptions) != 1 || s.Subscriptions[0].Name != "Production" {
		t.Errorf("subscriptions = %+v (the other tenant's must be skipped)", s.Subscriptions)
	}
	if len(s.VMs) != 2 || s.VMs[0].PowerState != "running" || s.VMs[0].Identity == nil || s.VMs[0].Identity.SystemAssigned == "" || len(s.VMs[0].Identity.UserAssigned) != 1 {
		t.Errorf("vms = %+v", s.VMs)
	}
	if len(s.NICs) != 1 || s.NICs[0].IPConfigs[0].PrivateIP != "10.1.0.4" || s.NICs[0].NSG == "" {
		t.Errorf("nics (after a 429) = %+v", s.NICs)
	}
	if len(s.NSGs) != 1 || len(s.NSGs[0].Rules) != 2 || strings.Join(s.NSGs[0].Rules[1].Ports, ",") != "80,443" || s.NSGs[0].Rules[0].Sources[0] != "*" {
		t.Errorf("nsgs = %+v", s.NSGs)
	}
	if len(s.StorageAccounts) != 1 || !*s.StorageAccounts[0].AllowBlobPublicAccess || s.StorageAccounts[0].DefaultAction != "Allow" {
		t.Errorf("storage = %+v", s.StorageAccounts)
	}
	if len(s.Errors) != 1 || !strings.Contains(s.Errors[0], "vaults "+sub+": AuthorizationFailed") {
		t.Errorf("errors = %v", s.Errors)
	}
	if len(s.RoleAssignments) != 1 || s.RoleAssignments[0].RoleID != "8e3af657-a8ff-443c-a75c-2fe8c4bcb635" || len(s.RoleDefinitions) != 1 {
		t.Errorf("rbac = %+v %+v", s.RoleAssignments, s.RoleDefinitions)
	}
	if *tokens != 1 {
		t.Errorf("token requests = %d, want 1 (cached)", *tokens)
	}

	// A wrong secret: Azure's message, without its trace noise.
	bad, _ := NewClient(Options{TenantID: tenant, ClientID: "app", ClientSecret: "wrong", ARMEndpoint: srv.URL, LoginEndpoint: srv.URL})
	if _, err := bad.Collect(context.Background()); err == nil || !strings.Contains(err.Error(), "AADSTS7000215") || strings.Contains(err.Error(), "Trace") {
		t.Errorf("wrong secret: %v", err)
	}
	// A managed identity.
	mi, _ := NewClient(Options{ManagedIdentity: true, Subscriptions: []string{sub}, ARMEndpoint: srv.URL, IMDSEndpoint: srv.URL})
	if s, err := mi.Collect(context.Background()); err != nil || s.TenantID != tenant {
		t.Errorf("managed identity: %v %+v", err, s)
	}
}

func TestOptions(t *testing.T) {
	if _, err := NewClient(Options{TenantID: "nope", ClientID: "a", ClientSecret: "b"}); err == nil {
		t.Error("bad tenant accepted")
	}
	if _, err := NewClient(Options{TenantID: tenant, ClientID: "a"}); err == nil {
		t.Error("missing secret accepted")
	}
	if _, err := ParseSubscriptions(sub + ", x"); err == nil {
		t.Error("bad subscription accepted")
	}
	c, _ := NewClient(Options{TenantID: tenant, ClientID: "a", ClientSecret: "b", ARMEndpoint: "https://management.azure.com"})
	if _, err := c.get(context.Background(), "https://evil.example.com/steal"); err == nil {
		t.Error("foreign nextLink followed")
	}
}
