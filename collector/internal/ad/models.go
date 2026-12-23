// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package ad

// This file defines the JSON shapes actually needed for import.
//
// It intentionally diverges from a literal json-to-go dump of the export in
// a few places, because several sub-objects only show up as `[]interface{}`
// in a json-to-go stub when the sample file happened to contain an empty
// array. Their real, documented shape (used whenever BloodHound CE actually
// populates them) is typed below instead:
//   - Aces:                {PrincipalSID, PrincipalType, RightName, IsInherited}
//     (the provided stub had `Aces []struct{}` for Domains/Enterprisecas/
//     Groups/Users/Ous/Containers/GPos/NTAuthStores/RootCas - an artifact of
//     an empty sample, not a different ACE shape for those types)
//   - AllowedToDelegate, AllowedToAct, HasSIDHistory, DumpSMSAPassword,
//     ChildObjects, GPOChanges.{LocalAdmins,RemoteDesktopUsers,DcomUsers,
//     PSRemoteUsers,AffectedComputers}: {ObjectIdentifier, ObjectType}
//   - SPNTargets (Users):  {ComputerSID, Port}
//   - Sessions/PrivilegedSessions/RegistrySessions.Results: {UserSID, ComputerSID}
//
// Node Properties are intentionally left as map[string]interface{} rather
// than a fully typed struct: BloodHound CE writes them straight through
// onto the node with `SET n += $props`, so we never need typed field access
// and this keeps the importer agnostic to schema drift between collector
// versions.

// SimpleNode is BloodHound's ubiquitous {ObjectIdentifier, ObjectType} pair,
// used for ContainedBy, group members, delegation targets, SID history, etc.
type SimpleNode struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

// Ace is one entry of a node's `Aces` array.
type Ace struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

// SessionEntry is one entry of Sessions/PrivilegedSessions/RegistrySessions.Results.
type SessionEntry struct {
	UserSID     string `json:"UserSID"`
	ComputerSID string `json:"ComputerSID"`
}

type SessionsBlock struct {
	Results []SessionEntry `json:"Results"`
}

// SPNTarget is one entry of Users[].SPNTargets (SQLAdmin edges).
type SPNTarget struct {
	ComputerSID string `json:"ComputerSID"`
	Port        int    `json:"Port"`
}

// Trust is one entry of Domains[].Trusts.
type Trust struct {
	TargetDomainSid     string `json:"TargetDomainSid"`
	TargetDomainName    string `json:"TargetDomainName"`
	IsTransitive        bool   `json:"IsTransitive"`
	SidFilteringEnabled bool   `json:"SidFilteringEnabled"`
	TrustDirection      string `json:"TrustDirection"` // "Inbound" | "Outbound" | "Bidirectional"
	TrustType           string `json:"TrustType"`
}

// GPLink is one entry of Domains[].Links / Ous[].Links.
type GPLink struct {
	IsEnforced bool   `json:"IsEnforced"`
	GUID       string `json:"GUID"`
}

// GPOChanges is the local-group-membership-via-GPO block on Domains/Ous.
type GPOChanges struct {
	LocalAdmins        []SimpleNode `json:"LocalAdmins"`
	RemoteDesktopUsers []SimpleNode `json:"RemoteDesktopUsers"`
	DcomUsers          []SimpleNode `json:"DcomUsers"`
	PSRemoteUsers      []SimpleNode `json:"PSRemoteUsers"`
	AffectedComputers  []SimpleNode `json:"AffectedComputers"`
}

// containerFields is embedded by every node type: the common tail present
// on every BloodHound CE object.
type containerFields struct {
	Properties       map[string]interface{} `json:"Properties"`
	Aces             []Ace                  `json:"Aces"`
	ObjectIdentifier string                 `json:"ObjectIdentifier"`
	IsDeleted        bool                   `json:"IsDeleted"`
	IsACLProtected   bool                   `json:"IsACLProtected"`
	ContainedBy      *SimpleNode            `json:"ContainedBy"`
}

type Meta struct {
	Methods int    `json:"methods"`
	Type    string `json:"type"`
	Count   int    `json:"count"`
	Version int    `json:"version"`
}

// ---- Per-type payloads ----

type UserEntry struct {
	containerFields
	AllowedToDelegate []SimpleNode `json:"AllowedToDelegate"`
	PrimaryGroupSID   string       `json:"PrimaryGroupSID"`
	HasSIDHistory     []SimpleNode `json:"HasSIDHistory"`
	SPNTargets        []SPNTarget  `json:"SPNTargets"`
}
type UsersFile struct {
	Data []UserEntry `json:"data"`
	Meta Meta        `json:"meta"`
}

type ComputerEntry struct {
	containerFields
	PrimaryGroupSID    string        `json:"PrimaryGroupSID"`
	AllowedToDelegate  []SimpleNode  `json:"AllowedToDelegate"`
	AllowedToAct       []SimpleNode  `json:"AllowedToAct"`
	HasSIDHistory      []SimpleNode  `json:"HasSIDHistory"`
	DumpSMSAPassword   []SimpleNode  `json:"DumpSMSAPassword"`
	Sessions           SessionsBlock `json:"Sessions"`
	PrivilegedSessions SessionsBlock `json:"PrivilegedSessions"`
	RegistrySessions   SessionsBlock `json:"RegistrySessions"`
	IsDC               bool          `json:"IsDC"`
	DomainSID          string        `json:"DomainSID"`
}
type ComputersFile struct {
	Data []ComputerEntry `json:"data"`
	Meta Meta            `json:"meta"`
}

type GroupEntry struct {
	containerFields
	Members []SimpleNode `json:"Members"`
}
type GroupsFile struct {
	Data []GroupEntry `json:"data"`
	Meta Meta         `json:"meta"`
}

type DomainEntry struct {
	containerFields
	GPOChanges   GPOChanges   `json:"GPOChanges"`
	ChildObjects []SimpleNode `json:"ChildObjects"`
	Trusts       []Trust      `json:"Trusts"`
	Links        []GPLink     `json:"Links"`
}
type DomainsFile struct {
	Data []DomainEntry `json:"data"`
	Meta Meta          `json:"meta"`
}

type OuEntry struct {
	containerFields
	GPOChanges   GPOChanges   `json:"GPOChanges"`
	Links        []GPLink     `json:"Links"`
	ChildObjects []SimpleNode `json:"ChildObjects"`
}
type OusFile struct {
	Data []OuEntry `json:"data"`
	Meta Meta      `json:"meta"`
}

type ContainerEntry struct {
	containerFields
	ChildObjects []SimpleNode `json:"ChildObjects"`
}
type ContainersFile struct {
	Data []ContainerEntry `json:"data"`
	Meta Meta             `json:"meta"`
}

type GPOEntry struct {
	containerFields
}
type GPOsFile struct {
	Data []GPOEntry `json:"data"`
	Meta Meta       `json:"meta"`
}

type EnterpriseCAEntry struct {
	containerFields
	HostingComputer      string       `json:"HostingComputer"`
	EnabledCertTemplates []SimpleNode `json:"EnabledCertTemplates"`
}
type EnterpriseCAsFile struct {
	Data []EnterpriseCAEntry `json:"data"`
	Meta Meta                `json:"meta"`
}

type RootCAEntry struct {
	containerFields
	DomainSID string `json:"DomainSID"`
}
type RootCAsFile struct {
	Data []RootCAEntry `json:"data"`
	Meta Meta          `json:"meta"`
}

type NTAuthStoreEntry struct {
	containerFields
	DomainSID string `json:"DomainSID"`
}
type NTAuthStoresFile struct {
	Data []NTAuthStoreEntry `json:"data"`
	Meta Meta               `json:"meta"`
}

type CertTemplateEntry struct {
	containerFields
}
type CertTemplatesFile struct {
	Data []CertTemplateEntry `json:"data"`
	Meta Meta                `json:"meta"`
}

type AIACAEntry struct {
	containerFields
}
type AIACAsFile struct {
	Data []AIACAEntry `json:"data"`
	Meta Meta         `json:"meta"`
}

// probeMeta is used to sniff a file's meta.type before picking the concrete
// unmarshal target.
type probeMeta struct {
	Meta Meta `json:"meta"`
}
