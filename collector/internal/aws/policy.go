// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package aws

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

var accountRe = regexp.MustCompile(`^\d{12}$`)

// AdministratorAccess is AWS's managed full-access policy.
const AdministratorAccess = "arn:aws:iam::aws:policy/AdministratorAccess"

// escalation lists IAM actions that let a principal grant itself more
// rights: holding one on every resource is as good as admin.
var escalation = []string{
	"iam:*", "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:attachgrouppolicy",
	"iam:putuserpolicy", "iam:putrolepolicy", "iam:putgrouppolicy", "iam:createpolicyversion",
	"iam:setdefaultpolicyversion", "iam:updateassumerolepolicy", "iam:addusertogroup",
	"iam:createaccesskey", "iam:createloginprofile", "iam:updateloginprofile",
}

type statement struct {
	Effect    string          `json:"Effect"`
	Action    stringList      `json:"Action"`
	NotAction stringList      `json:"NotAction"`
	Resource  stringList      `json:"Resource"`
	Principal json.RawMessage `json:"Principal"`
	Condition json.RawMessage `json:"Condition"`
}

// stringList is a JSON string or array of strings.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

func statements(doc string) []statement {
	var d struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil || len(d.Statement) == 0 {
		return nil
	}
	var list []statement
	if json.Unmarshal(d.Statement, &list) == nil {
		return list
	}
	var one statement
	if json.Unmarshal(d.Statement, &one) == nil {
		return []statement{one}
	}
	return nil
}

func hasCondition(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}"
}

// Access is what a policy document grants on every resource ("*"),
// without conditions. Deny statements are not subtracted: a finding may
// overstate, never miss.
type Access struct {
	Admin    bool // every action
	Escalate bool // an IAM action that leads to admin
}

func (a Access) Or(b Access) Access { return Access{a.Admin || b.Admin, a.Escalate || b.Escalate} }

// Privileged reports admin or a way to become admin.
func (a Access) Privileged() bool { return a.Admin || a.Escalate }

// DocumentAccess evaluates one policy document.
func DocumentAccess(doc string) Access {
	var a Access
	for _, st := range statements(doc) {
		if !strings.EqualFold(st.Effect, "Allow") || hasCondition(st.Condition) || !slices.Contains(st.Resource, "*") {
			continue
		}
		if len(st.NotAction) > 0 {
			// Allow everything except a few actions: treat as admin.
			a.Admin = true
			continue
		}
		for _, act := range st.Action {
			act = strings.ToLower(act)
			switch {
			case act == "*" || act == "*:*":
				a.Admin = true
			case slices.Contains(escalation, act):
				a.Escalate = true
			}
		}
	}
	return a
}

// Trust is who a role's trust policy lets assume it.
type Trust struct {
	Anyone     bool     // Principal "*" (or {"AWS": "*"}) without a condition
	AWS        []string // principal ARNs and account ids
	Services   []string
	Federated  []string
	ExternalID bool // some statement requires sts:ExternalId
}

// TrustPolicy reads a role's assume-role policy.
func TrustPolicy(doc string) Trust {
	var t Trust
	for _, st := range statements(doc) {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		cond := hasCondition(st.Condition)
		if cond && strings.Contains(strings.ToLower(string(st.Condition)), "sts:externalid") {
			t.ExternalID = true
		}
		raw := strings.TrimSpace(string(st.Principal))
		if raw == `"*"` {
			t.Anyone = t.Anyone || !cond
			continue
		}
		var p map[string]stringList
		if json.Unmarshal(st.Principal, &p) != nil {
			continue
		}
		for k, vs := range p {
			for _, v := range vs {
				switch k {
				case "AWS":
					if v == "*" {
						t.Anyone = t.Anyone || !cond
					} else {
						t.AWS = append(t.AWS, v)
					}
				case "Service":
					t.Services = append(t.Services, v)
				case "Federated":
					t.Federated = append(t.Federated, v)
				}
			}
		}
	}
	return t
}

// PrincipalAccount returns the account of an AWS principal: an account id,
// "arn:aws:iam::<id>:root" or any IAM ARN.
func PrincipalAccount(p string) string {
	if accountRe.MatchString(p) {
		return p
	}
	parts := strings.Split(p, ":")
	if len(parts) >= 5 && strings.HasPrefix(p, "arn:") && accountRe.MatchString(parts[4]) {
		return parts[4]
	}
	return ""
}

// IsAccountRoot reports a principal that means "the whole account": any
// principal of it allowed by its own IAM policies.
func IsAccountRoot(p string) bool {
	return accountRe.MatchString(p) || strings.HasSuffix(p, ":root")
}
