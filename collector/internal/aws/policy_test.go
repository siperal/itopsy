// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package aws

import (
	"slices"
	"testing"
)

func TestDocumentAccess(t *testing.T) {
	cases := []struct {
		doc  string
		want Access
	}{
		{`{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}`, Access{Admin: true}},
		{`{"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "iam:PassRole"], "Resource": "*"}]}`, Access{}},
		{`{"Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}]}`, Access{Escalate: true}},
		{`{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b/*"}]}`, Access{}},
		{`{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}`, Access{}},
		{`{"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}`, Access{Admin: true}},
		{`not json`, Access{}},
	}
	for _, c := range cases {
		if got := DocumentAccess(c.doc); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.doc, got, c.want)
		}
	}
}

func TestTrustPolicy(t *testing.T) {
	tr := TrustPolicy(`{"Statement": [
	  {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::999988887777:root", "arn:aws:iam::111122223333:user/ci"]}, "Action": "sts:AssumeRole",
	   "Condition": {"StringEquals": {"sts:ExternalId": "x"}}},
	  {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}`)
	if tr.Anyone || !tr.ExternalID || !slices.Equal(tr.Services, []string{"ec2.amazonaws.com"}) || len(tr.AWS) != 2 {
		t.Errorf("%+v", tr)
	}
	if !TrustPolicy(`{"Statement": {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}}`).Anyone {
		t.Error("AWS * not detected")
	}
	if TrustPolicy(`{"Statement": {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}}`).Anyone {
		t.Error("conditional * counted as anyone")
	}
	for p, want := range map[string]string{"999988887777": "999988887777", "arn:aws:iam::111122223333:role/x": "111122223333", "AIDAEXAMPLE": ""} {
		if got := PrincipalAccount(p); got != want {
			t.Errorf("PrincipalAccount(%s) = %q", p, got)
		}
	}
}
