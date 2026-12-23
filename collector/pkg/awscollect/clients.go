// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package awscollect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Options say how to reach one account.
type Options struct {
	// Static credentials; empty uses the default chain (environment,
	// shared config and Profile, SSO, the instance or task role).
	AccessKeyID, SecretAccessKey, SessionToken string
	Profile                                    string
	// RoleARN is assumed after signing in, e.g. a read-only audit role in
	// the target account; ExternalID goes with it when the role requires one.
	RoleARN, ExternalID string
	// HomeRegion answers global calls; default us-east-1.
	HomeRegion string
	// Endpoint replaces every AWS endpoint (tests, VPC endpoints proxies).
	Endpoint string
}

var (
	roleARNRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
)

// ValidRegion reports a region name such as eu-west-1.
func ValidRegion(r string) bool { return regionRe.MatchString(r) }

// ValidRoleARN reports an IAM role ARN.
func ValidRoleARN(a string) bool { return roleARNRe.MatchString(a) }

// ParseRegions splits "eu-west-1, us-east-1"; empty means every enabled region.
func ParseRegions(s string) ([]string, error) {
	var out []string
	for _, r := range strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' }) {
		if !ValidRegion(r) {
			return nil, fmt.Errorf("aws: %q is not a region name", r)
		}
		out = append(out, r)
	}
	return out, nil
}

// NewClients builds the API clients for an account.
func NewClients(ctx context.Context, o Options) (Clients, error) {
	if o.HomeRegion == "" {
		o.HomeRegion = "us-east-1"
	}
	if o.RoleARN != "" && !ValidRoleARN(o.RoleARN) {
		return Clients{}, errors.New("aws: roleArn must be an IAM role ARN (arn:aws:iam::<account>:role/<name>)")
	}
	if (o.AccessKeyID == "") != (o.SecretAccessKey == "") {
		return Clients{}, errors.New("aws: set both the access key id and the secret access key, or neither")
	}
	opts := []func(*config.LoadOptions) error{config.WithRegion(o.HomeRegion)}
	if o.AccessKeyID != "" {
		opts = append(opts, config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(o.AccessKeyID, o.SecretAccessKey, o.SessionToken)))
	} else if o.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(o.Profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return Clients{}, fmt.Errorf("aws: %w", err)
	}
	var endpoint *string
	if o.Endpoint != "" {
		endpoint = aws.String(o.Endpoint)
	}
	if o.RoleARN != "" {
		stsc := sts.NewFromConfig(cfg, func(so *sts.Options) { so.BaseEndpoint = endpoint })
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(stsc, o.RoleARN, func(ao *stscreds.AssumeRoleOptions) {
			ao.RoleSessionName = "itopsy"
			if o.ExternalID != "" {
				ao.ExternalID = aws.String(o.ExternalID)
			}
		}))
	}
	return Clients{
		HomeRegion: o.HomeRegion,
		STS:        sts.NewFromConfig(cfg, func(so *sts.Options) { so.BaseEndpoint = endpoint }),
		IAM:        iam.NewFromConfig(cfg, func(io *iam.Options) { io.BaseEndpoint = endpoint }),
		EC2: func(region string) EC2 {
			return ec2.NewFromConfig(cfg, func(eo *ec2.Options) { eo.Region, eo.BaseEndpoint = region, endpoint })
		},
		S3: func(region string) S3 {
			return s3.NewFromConfig(cfg, func(so *s3.Options) {
				so.Region, so.BaseEndpoint = region, endpoint
				so.UsePathStyle = endpoint != nil
			})
		},
	}, nil
}
