// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package config

import (
	"errors"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/viper"
)

type Config struct {
	Collect   string `yaml:"collect" mapstructure:"collect"`
	Serialize string `yaml:"serialize" mapstructure:"serialize"`

	Syft struct {
		Dir string `yaml:"dir" mapstructure:"dir"`
	} `yaml:"syft" mapstructure:"syft"`
	Peass struct {
		Stealth bool `yaml:"stealth" mapstructure:"stealth"`
	} `yaml:"peass" mapstructure:"peass"`
	// Azurehound: Entra ID collection. The secret can come from
	// ITOPSY_AZUREHOUND_SECRET instead of the file.
	Azurehound struct {
		Tenant string `yaml:"tenant" mapstructure:"tenant"`
		App    string `yaml:"app" mapstructure:"app"`
		Secret string `yaml:"secret" mapstructure:"secret"`
		Cert   string `yaml:"cert" mapstructure:"cert"`
		Key    string `yaml:"key" mapstructure:"key"`
		Proxy  string `yaml:"proxy" mapstructure:"proxy"`
	} `yaml:"azurehound" mapstructure:"azurehound"`
	// Aws: AWS account collection. Credentials come from the default chain
	// (environment, shared config/Profile, SSO, instance or task role).
	Aws struct {
		Regions    string `yaml:"regions" mapstructure:"regions"`
		Profile    string `yaml:"profile" mapstructure:"profile"`
		RoleARN    string `yaml:"rolearn" mapstructure:"rolearn"`
		ExternalID string `yaml:"externalid" mapstructure:"externalid"`
	} `yaml:"aws" mapstructure:"aws"`
	// Azure: Azure resource collection (subscriptions, VMs, networks,
	// storage, key vaults, RBAC) through the Resource Manager API. The secret
	// can come from ITOPSY_AZURE_SECRET instead of the file.
	Azure struct {
		Tenant          string `yaml:"tenant" mapstructure:"tenant"`
		App             string `yaml:"app" mapstructure:"app"`
		Secret          string `yaml:"secret" mapstructure:"secret"`
		ManagedIdentity bool   `yaml:"managedidentity" mapstructure:"managedidentity"`
		Subscriptions   string `yaml:"subscriptions" mapstructure:"subscriptions"`
	} `yaml:"azure" mapstructure:"azure"`
	// Gcp: Google Cloud collection (projects, IAM, Compute Engine, firewall
	// rules, Cloud Storage) through the Google Cloud REST APIs.
	Gcp struct {
		KeyFile  string `yaml:"keyfile" mapstructure:"keyfile"`
		Metadata bool   `yaml:"metadata" mapstructure:"metadata"`
		Projects string `yaml:"projects" mapstructure:"projects"`
	} `yaml:"gcp" mapstructure:"gcp"`
	Rusthound struct {
		Domain       string `yaml:"domain" mapstructure:"domain"`
		Ldapusername string `yaml:"ldapusername" mapstructure:"ldapusername"`
		Ldappassword string `yaml:"ldappassword" mapstructure:"ldappassword"`
		Hashes       string `yaml:"hashes" mapstructure:"hashes"`
		Ldapfqdn     string `yaml:"ldapfqdn" mapstructure:"ldapfqdn"`
		Ldapip       string `yaml:"ldapip" mapstructure:"ldapip"`
		Ldapport     int    `yaml:"ldapport" mapstructure:"ldapport"`
		Pfx          string `yaml:"pfx" mapstructure:"pfx"`
		Pfxpass      string `yaml:"pfxpass" mapstructure:"pfxpass"`
		Crt          string `yaml:"crt" mapstructure:"crt"`
		Key          string `yaml:"key" mapstructure:"key"`
		Kerberos     bool   `yaml:"kerberos" mapstructure:"kerberos"`
		Dnstcp       bool   `yaml:"dnstcp" mapstructure:"dnstcp"`
		Resume       bool   `yaml:"resume" mapstructure:"resume"`
	} `yaml:"rusthound" mapstructure:"rusthound"`
	GraphDB struct {
		Active   bool   `yaml:"active" mapstructure:"active"`
		Uri      string `yaml:"uri" mapstructure:"uri"`
		Username string `yaml:"username" mapstructure:"username"`
		Password string `yaml:"password" mapstructure:"password"`
		Realm    string `yaml:"realm" mapstructure:"realm"`
	} `yaml:"graphdb" mapstructure:"graphdb"`
	Nmap struct {
		Subnet string `yaml:"subnet" mapstructure:"subnet"`
		Depth  int    `yaml:"depth" mapstructure:"depth"`
	} `yaml:"nmap" mapstructure:"nmap"`
	// Server is the central Itopsy hub the agent uploads its intel to.
	Server struct {
		Url      string `yaml:"url" mapstructure:"url"`
		Token    string `yaml:"token" mapstructure:"token"`
		Insecure bool   `yaml:"insecure" mapstructure:"insecure"`
	} `yaml:"server" mapstructure:"server"`
	// Tools controls how the agent obtains the third-party programs it runs.
	Tools struct {
		// Sync downloads the tools the hub offers before every round.
		Sync bool `yaml:"sync" mapstructure:"sync"`
		// System installs OS packages (nmap) with the package manager when
		// they are missing. Needs root or password-less sudo.
		System bool `yaml:"system" mapstructure:"system"`
	} `yaml:"tools" mapstructure:"tools"`
	// Agent controls the collection loop.
	Agent struct {
		// Interval between collection rounds (e.g. "6h"). Empty = run once.
		Interval string `yaml:"interval" mapstructure:"interval"`
	} `yaml:"agent" mapstructure:"agent"`
}

// Allowed reports whether a comma separated switch ("" = all, "!" = none,
// "syft,nmap" = only those) enables the given action.
func Allowed(sw, action string) bool {
	sw = strings.TrimSpace(strings.ToLower(sw))
	if sw == "" {
		return true
	}
	if sw == "!" {
		return false
	}
	for _, part := range strings.Split(sw, ",") {
		if strings.TrimSpace(part) == action {
			return true
		}
	}
	return false
}

func LoadConfig() (cfg Config) {
	if p := os.Getenv("ITOPSY_CONFIG"); p != "" {
		viper.SetConfigFile(p)
	}
	viper.AddConfigPath("./config/")
	viper.AddConfigPath(".")
	viper.SetConfigName("collector")
	viper.SetConfigType("yaml")
	viper.SetEnvPrefix("ITOPSY")

	// Automatically override values from the file with environment variables if they exist
	viper.AutomaticEnv()

	// Map nested config keys (e.g., server.port) to environment variables (e.g., SERVER_PORT)
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	// Defaults so every key can be overridden by env even without a file
	viper.SetDefault("collect", "")
	viper.SetDefault("serialize", "")
	viper.SetDefault("graphdb.active", false)
	viper.SetDefault("graphdb.uri", "bolt://localhost:7687")
	viper.SetDefault("graphdb.username", "")
	viper.SetDefault("graphdb.password", "")
	viper.SetDefault("graphdb.realm", "")
	viper.SetDefault("nmap.subnet", "")
	viper.SetDefault("nmap.depth", 1)
	viper.SetDefault("syft.dir", "")
	viper.SetDefault("peass.stealth", true)
	viper.SetDefault("azurehound.tenant", "")
	viper.SetDefault("azurehound.app", "")
	viper.SetDefault("azurehound.secret", "")
	viper.SetDefault("azurehound.cert", "")
	viper.SetDefault("azurehound.key", "")
	viper.SetDefault("azurehound.proxy", "")
	viper.SetDefault("aws.regions", "")
	viper.SetDefault("aws.profile", "")
	viper.SetDefault("aws.rolearn", "")
	viper.SetDefault("aws.externalid", "")
	viper.SetDefault("azure.tenant", "")
	viper.SetDefault("azure.app", "")
	viper.SetDefault("azure.secret", "")
	viper.SetDefault("azure.managedidentity", false)
	viper.SetDefault("azure.subscriptions", "")
	viper.SetDefault("gcp.keyfile", "")
	viper.SetDefault("gcp.metadata", false)
	viper.SetDefault("gcp.projects", "")
	viper.SetDefault("server.url", "")
	viper.SetDefault("server.token", "")
	viper.SetDefault("server.insecure", false)
	viper.SetDefault("agent.interval", "")
	viper.SetDefault("tools.sync", true)
	viper.SetDefault("tools.system", true)

	// Read the configuration file (optional: env vars alone are enough)
	if err := viper.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) {
			panic(err)
		}
		slog.Warn("no collector.yaml found; using defaults and ITOPSY_* environment variables")
	}

	// Unmarshal (map) the configuration into the struct
	if err := viper.Unmarshal(&cfg); err != nil {
		panic(err)
	}

	return cfg
}
