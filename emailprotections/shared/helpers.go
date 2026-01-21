package shared

import (
	"regexp"
	"strings"
)

type Options struct {
	DnsResolver string
	Domain      string
}

const (
	domainNamePattern = `^([a-zA-Z0-9_]{1}[a-zA-Z0-9_-]{0,62}){1}(\.[a-zA-Z0-9_]{1}[a-zA-Z0-9_-]{0,62})*[\._]?$`
)

func IsValidDomainName(domain string) bool {
	if len(strings.TrimSpace(domain)) < 1 {
		return false
	}
	regex := regexp.MustCompile(domainNamePattern)
	return regex.MatchString(domain)
}
