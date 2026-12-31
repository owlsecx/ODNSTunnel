package main

import (
	"strings"
)

// ---------------------------------------------------------------------------
// MITRE ATT&CK technique descriptions (curated subset used by OWL tools).
// ---------------------------------------------------------------------------
var attckDB = map[string]string{
	"T1029":     "Scheduled Transfer",
	"T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
	"T1071.004": "Application Layer Protocol: DNS",
	"T1572":     "Protocol Tunneling",
}

func attckName(id string) string {
	if n, ok := attckDB[id]; ok {
		return n
	}
	return id
}

func attckTag(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	var parts []string
	for _, id := range ids {
		parts = append(parts, id+" ("+attckName(id)+")")
	}
	return strings.Join(parts, ", ")
}
