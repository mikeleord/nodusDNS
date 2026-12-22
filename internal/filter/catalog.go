package filter

import "nodusdns/internal/store"

const hz = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"

// AntiBypassURL: list turned on by the "Anti-bypass protection" switch.
const AntiBypassURL = hz + "doh-vpn-proxy-bypass-onlydomains.txt"

// "Canary" domains: answering NXDOMAIN tells the system not to bypass the DNS.
//
//	use-application-dns.net  -> Firefox does not turn on its encrypted DNS
//	mask*.icloud.com         -> iPhone/Mac turn off iCloud Private Relay
var Canaries = []string{"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}

// Catalog: ready-made lists to turn on with a click. Default = on at the
// first installation.
var Catalog = []store.CatalogEntry{
	{Name: "HaGeZi Light", URL: hz + "light-onlydomains.txt", Descr: "Ads and trackers, minimal. Almost no broken sites."},
	{Name: "HaGeZi Normal", URL: hz + "multi-onlydomains.txt", Descr: "Ads, trackers, malware. Balanced."},
	{Name: "HaGeZi Pro", URL: hz + "pro-onlydomains.txt", Descr: "Recommended: more complete, rare problems.", Default: true},
	{Name: "HaGeZi Pro++", URL: hz + "pro.plus-onlydomains.txt", Descr: "Aggressive: some sites may not work."},
	{Name: "HaGeZi Ultimate", URL: hz + "ultimate-onlydomains.txt", Descr: "Very aggressive, for experts only."},
	{Name: "HaGeZi TIF", URL: hz + "tif-onlydomains.txt", Descr: "Security: malware, phishing, scams.", Default: true},
	{Name: "HaGeZi Gambling", URL: hz + "gambling-onlydomains.txt", Descr: "Betting and gambling sites."},
	{Name: "HaGeZi NSFW", URL: hz + "nsfw-onlydomains.txt", Descr: "Adult content."},
	{Name: "OISD Small", URL: "https://small.oisd.nl/domainswild2", Descr: "Ads and trackers, light."},
	{Name: "OISD Big", URL: "https://big.oisd.nl/domainswild2", Descr: "Alternative to HaGeZi Pro: do not use them together."},
	{Name: "HaGeZi Anti-bypass", URL: AntiBypassURL, Descr: "Encrypted DNS (DoH/DoT), VPNs, Tor and proxies used to get around the filter."},
	{Name: "OISD NSFW", URL: "https://nsfw.oisd.nl/domainswild2", Descr: "Adult content (alternative to HaGeZi NSFW)."},
}
