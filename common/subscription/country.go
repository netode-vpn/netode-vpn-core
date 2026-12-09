package subscription

import (
	"strings"
)

type countryMeta struct {
	cc   string
	name string
}

var countryByCC = map[string]string{
	"NL": "Netherlands",
	"DE": "Germany",
	"FR": "France",
	"GB": "United Kingdom",
	"UK": "United Kingdom",
	"US": "United States",
	"FI": "Finland",
	"SE": "Sweden",
	"NO": "Norway",
	"CH": "Switzerland",
	"AT": "Austria",
	"PL": "Poland",
	"CZ": "Czechia",
	"BG": "Bulgaria",
	"RO": "Romania",
	"EE": "Estonia",
	"LV": "Latvia",
	"LT": "Lithuania",
	"ES": "Spain",
	"IT": "Italy",
	"PT": "Portugal",
	"IE": "Ireland",
	"TR": "Turkey",
	"AE": "UAE",
	"IL": "Israel",
	"KZ": "Kazakhstan",
	"AM": "Armenia",
	"GE": "Georgia",
	"SG": "Singapore",
	"JP": "Japan",
	"KR": "South Korea",
	"HK": "Hong Kong",
	"TW": "Taiwan",
	"CA": "Canada",
	"BR": "Brazil",
	"AU": "Australia",
	"IN": "India",
	"MX": "Mexico",
	"RU": "Russia",
	"UA": "Ukraine",
	"MD": "Moldova",
}

var countryKeywords = []struct {
	keyword string
	cc      string
}{
	{"netherlands", "NL"}, {"amsterdam", "NL"}, {"нидерланд", "NL"}, {"голланди", "NL"},
	{"germany", "DE"}, {"frankfurt", "DE"}, {"berlin", "DE"}, {"германи", "DE"},
	{"france", "FR"}, {"paris", "FR"}, {"франци", "FR"},
	{"united kingdom", "GB"}, {"london", "GB"}, {"britain", "GB"}, {"великобритан", "GB"}, {"англия", "GB"},
	{"united states", "US"}, {"usa", "US"}, {"new york", "US"}, {"los angeles", "US"}, {"сша", "US"},
	{"finland", "FI"}, {"helsinki", "FI"}, {"финлянди", "FI"},
	{"sweden", "SE"}, {"stockholm", "SE"}, {"швеци", "SE"},
	{"norway", "NO"}, {"oslo", "NO"}, {"норвеги", "NO"},
	{"switzerland", "CH"}, {"zurich", "CH"}, {"швейцари", "CH"},
	{"austria", "AT"}, {"vienna", "AT"}, {"австри", "AT"},
	{"poland", "PL"}, {"warsaw", "PL"}, {"польш", "PL"},
	{"czech", "CZ"}, {"prague", "CZ"}, {"чехи", "CZ"},
	{"bulgaria", "BG"}, {"sofia", "BG"}, {"болгари", "BG"},
	{"romania", "RO"}, {"bucharest", "RO"}, {"румыни", "RO"},
	{"estonia", "EE"}, {"tallinn", "EE"}, {"эстони", "EE"},
	{"latvia", "LV"}, {"riga", "LV"}, {"латви", "LV"},
	{"lithuania", "LT"}, {"vilnius", "LT"}, {"литв", "LT"},
	{"spain", "ES"}, {"madrid", "ES"}, {"испани", "ES"},
	{"italy", "IT"}, {"milan", "IT"}, {"итали", "IT"},
	{"turkey", "TR"}, {"istanbul", "TR"}, {"турци", "TR"},
	{"dubai", "AE"}, {"uae", "AE"}, {"оаэ", "AE"},
	{"israel", "IL"}, {"израил", "IL"},
	{"kazakhstan", "KZ"}, {"казахстан", "KZ"},
	{"armenia", "AM"}, {"армени", "AM"},
	{"georgia", "GE"}, {"грузи", "GE"},
	{"singapore", "SG"}, {"сингапур", "SG"},
	{"japan", "JP"}, {"tokyo", "JP"}, {"япони", "JP"},
	{"korea", "KR"}, {"seoul", "KR"}, {"коре", "KR"},
	{"hong kong", "HK"}, {"гонконг", "HK"},
	{"taiwan", "TW"}, {"тайван", "TW"},
	{"canada", "CA"}, {"toronto", "CA"}, {"канад", "CA"},
	{"brazil", "BR"}, {"бразили", "BR"},
	{"australia", "AU"}, {"sydney", "AU"}, {"австрали", "AU"},
	{"india", "IN"}, {"инди", "IN"},
	{"mexico", "MX"}, {"мексик", "MX"},
	{"moldova", "MD"}, {"молдов", "MD"},
}

// inferCountryFromTag safely infers ISO-3166-1 alpha-2 country code and English name
// from Regional Indicator flag emojis (e.g. 🇳🇱) or known country/city tokens in a server tag.
// Returns ("", "") if none is confidently detected.
func inferCountryFromTag(tag string) (cc, name string) {
	runes := []rune(tag)
	for i := 0; i+1 < len(runes); i++ {
		r1, r2 := runes[i], runes[i+1]
		if r1 >= 0x1F1E6 && r1 <= 0x1F1FF && r2 >= 0x1F1E6 && r2 <= 0x1F1FF {
			code := string([]rune{'A' + (r1 - 0x1F1E6), 'A' + (r2 - 0x1F1E6)})
			if code == "UK" {
				code = "GB"
			}
			if n, ok := countryByCC[code]; ok {
				return code, n
			}
			return code, code
		}
	}
	lower := strings.ToLower(tag)
	for _, entry := range countryKeywords {
		if strings.Contains(lower, entry.keyword) {
			return entry.cc, countryByCC[entry.cc]
		}
	}
	// Check standalone uppercase/bracketed 2-letter tokens like "[NL]", "DE-1", "FR 02".
	tokens := strings.FieldsFunc(strings.ToUpper(tag), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z')
	})
	for _, tok := range tokens {
		if len(tok) == 2 {
			if tok == "UK" {
				tok = "GB"
			}
			if n, ok := countryByCC[tok]; ok {
				return tok, n
			}
		}
	}
	return "", ""
}
