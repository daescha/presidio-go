package analyzer

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/publicsuffix"
)

type verdict int8

const (
	undecided verdict = iota
	valid
	invalid
)

func verdictOf(ok bool) verdict {
	if ok {
		return valid
	}
	return invalid
}

type checks struct {
	validate   func(r *localRecognizer, text string) verdict
	invalidate func(r *localRecognizer, text string) bool
}

// recognizerChecks ports each predefined recognizer's validate_result and invalidate_result.
var recognizerChecks = map[string]checks{
	"AuAbnRecognizer":      {validate: weighted([]int{10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19}, func(d []int, sum int) bool { return sum%89 == 0 }, true)},
	"AuAcnRecognizer":      {validate: weighted([]int{8, 7, 6, 5, 4, 3, 2, 1}, func(d []int, sum int) bool { return (10-sum%10)%10 == d[len(d)-1] }, false)},
	"AuMedicareRecognizer": {validate: weighted([]int{1, 3, 7, 9, 1, 3, 7, 9}, func(d []int, sum int) bool { return len(d) > 8 && sum%10 == d[8] }, false)},
	"AuTfnRecognizer":      {validate: weighted([]int{1, 4, 3, 7, 5, 8, 6, 9, 10}, func(d []int, sum int) bool { return sum%11 == 0 }, false)},
	"CreditCardRecognizer": {validate: func(r *localRecognizer, text string) verdict { return verdictOf(luhn(r.sanitize(text))) }},
	"CryptoRecognizer":     {validate: func(_ *localRecognizer, text string) verdict { return verdictOf(validCrypto(text)) }},
	"EmailRecognizer":      {validate: func(_ *localRecognizer, text string) verdict { return verdictOf(hasRegisteredDomain(text)) }},
	"EsNieRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		return verdictOf(validNie(strings.ToUpper(r.sanitize(text))))
	}},
	"EsNifRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		return verdictOf(validNif(strings.ToUpper(r.sanitize(text))))
	}},
	"IbanRecognizer":      {validate: validIban},
	"InAadhaarRecognizer": {validate: func(r *localRecognizer, text string) verdict { return verdictOf(validAadhaar(r.sanitize(text))) }},
	"InVehicleRegistrationRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		if validInVehicle(r.sanitize(text)) {
			return valid
		}
		return undecided
	}},
	"IpRecognizer": {invalidate: func(_ *localRecognizer, text string) bool {
		_, errAddr := netip.ParseAddr(text)
		_, errPrefix := netip.ParsePrefix(text)
		return errAddr != nil && errPrefix != nil
	}},
	"MacAddressRecognizer": {invalidate: func(_ *localRecognizer, text string) bool {
		cleaned := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(text))
		if len(cleaned) != 12 || strings.Trim(cleaned, "0123456789ABCDEF") != "" {
			return true
		}
		return cleaned == "FFFFFFFFFFFF" || cleaned == "000000000000"
	}},
	"MedicalLicenseRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := r.sanitize(text)
		d, ok := digits(s[min(2, len(s)):])
		if !ok || len(d) == 0 {
			return invalid
		}
		sum := -d[len(d)-1]
		for i := len(d) - 2; i >= 0; i-- {
			sum += d[i] * (1 + (len(d)-1-i)%2)
		}
		return verdictOf(((sum%10)+10)%10 == 0)
	}},
	"NhsRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		d, ok := digits(r.sanitize(text))
		if !ok {
			return invalid
		}
		sum := 0
		for i := 0; i < len(d) && i < 11; i++ {
			sum += d[i] * (10 - i)
		}
		return verdictOf(sum%11 == 0)
	}},
	"UkVehicleRegistrationRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := []rune(r.sanitize(text))
		if len(s) != 7 || !unicode.IsLetter(s[0]) || !unicode.IsLetter(s[1]) {
			return undecided
		}
		age, err := strconv.Atoi(string(s[2:4]))
		if err != nil || !isDigits(string(s[2:4])) {
			return undecided
		}
		return verdictOf(2 <= age && age <= 29 || 51 <= age && age <= 79)
	}},
	"UsNpiRecognizer": {
		validate: func(r *localRecognizer, text string) verdict {
			d, ok := digits("80840" + r.sanitize(text))
			if !ok {
				return invalid
			}
			sum := 0
			for i, n := range slices.Backward(d) {
				if (len(d)-1-i)%2 == 1 {
					n *= 2
					if n > 9 {
						n -= 9
					}
				}
				sum += n
			}
			return verdictOf(sum%10 == 0)
		},
		invalidate: func(r *localRecognizer, text string) bool {
			s := r.sanitize(text)
			body := s
			if len(s) > 1 {
				body = s[:len(s)-1]
			}
			return body != "" && strings.Trim(body, body[:1]) == ""
		},
	},
	"AbaRoutingRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		d, ok := digits(r.sanitize(text))
		return verdictOf(ok && len(d) >= 9 && weightedSum(d, []int{3, 7, 1, 3, 7, 1, 3, 7, 1})%10 == 0)
	}},
	"CaSinRecognizer": {invalidate: func(_ *localRecognizer, text string) bool {
		return !luhn(strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text))
	}},
	"DeBsnrRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.TrimSpace(text)
		if _, ok := digits(s); !ok || len(s) != 9 || s == "000000000" {
			return invalid
		}
		return undecided
	}},
	"DeHealthInsuranceRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.ToUpper(strings.TrimSpace(text))
		d, ok := digits(s[min(1, len(s)):])
		if len(s) != 10 || s[0] < 'A' || s[0] > 'Z' || !ok {
			return invalid
		}
		effective := append([]int{int(s[0]-'A'+1) / 10, int(s[0]-'A'+1) % 10}, d[:8]...)
		total := 0
		for i, n := range effective {
			n *= 1 + i%2
			total += n/10 + n%10
		}
		return verdictOf(total%10 == d[8])
	}},
	"DeIdCardRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.ToUpper(strings.TrimSpace(text))
		if len(s) == 9 && s[0] == 'T' && isDigits(s[1:]) {
			return undecided
		}
		return verdictOf(validMrz(s, ""))
	}},
	"DeLanrRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.TrimSpace(text)
		d, ok := digits(s)
		return verdictOf(ok && len(d) == 9 && (10-weightedSum(d, []int{4, 9, 4, 9, 4, 9})%10)%10 == d[6])
	}},
	"DePassportRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		return verdictOf(validMrz(strings.ToUpper(strings.TrimSpace(text)), "ABDEIOQSU"))
	}},
	"DeSocialSecurityRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.ToUpper(strings.TrimSpace(text))
		if len(s) != 12 || s[8] < 'A' || s[8] > 'Z' || !isASCIIDigits(s[:8]) || !isASCIIDigits(s[9:]) {
			return invalid
		}
		day, _ := strconv.Atoi(s[2:4])
		month, _ := strconv.Atoi(s[4:6])
		if (day < 1 || day > 31) && (day < 51 || day > 81) || month < 1 || month > 12 {
			return invalid
		}
		letter := int(s[8] - 'A' + 1)
		d, _ := digits(s[:8] + strconv.Itoa(letter/10) + strconv.Itoa(letter%10) + s[9:11])
		total := 0
		for i, w := range []int{2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1} {
			total += d[i]*w/10 + d[i]*w%10
		}
		return verdictOf(total%10 == int(s[11]-'0'))
	}},
	"DeTaxIdRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(text)
		if !ok || len(d) != 11 || d[0] == 0 {
			return invalid
		}
		counts := map[int]int{}
		for _, n := range d[:10] {
			if counts[n]++; counts[n] > 3 {
				return invalid
			}
		}
		return verdictOf(iso7064(d[:10]) == d[10])
	}},
	"DeVatIdRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.Map(func(c rune) rune { return keepIf(c, !unicode.IsSpace(c) && c != '.' && c != '-') }, strings.ToUpper(text))
		d, ok := digits(strings.TrimPrefix(s, "DE"))
		if len([]rune(s)) != 11 || !strings.HasPrefix(s, "DE") || !ok {
			return invalid
		}
		if iso7064(d[:8]) == d[8] {
			return valid
		}
		return undecided
	}},
	"BrCnpjRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text))
		if !ok || len(d) != 14 || slices.Equal(d, slices.Repeat(d[:1], 14)) {
			return invalid
		}
		check := func(n int) int {
			return (11 - weightedSum(d, []int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}[13-n:])%11) % 11 % 10
		}
		return verdictOf(check(12) == d[12] && check(13) == d[13])
	}},
	"BrCpfRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text))
		if !ok || len(d) != 11 || slices.Equal(d, slices.Repeat(d[:1], 11)) {
			return invalid
		}
		check := func(n int) int { return weightedSum(d, []int{11, 10, 9, 8, 7, 6, 5, 4, 3, 2}[10-n:]) * 10 % 11 % 10 }
		if check(9) == d[9] && check(10) == d[10] {
			return undecided
		}
		return invalid
	}},
	"FiPersonalIdentityCodeRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := []rune(text)
		if len(s) != 11 {
			return invalid
		}
		century := map[rune]int{'+': 1800, '-': 1900, 'Y': 1900, 'X': 1900, 'W': 1900, 'V': 1900, 'U': 1900}[s[6]]
		number, err := strconv.Atoi(string(s[:6]) + string(s[7:10]))
		if !validDate(cmp.Or(century, 2000)+atoi(s[4:6]), atoi(s[2:4]), atoi(s[0:2])) || err != nil {
			return invalid
		}
		return verdictOf(string("0123456789ABCDEFHJKLMNPRSTUVWXY"[number%31]) == strings.ToUpper(string(s[10])))
	}},
	"InGstinRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := strings.ToUpper(text)
		if m := gstinRegex.FindStringSubmatch(s); m != nil {
			s = m[1]
		} else {
			s = r.sanitize(s)
		}
		return verdictOf(validGstin(s))
	}},
	"ItFiscalCodeRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.ToUpper(text)
		sum := 0
		for i := range len(s) - 1 {
			k := strings.IndexByte(alnumUpper, s[i])
			if k < 0 {
				return invalid
			}
			if k >= 10 {
				k -= 10
			}
			if i%2 == 0 {
				k = []int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23}[k]
			}
			sum += k
		}
		if len(s) > 0 && 'A'+byte(sum%26) == s[len(s)-1] {
			return valid
		}
		return undecided
	}},
	"ItVatCodeRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := r.sanitize(text)
		d, ok := digits(s)
		if !ok || len(d) < 11 || s == "00000000000" {
			return invalid
		}
		return verdictOf(luhn(s[:11]))
	}},
	"KrBrnRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		d, ok := digits(r.sanitize(text))
		if !ok || len(d) != 10 {
			return invalid
		}
		last := d[8] * 5
		return verdictOf((10-(weightedSum(d, []int{1, 3, 7, 1, 3, 7, 1, 3})+last/10+last)%10)%10 == d[9])
	}},
	"KrDriverLicenseRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := r.sanitize(text)
		_, ok := digits(s)
		return verdictOf(ok && len(s) == 12 && slices.Contains(krRegionCodes, s[:2]))
	}},
	"KrRrnRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		d, ok := digits(r.sanitize(text))
		if !ok || len(d) != 13 {
			return invalid
		}
		if d[7]*10+d[8] <= 95 && (11-weightedSum(d, []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5})%11)%10 == d[12] {
			return valid
		}
		return undecided
	}},
	"NgNinRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(text)
		return verdictOf(ok && len(d) == 11 && verhoeff(d))
	}},
	"RuInnRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, _ := digits(text)
		w := []int{3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8}
		check := func(n int) bool { return weightedSum(d, w[11-n:])%11%10 == d[n] }
		if len(d) == 10 && check(9) || len(d) == 12 && check(10) && check(11) {
			return undecided
		}
		return invalid
	}},
	"RuSnilsRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text))
		low := ok && len(d) == 11 && slices.Compare(d[:9], []int{0, 0, 1, 0, 0, 1, 9, 9, 8}) <= 0
		if low || ok && len(d) == 11 && weightedSum(d, []int{9, 8, 7, 6, 5, 4, 3, 2, 1})%101%100 == d[9]*10+d[10] {
			return undecided
		}
		return invalid
	}},
	"AeEmiratesIdRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		return verdictOf(luhn(strings.ReplaceAll(text, "-", "")))
	}},
	"SaNationalIdRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		if luhn(text) {
			return undecided
		}
		return invalid
	}},
	"NlBsnRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text))
		if ok && len(d) == 9 && slices.ContainsFunc(d, func(x int) bool { return x != 0 }) &&
			(weightedSum(d, []int{9, 8, 7, 6, 5, 4, 3, 2})-d[8])%11 == 0 {
			return undecided
		}
		return invalid
	}},
	"PhTinRecognizer": {invalidate: func(r *localRecognizer, text string) bool {
		d, ok := digits(r.sanitize(text))
		return !ok || len(d) != 9 && len(d) != 12 || weightedSum(d, []int{9, 8, 7, 6, 5, 4, 3, 2})%11 != d[8]
	}},
	"PlPeselRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		d, ok := digits(text)
		return verdictOf(ok && len(d) == 11 && (10-weightedSum(d, []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3})%10)%10 == d[10])
	}},
	"SeOrganisationsnummerRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text)
		return verdictOf(len(s) == 10 && s[2] >= '2' && luhn(s))
	}},
	"SePersonnummerRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c)) }, text)
		s = s[max(0, len(s)-10):]
		if len(s) != 10 {
			return invalid
		}
		month, day := atoi([]rune(s[2:4])), atoi([]rune(s[4:6]))
		if day >= 61 {
			day -= 60
		}
		return verdictOf(1 <= month && month <= 12 && 1 <= day && day <= 31 && luhn(s))
	}},
	"FrNirRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.Map(func(c rune) rune { return keepIf(c, unicode.IsDigit(c) || c == 'A' || c == 'B') }, strings.ToUpper(text))
		if len(s) != 15 {
			return invalid
		}
		body := strings.NewReplacer("2A", "19", "2B", "18").Replace(s[:13])
		n, err := strconv.ParseInt(body, 10, 64)
		key, errKey := strconv.Atoi(s[13:])
		return verdictOf(err == nil && errKey == nil && int(97-n%97) == key)
	}},
	"SgUenRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		return verdictOf(validUen(strings.ToUpper(text)))
	}},
	"ThTninRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		d, ok := digits(r.sanitize(text))
		if !ok || len(d) != 13 {
			return invalid
		}
		x := weightedSum(d, []int{13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2}) % 11
		if x <= 1 {
			return verdictOf(1-x == d[12])
		}
		return verdictOf(11-x == d[12])
	}},
	"TrLicensePlateRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := []rune(r.sanitize(text))
		if len(s) < 3 || !isDigits(string(s[:2])) {
			return undecided
		}
		code := atoi(s[:2])
		return verdictOf(1 <= code && code <= 81)
	}},
	"TrNationalIdRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		d, ok := digits(r.sanitize(text))
		if !ok || len(d) != 11 || d[0] == 0 {
			return invalid
		}
		odd, even := d[0]+d[2]+d[4]+d[6]+d[8], d[1]+d[3]+d[5]+d[7]
		return verdictOf(((odd*7-even)%10+10)%10 == d[9] && weightedSum(d, []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1})%10 == d[10])
	}},
	"UkDrivingLicenceRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		s := strings.ToUpper(text)
		surname := s[:min(5, len(s))]
		if surname == "99999" || !ukSurname.MatchString(surname) {
			return invalid
		}
		return undecided
	}},
	"ZaIdNumberRecognizer": {validate: func(_ *localRecognizer, text string) verdict { return verdictOf(validZaID(text)) }},
	"ZaTrafficRegisterNumberRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		return verdictOf(len(text) == 13 && isDigits(text) && !validZaID(text))
	}},
	"ZaCompanyRegistrationRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		year := func(y string) bool {
			n := atoi([]rune(y))
			return len(y) == 4 && n >= 1800 && n <= time.Now().Year()
		}
		parts := strings.Split(strings.ToUpper(text), "/")
		switch {
		case len(parts) == 3 && isDigits(parts[0]):
			return verdictOf(year(parts[0]) && len(parts[1]) == 6 && isDigits(parts[1]) && len(parts[2]) == 2 && isDigits(parts[2]))
		case len(parts) == 2 && len(parts[1]) == 6 && isDigits(parts[1]):
			for _, prefix := range []string{"CK", "NR", "B", "K", "M", "N", "T", "W"} {
				if y, ok := strings.CutPrefix(parts[0], prefix); ok && len(y) == 4 && isDigits(y) {
					return verdictOf(year(y))
				}
			}
		}
		return invalid
	}},
	"ZaDriverLicenseRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		up := strings.ToUpper(text)
		return verdictOf(len(up) >= 10 && len(up) <= 14 && zaDriverLicense.MatchString(up) && strings.ContainsFunc(up, unicode.IsUpper))
	}},
	"ZaIncomeTaxNumberRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		return verdictOf(len(text) == 10 && isDigits(text) && strings.ContainsRune("01239", rune(text[0])))
	}},
	"ZaLicensePlateRecognizer": {validate: func(r *localRecognizer, text string) verdict {
		s := strings.ToUpper(r.sanitize(text))
		return verdictOf(len(s) >= 5 && slices.Contains([]string{"GP", "ZN", "WP", "EC", "NC", "FS", "LP", "MP", "NW"}, s[len(s)-2:]) &&
			strings.ContainsFunc(s[:len(s)-2], unicode.IsLetter))
	}},
	"ZaPassportRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		up := strings.ToUpper(text)
		return verdictOf(len(up) == 9 && strings.ContainsRune("ADMT", rune(up[0])) && isDigits(up[1:]))
	}},
	"ZaVatNumberRecognizer": {validate: func(_ *localRecognizer, text string) verdict {
		return verdictOf(len(text) == 10 && isDigits(text) && text[0] == '4')
	}},
	"UuidRecognizer": {invalidate: func(_ *localRecognizer, text string) bool {
		low := strings.ToLower(text)
		g := strings.Split(low, "-")
		return low == "00000000-0000-0000-0000-000000000000" || len(g) != 5 || slices.Contains(g, "") ||
			!strings.ContainsRune("12345678", rune(g[2][0])) || !strings.ContainsRune("89ab", rune(g[3][0]))
	}},
	"UsSsnRecognizer": {invalidate: func(_ *localRecognizer, text string) bool {
		delimiters := map[rune]bool{}
		var only strings.Builder
		for _, c := range text {
			if c == '.' || c == '-' || c == ' ' {
				delimiters[c] = true
			}
			if unicode.IsDigit(c) {
				only.WriteRune(c)
			}
		}
		d := only.String()
		if len(delimiters) > 1 || d == "" || strings.Trim(d, d[:1]) == "" {
			return true
		}
		if len(d) >= 5 && d[3:5] == "00" || len(d) >= 5 && d[5:] == "0000" {
			return true
		}
		return strings.HasPrefix(d, "000") || strings.HasPrefix(d, "666") || d == "123456789" || d == "987654320" || d == "078051120"
	}},
}

func (r *localRecognizer) sanitize(text string) string {
	for _, p := range r.replacementPairs {
		text = strings.ReplaceAll(text, p[0], p[1])
	}
	return text
}

func validZaID(text string) bool {
	d, ok := digits(text)
	if !ok || len(d) != 13 || d[10] > 2 || d[11] < 8 {
		return false
	}
	today := time.Now()
	year := d[0]*10 + d[1]
	year += 2000 - 100*boolInt(year > today.Year()%100)
	born := time.Date(year, time.Month(d[2]*10+d[3]), d[4]*10+d[5], 0, 0, 0, 0, time.Local)
	return validDate(year, d[2]*10+d[3], d[4]*10+d[5]) && !born.After(today) && luhn(text)
}

func isDigits(s string) bool {
	return s != "" && strings.IndexFunc(s, func(c rune) bool { return !unicode.IsDigit(c) }) < 0
}

func digits(s string) ([]int, bool) {
	out := make([]int, 0, len(s))
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
		out = append(out, int(c-'0'))
	}
	return out, true
}

// weighted is the shared shape of the Australian checksums: a weighted digit sum over the leading digits.
func weighted(weights []int, ok func(d []int, sum int) bool, abn bool) func(*localRecognizer, string) verdict {
	return func(r *localRecognizer, text string) verdict {
		d, good := digits(strings.Map(func(c rune) rune {
			if unicode.IsSpace(c) {
				return -1
			}
			return c
		}, r.sanitize(text)))
		if !good || len(d) < len(weights) {
			return invalid
		}
		if abn {
			d[0]--
		}
		sum := 0
		for i, w := range weights {
			sum += d[i] * w
		}
		return verdictOf(ok(d, sum))
	}
}

func luhn(s string) bool {
	d, ok := digits(s)
	if !ok {
		return false
	}
	sum := 0
	for i, n := range slices.Backward(d) {
		if (len(d)-1-i)%2 == 1 {
			n *= 2
			n = n/10 + n%10
		}
		sum += n
	}
	return sum%10 == 0
}

const base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func validCrypto(text string) bool {
	switch {
	case strings.HasPrefix(text, "1") || strings.HasPrefix(text, "3"):
		stripped := strings.TrimLeft(text, "1")
		n := new(big.Int)
		for _, c := range []byte(stripped) {
			i := strings.IndexByte(base58, c)
			if i < 0 {
				return false
			}
			n.Mul(n, big.NewInt(58)).Add(n, big.NewInt(int64(i)))
		}
		b := append(make([]byte, len(text)-len(stripped)), n.Bytes()...)
		if len(b) < 4 {
			return false
		}
		first := sha256.Sum256(b[:len(b)-4])
		second := sha256.Sum256(first[:])
		return bytes.Equal(b[len(b)-4:], second[:4])
	case strings.HasPrefix(text, "bc1"):
		return validBech32(text)
	}
	return false
}

func validBech32(s string) bool {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return false
	}
	for _, c := range s {
		if c < 33 || c > 126 {
			return false
		}
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) || len(s) > 90 {
		return false
	}
	values := make([]int, 0, 2*pos+1+len(s)-pos-1)
	for _, c := range s[:pos] {
		values = append(values, int(c)>>5)
	}
	values = append(values, 0)
	for _, c := range s[:pos] {
		values = append(values, int(c)&31)
	}
	for _, c := range s[pos+1:] {
		i := strings.IndexRune(bech32Charset, c)
		if i < 0 {
			return false
		}
		values = append(values, i)
	}
	generator := [5]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := range 5 {
			if top>>i&1 == 1 {
				chk ^= generator[i]
			}
		}
	}
	return chk == 1 || chk == 0x2bc830a3
}

// hasRegisteredDomain mirrors tldextract's fqdn check: a label in front of an ICANN public suffix.
func hasRegisteredDomain(text string) bool {
	host := text[strings.LastIndexByte(text, '@')+1:]
	if i := strings.IndexAny(host, "/?#:"); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for j := range len(host) {
		if j > 0 && host[j-1] != '.' {
			continue
		}
		if suffix, icann := publicsuffix.PublicSuffix(host[j:]); icann && suffix == host[j:] {
			return j > 1
		}
	}
	return false
}

const nieLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

func validNie(s string) bool {
	if len(s) < 8 || len(s) > 9 || !isDigits(s[1:len(s)-1]) || !strings.ContainsAny(s[:1], "XYZ") {
		return false
	}
	n, err := strconv.Atoi(strconv.Itoa(strings.Index("XYZ", s[:1])) + s[1:len(s)-1])
	return err == nil && s[len(s)-1] == nieLetters[n%23]
}

func validNif(s string) bool {
	if s == "" {
		return false
	}
	n, err := strconv.Atoi(strings.Map(func(c rune) rune {
		if unicode.IsDigit(c) {
			return c
		}
		return -1
	}, s))
	return err == nil && s[len(s)-1] == nieLetters[n%23]
}

func validIban(r *localRecognizer, text string) verdict {
	s := r.sanitize(text)
	if len(s) < 4 {
		return invalid
	}
	moved := strings.ToUpper(s[4:] + s[:2] + "00")
	var num strings.Builder
	for _, c := range moved {
		switch {
		case c >= '0' && c <= '9':
			num.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			num.WriteString(strconv.Itoa(int(c-'A') + 10))
		default:
			return invalid
		}
	}
	n, ok := new(big.Int).SetString(num.String(), 10)
	if !ok {
		return invalid
	}
	check := 98 - int(new(big.Int).Mod(n, big.NewInt(97)).Int64())
	if strconv.Itoa(check + 100)[1:] != s[2:4] {
		return invalid
	}
	switch {
	case ibanFormat(s):
		return valid
	case ibanFormat(strings.ToUpper(s)):
		return undecided
	}
	return invalid
}

func validAadhaar(s string) bool {
	if len(s) != 12 || !isDigits(s) || s[0] < '2' || s == reverse(s) {
		return false
	}
	d := [10][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1}, {6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}}
	p := [8][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1}, {2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}}
	c := 0
	for i, ch := range reverse(s) {
		c = d[c][p[i%8][ch-'0']]
	}
	return c == 0
}

func reverse(s string) string {
	r := []rune(s)
	slices.Reverse(r)
	return string(r)
}

func validInVehicle(s string) bool {
	if len(s) < 8 {
		return false
	}
	t := &predefined.Tables
	prefix := strings.ToUpper(s[:2])
	if !slices.Contains(t.InVehicleTwoFactorPrefix, prefix) {
		return false
	}
	ok := false
	if unicode.IsDigit(rune(s[2])) {
		dist := s[2:3]
		if unicode.IsDigit(rune(s[3])) {
			dist = s[2:4]
		}
		tail := s[len(s)-4:]
		if n, err := strconv.Atoi(tail); err == nil && isDigits(tail) && 0 < n && n <= 9999 {
			districts := t.InVehicleDistricts[prefix]
			if trimmed, err := strconv.Atoi(dist); err == nil && (slices.Contains(districts, dist) || slices.Contains(districts, strconv.Itoa(trimmed))) {
				ok = true
			}
		}
	}
	for _, code := range t.InVehicleDiplomaticCodes {
		before, _, found := strings.Cut(s, code)
		if !found || !isDigits(before) {
			continue
		}
		n, _ := strconv.Atoi(before)
		if 1 <= n && n <= 80 || slices.Contains(t.InVehicleForeignMissionCodes, n) {
			ok = true
		}
	}
	return ok
}

const alnumUpper = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

var (
	gstinRegex      = regexp.MustCompile(`\b((?:0[1-9]|[1-3][0-7])[A-Za-z]{5}[0-9]{4}[A-Za-z]{1}[0-9A-Za-z]{1}Z[0-9A-Za-z]{1})\b`)
	ukSurname       = regexp.MustCompile(`^[A-Z]+9*$`)
	zaDriverLicense = regexp.MustCompile(`^\d{6,10}[A-Z0-9]{2,5}$`)
	krRegionCodes   = []string{"11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "28"}
	uenEntityType   = []string{"CC", "CD", "CH", "CL", "CM", "CP", "CS", "CX", "DP", "FB", "FC", "FM", "FN", "GA", "GB", "GS", "HC", "HS", "LL", "LP", "MB", "MC", "MD", "MH", "MM", "MQ", "NB", "NR", "PA", "PB", "PF", "RF", "RP", "SM", "SS", "TC", "TU", "VH", "XL"}
)

func weightedSum(d, weights []int) int {
	sum := 0
	for i, w := range weights {
		sum += d[i] * w
	}
	return sum
}

func keepIf(c rune, keep bool) rune {
	if keep {
		return c
	}
	return -1
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isASCIIDigits(s string) bool {
	_, ok := digits(s)
	return ok && s != ""
}

// atoi parses ASCII digits and returns -1 for anything else.
func atoi(s []rune) int {
	d, ok := digits(string(s))
	if !ok || len(d) == 0 {
		return -1
	}
	n := 0
	for _, x := range d {
		n = n*10 + x
	}
	return n
}

func validDate(year, month, day int) bool {
	t := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return year >= 1 && t.Year() == year && int(t.Month()) == month && t.Day() == day
}

// validMrz is the ICAO 9303 7-3-1 check over a 9-character document number.
func validMrz(s, forbidden string) bool {
	if len(s) != 9 || s[8] < '0' || s[8] > '9' || strings.ContainsAny(s[:8], forbidden) {
		return false
	}
	total := 0
	for i := range 8 {
		v := strings.IndexByte(alnumUpper, s[i])
		if v < 0 {
			return false
		}
		total += v * []int{7, 3, 1}[i%3]
	}
	return total%10 == int(s[8]-'0')
}

// iso7064 returns the ISO 7064 MOD 11,10 check digit.
func iso7064(d []int) int {
	product := 10
	for _, n := range d {
		total := (n + product) % 10
		if total == 0 {
			total = 10
		}
		product = total * 2 % 11
	}
	return (11 - product) % 10
}

func verhoeff(d []int) bool {
	mul := [10][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1}, {6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}}
	perm := [8][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1}, {2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}}
	c := 0
	for i, n := range slices.Backward(d) {
		c = mul[c][perm[(len(d)-1-i)%8][n]]
	}
	return c == 0
}

func validGstin(s string) bool {
	if len(s) != 15 {
		return false
	}
	state := atoi([]rune(s[:2]))
	letters := 0
	for _, c := range s[2:7] {
		letters += boolInt(unicode.IsLetter(c))
	}
	alnum := func(c byte) bool { return strings.IndexByte(alnumUpper, c) >= 0 || 'a' <= c && c <= 'z' }
	return 1 <= state && state <= 37 && letters >= 3 && isASCIIDigits(s[7:11]) && unicode.IsLetter(rune(s[11])) &&
		alnum(s[12]) && s[13] == 'Z' && alnum(s[14])
}

func validUen(s string) bool {
	check := func(body string, weights []int, alphabet string, shift int) bool {
		sum := 0
		for i, w := range weights {
			v := strings.IndexByte(alphabet, body[i])
			if alphabet != uenAlphabetC {
				v = atoi([]rune(body[i : i+1]))
			}
			if v < 0 {
				return false
			}
			sum += v * w
		}
		return alphabet[((sum-shift)%11+11)%11] == body[len(body)-1]
	}
	switch {
	case len(s) == 9:
		return check(s, []int{10, 4, 9, 3, 8, 2, 7, 1}, "XMKECAWLJDB", 0)
	case len(s) == 10 && unicode.IsLetter(rune(s[0])):
		return strings.ContainsRune("TSR", rune(s[0])) && slices.Contains(uenEntityType, s[3:5]) &&
			check(s, []int{4, 3, 5, 3, 10, 2, 2, 5, 7}, uenAlphabetC, 5)
	case len(s) == 10:
		year := atoi([]rune(s[:4]))
		return year >= 0 && year <= time.Now().Year() && check(s, []int{10, 8, 6, 4, 9, 7, 5, 3, 1}, "ZKCMDNERGWH", 0)
	}
	return false
}

const uenAlphabetC = "ABCDEFGHJKLMNPQRSTUVWX0123456789"
