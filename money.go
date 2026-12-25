package paygate

import (
	"strings"

	"github.com/shopspring/decimal"
)

// currencyExponents lists the ISO 4217 currencies whose minor unit is not
// 1/100. Everything else has two decimal places.
var currencyExponents = map[string]int32{
	"BIF": 0, "CLP": 0, "DJF": 0, "GNF": 0, "ISK": 0, "JPY": 0, "KMF": 0,
	"KRW": 0, "PYG": 0, "RWF": 0, "UGX": 0, "UYI": 0, "VND": 0, "VUV": 0,
	"XAF": 0, "XOF": 0, "XPF": 0,
	"BHD": 3, "IQD": 3, "JOD": 3, "KWD": 3, "LYD": 3, "OMR": 3, "TND": 3,
}

// CurrencyExponent returns the number of decimal places ISO 4217 assigns to
// a currency: 0 for JPY, 2 for USD, 3 for KWD. Unknown codes return 2.
func CurrencyExponent(currency string) int32 {
	if e, ok := currencyExponents[strings.ToUpper(strings.TrimSpace(currency))]; ok {
		return e
	}
	return 2
}

// MinorUnits converts an amount to the currency's smallest unit, rounding
// half away from zero: 12.34 USD is 1234, 1000 JPY is 1000, 1.234 KWD is 1234.
//
// Providers do not all follow ISO 4217. Custom drivers should check their
// provider's documentation before relying on this.
func MinorUnits(amount decimal.Decimal, currency string) int64 {
	return amount.Shift(CurrencyExponent(currency)).Round(0).IntPart()
}

// FormatAmount renders an amount with exactly the number of decimals the
// currency uses: "12.30" USD, "1000" JPY, "1.234" KWD.
func FormatAmount(amount decimal.Decimal, currency string) string {
	return amount.StringFixed(CurrencyExponent(currency))
}
