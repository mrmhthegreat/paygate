package gateways

import "github.com/mrmhthegreat/paygate"

// The settings each adapter reads, in one place. A test checks that every
// adapter declares some. Webhook secrets are not marked Required, because
// CreateCheckout works without them, but HandleWebhook does not.

const sandboxMode = "Mode: sandbox (default) or live"

// Fields implements paygate.FieldProvider.
func (g *AamarpayGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "store_id", Label: "Store ID", Required: true},
		{Name: "signature_key", Label: "Signature key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *AuthorizenetGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_login_id", Label: "API login ID", Required: true},
		{Name: "transaction_key", Label: "Transaction key", Secret: true, Required: true},
		{Name: "signature_key", Label: "Signature key (webhooks)", Secret: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *BenefitGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "profile_id", Label: "Checkout.com processing channel ID", Required: true},
		{Name: "server_key", Label: "Checkout.com secret key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *CashfreeGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "app_id", Label: "App ID", Required: true},
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *CinetpayGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "site_id", Label: "Site ID", Required: true},
		{Name: "api_key", Label: "API key", Secret: true, Required: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *CoinbaseGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_key", Label: "CDP API key name", Required: true},
		{Name: "api_secret", Label: "CDP private key (PEM or base64)", Secret: true, Required: true},
		{Name: "webhook_secret", Label: "Webhook secret", Secret: true},
		{Name: "mode", Label: "Mode: live (default) or sandbox"},
		{Name: "network", Label: "Network (default base)"},
	}
}

// Fields implements paygate.FieldProvider.
func (g *CoingateGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_key", Label: "API token", Secret: true, Required: true},
		{Name: "receive_currency", Label: "Settlement currency (default: keep the crypto)"},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *EasebuzzGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "key", Label: "Merchant key", Required: true},
		{Name: "salt", Label: "Merchant salt", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *FedapayGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *FlutterwaveGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
		{Name: "webhook_hash", Label: "Webhook secret hash", Secret: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *IyzipayGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_key", Label: "API key", Required: true},
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *KhaltiGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
		{Name: "mode", Label: "Mode: live (default) or sandbox"},
	}
}

// Fields implements paygate.FieldProvider.
func (g *MercadoGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "access_token", Label: "Access token", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *MidtransGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "server_key", Label: "Server key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *MollieGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_key", Label: "API key", Secret: true, Required: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *OzowGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "site_code", Label: "Site code", Required: true},
		{Name: "private_key", Label: "Private key", Secret: true, Required: true},
		{Name: "api_key", Label: "API key", Secret: true, Required: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PaiementproGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "merchant_id", Label: "Merchant ID", Required: true},
		{Name: "callback_secret", Label: "Callback secret (any long random string)", Secret: true, Required: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PayfastGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "merchant_id", Label: "Merchant ID", Required: true},
		{Name: "merchant_key", Label: "Merchant key", Secret: true, Required: true},
		{Name: "passphrase", Label: "Passphrase", Secret: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PayhereGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "merchant_id", Label: "Merchant ID", Required: true},
		{Name: "merchant_secret", Label: "Merchant secret", Secret: true, Required: true},
		{Name: "app_id", Label: "App ID (extra confirmation)"},
		{Name: "app_secret", Label: "App secret (extra confirmation)", Secret: true},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PaypalGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "client_id", Label: "Client ID", Required: true},
		{Name: "client_secret", Label: "Client secret", Secret: true, Required: true},
		{Name: "webhook_id", Label: "Webhook ID"},
		{Name: "mode", Label: "Mode: live (default) or sandbox"},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PaystackGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PaytabGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "profile_id", Label: "Profile ID", Required: true},
		{Name: "server_key", Label: "Server key", Secret: true, Required: true},
		{Name: "region", Label: "Region: ARE, SAU, OMN, JOR, EGY or GLOBAL (default)"},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PaytmGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "merchant_id", Label: "Merchant ID", Required: true},
		{Name: "merchant_key", Label: "Merchant key", Secret: true, Required: true},
		{Name: "website", Label: "Website name (default by mode)"},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *PaytrGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "merchant_id", Label: "Merchant ID", Required: true},
		{Name: "merchant_key", Label: "Merchant key", Secret: true, Required: true},
		{Name: "merchant_salt", Label: "Merchant salt", Secret: true, Required: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *RazorpayGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "key_id", Label: "Key ID", Required: true},
		{Name: "key_secret", Label: "Key secret", Secret: true, Required: true},
		{Name: "webhook_secret", Label: "Webhook secret", Secret: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *StripeGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
		{Name: "webhook_secret", Label: "Webhook signing secret", Secret: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *TapGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *ToyyibpayGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "user_secret", Label: "User secret key", Secret: true, Required: true},
		{Name: "category_code", Label: "Category code", Required: true},
		{Name: "payment_channel", Label: "Payment channel: 0 FPX, 1 card, 2 both (default)"},
		{Name: "charge_to_customer", Label: "Fee setting billChargeToCustomer (default 1)"},
		{Name: "mode", Label: sandboxMode},
	}
}

// Fields implements paygate.FieldProvider.
func (g *VivaWalletGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "client_id", Label: "Client ID", Required: true},
		{Name: "client_secret", Label: "Client secret", Secret: true, Required: true},
		{Name: "source_code", Label: "Payment source code"},
		{Name: "webhook_key", Label: "Webhook verification key"},
		{Name: "mode", Label: "Mode: live (default) or demo"},
	}
}

// Fields implements paygate.FieldProvider.
func (g *XenditGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_key", Label: "Secret API key", Secret: true, Required: true},
		{Name: "webhook_token", Label: "Webhook verification token", Secret: true},
	}
}

// Fields implements paygate.FieldProvider.
func (g *YookassaGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "shop_id", Label: "Shop ID", Required: true},
		{Name: "secret_key", Label: "Secret key", Secret: true, Required: true},
	}
}
