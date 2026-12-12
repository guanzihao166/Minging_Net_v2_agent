package wire

type WebsiteRule struct {
	Domain     string `json:"domain"`
	Subdomains bool   `json:"include_subdomains"`
	Action     string `json:"action"`
}

type WebsitePolicy struct {
	Revision     int64         `json:"revision"`
	AuditEnabled bool          `json:"audit_enabled"`
	Rules        []WebsiteRule `json:"rules"`
	PageHTML     string        `json:"page_html,omitempty"`
}

func (p *WebsitePolicy) Active() bool {
	return p != nil && (p.AuditEnabled || len(p.Rules) != 0)
}

type WebsiteEvent struct {
	Key       string `json:"key"`
	UserID    int64  `json:"user_id"`
	InboundID int64  `json:"inbound_id"`
	Epoch     int64  `json:"epoch"`
	Domain    string `json:"domain"`
	Action    string `json:"action"`
	At        int64  `json:"at"`
}
