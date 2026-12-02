package clash

import "regexp"

var CN *regexp.Regexp = regexp.MustCompile(`(?i)(\b(hk|hong ?kong|tw|taiwan)\b|🇨🇳|🇭🇰|香港|台湾)`)
var HK *regexp.Regexp = regexp.MustCompile(`(?i)(\b(hk|hong ?kong)\b|🇭🇰|香港)`)
var TW *regexp.Regexp = regexp.MustCompile(`(?i)(\b(tw|taiwan)\b|台湾)`)
var US *regexp.Regexp = regexp.MustCompile(`(?i)(\b(us|usa|united states|america|los angeles|san jose|silicon valley|seattle|portland|phoenix|dallas|denver|chicago|new york|ashburn)\b|🇺🇸|美国)`)
var SG *regexp.Regexp = regexp.MustCompile(`(?i)(\b(sg|singapore)\b|🇸🇬|新加坡|狮城|獅城)`)
var JP *regexp.Regexp = regexp.MustCompile(`(?i)(\b(jp|japan|tokyo|osaka)\b|🇯🇵|日本|东京|大阪|東京)`)

// CLAUDE and CHATGPT match nodes an airport advertises as unlocking a specific
// AI service, rather than by geography. Note `\b` is an ASCII word boundary, so
// these still match inside CJK names like "美国AI解锁".
var CLAUDE *regexp.Regexp = regexp.MustCompile(`(?i)(\b(claude|anthropic)\b|克劳德)`)
var CHATGPT *regexp.Regexp = regexp.MustCompile(`(?i)(\b(ai|gpt|chat ?gpt|openai|chat ?bot)\b|人工智能)`)

// CHATBOT_BLOCKED matches regions blocked by OpenAI, Gemini, or Google Cloud
// Code (Mainland China, HK, Macau, Taiwan, Russia/Belarus/Ukraine, and
// sanctioned territories), plus Singapore whose airport broadcast IPs
// routinely trip Cloud Code's HTTP 400 "User location is not supported".
// Two-letter tokens that collide with common words or US state codes ("by",
// "mo") are matched only by full name / CJK / flag.
var CHATBOT_BLOCKED *regexp.Regexp = regexp.MustCompile(
	`(?i)(\b(cn|china|hk|hong ?kong|macao|macau|tw|taiwan|sg|singapore|ru|rus|russia|moscow|belarus|minsk|ua|ukraine|kyiv|kiev|ir|iran|tehran|kp|dprk|north ?korea|syria|cuba|venezuela)\b|` +
		`🇨🇳|🇭🇰|🇲🇴|🇹🇼|🇸🇬|🇷🇺|🇧🇾|🇺🇦|🇮🇷|🇰🇵|🇸🇾|🇨🇺|🇻🇪|` +
		`中国|大陆|香港|澳门|澳門|台湾|台灣|新加坡|狮城|獅城|俄罗斯|俄国|莫斯科|圣彼得堡|白俄罗斯|白俄|明斯克|乌克兰|基辅|伊朗|朝鲜|叙利亚|古巴|委内瑞拉)`,
)

type NodeOrganizer struct {
	name    string
	matcher func(YamlStrDict) bool
}

var DefaultNodeOrganizers = []NodeOrganizer{
	{name: "cn", matcher: isCN},
	{name: "tw", matcher: isTW},
	{name: "us", matcher: isUS},
	{name: "sg", matcher: isSG},
	{name: "jp", matcher: isJP},
	{name: "oversea", matcher: isOversea},
	{name: "claude", matcher: claudeOk},
	{name: "chatbot", matcher: chatbotOk},
	{name: "udp", matcher: supportUDP},
}

func OrganizeNodes(proxies DictList, classifiers []NodeOrganizer) map[string][]string {
	classified := make(map[string][]string, len(classifiers))
	for _, organizer := range classifiers {
		classified[organizer.name] = []string{}
	}
	proxies.ForEach(func(_ string, proxy YamlStrDict) {
		name, err := asString(proxy["name"], "proxy.name")
		if err != nil {
			return
		}
		for _, organizer := range classifiers {
			if organizer.matcher(proxy) {
				classified[organizer.name] = append(classified[organizer.name], name)
			}
		}
	})
	return classified
}

func proxyName(proxy YamlStrDict) (string, bool) {
	name, ok := proxy["name"].(string)
	return name, ok
}

func isCN(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && CN.MatchString(name)
}

func isOversea(proxy YamlStrDict) bool {
	return !isCN(proxy)
}

func isTW(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && TW.MatchString(name)
}

func isHK(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && HK.MatchString(name)
}

func isUS(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && US.MatchString(name)
}

func isSG(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && SG.MatchString(name)
}

func isJP(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && JP.MatchString(name)
}

func claudeOk(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	return ok && (US.MatchString(name) || CLAUDE.MatchString(name))
}

// chatbotOk selects nodes safe for latency-ranked url-test AI groups (OpenAI,
// Gemini, Antigravity Cloud Code). Unlabelled Japan/SEA airport exits win
// url-test on RTT (150-350ms) yet are routinely mapped to CN by Google's
// crowdsourced GeoIP ("Detected location: CN"), while OpenAI's Cloudflare
// probe still sees JP and marks them alive. Require US geography or an
// explicit AI/GPT/Claude unlock label, and still reject blocked regions and
// VLESS XTLS-Vision proxies.
func chatbotOk(proxy YamlStrDict) bool {
	name, ok := proxyName(proxy)
	if !ok || CHATBOT_BLOCKED.MatchString(name) || isXTLSVision(proxy) {
		return false
	}
	return US.MatchString(name) || CHATGPT.MatchString(name) || CLAUDE.MatchString(name)
}

func supportUDP(proxy YamlStrDict) bool {
	udp, ok := proxy["udp"].(bool)
	return ok && udp
}
