package clash

import "testing"

func TestProxyNameMissing(t *testing.T) {
	proxy := YamlStrDict{"type": "ss"}
	if isCN(proxy) {
		t.Fatal("isCN should return false for proxy without name")
	}
	if isTW(proxy) {
		t.Fatal("isTW should return false for proxy without name")
	}
	if isHK(proxy) {
		t.Fatal("isHK should return false for proxy without name")
	}
	if isUS(proxy) {
		t.Fatal("isUS should return false for proxy without name")
	}
	if isSG(proxy) {
		t.Fatal("isSG should return false for proxy without name")
	}
	if isJP(proxy) {
		t.Fatal("isJP should return false for proxy without name")
	}
	if claudeOk(proxy) {
		t.Fatal("claudeOk should return false for proxy without name")
	}
	if isOversea(proxy) {
		// isOversea is !isCN, and isCN returns false, so isOversea returns true
		// This is expected behavior for missing name
	}
}

func TestProxyNameWrongType(t *testing.T) {
	proxy := YamlStrDict{"name": 123}
	if isCN(proxy) {
		t.Fatal("isCN should return false for non-string name")
	}
	if isUS(proxy) {
		t.Fatal("isUS should return false for non-string name")
	}
}

// organizerMatcher looks the predicate up through DefaultNodeOrganizers rather
// than calling it directly, so a renamed or rewired entry fails here instead of
// silently dropping the group from every generated config.
func organizerMatcher(t *testing.T, name string) func(YamlStrDict) bool {
	t.Helper()
	for _, organizer := range DefaultNodeOrganizers {
		if organizer.name == name {
			return organizer.matcher
		}
	}
	t.Fatalf("organizer %q not registered in DefaultNodeOrganizers", name)
	return nil
}

// The claude group takes any US node, plus nodes explicitly labelled as
// Claude/Anthropic wherever they are. A generic AI-unlock label is not enough.
func TestClaudeOrganizerTakesUSAndClaudeNodes(t *testing.T) {
	matcher := organizerMatcher(t, "claude")

	match := []string{
		"US-01", "US-Claude-01", "🇺🇸 Anthropic 解锁", "美国克劳德",
		"JP|Claude/GPT", "美国AI解锁",
	}
	for _, name := range match {
		if !matcher(YamlStrDict{"name": name}) {
			t.Errorf("claude matcher(%q) = false, want true", name)
		}
	}

	// "OpenAI|SG" advertises AI unlocking but is neither US nor Claude, so it
	// stays out. "clauded"/"anthropics" have no word boundary either.
	noMatch := []string{
		"香港 IEPL", "JP-Tokyo-01", "Dubai-01", "Shanghai IPLC",
		"OpenAI|SG", "claudex", "unclaude",
	}
	for _, name := range noMatch {
		if matcher(YamlStrDict{"name": name}) {
			t.Errorf("claude matcher(%q) = true, want false", name)
		}
	}
}

// The chatbot group selects exits that will not be mapped to CN by Google's
// GeoIP while racing low-RTT Japan/SEA relays in url-test: US nodes and
// explicitly AI/GPT/Claude-labelled nodes, minus geo-blocked/SG-broadcast
// regions and VLESS XTLS-Vision proxies.
func TestChatbotOrganizerSelectsUSAndAILabelledCleanExits(t *testing.T) {
	matcher := organizerMatcher(t, "chatbot")

	match := []string{
		"US-01", "美国D1", "美国AI解锁", "US-MO St. Louis",
		"JP|OpenAI解锁", "DE ChatGPT", "UK Claude/GPT",
	}
	for _, name := range match {
		if !matcher(YamlStrDict{"name": name, "type": "ss"}) {
			t.Errorf("chatbot matcher(%q) = false, want true", name)
		}
	}

	noMatch := []string{
		// Unlabelled non-US nodes (commonly CN-polluted in Google GeoIP on airports).
		"日本边缘D2", "日本东京v6-移联优-6 [0.5]", "JP-Tokyo-01", "Dubai-01", "印尼 [0.6]", "韩国三网优化V6 [0.2]",
		// Blocked / SG-broadcast regions, even if AI-labelled.
		"香港 IEPL", "🇭🇰 HK-01", "香港AI解锁", "澳门 01", "台湾 TW-02", "中国大陆",
		"SG 新加坡", "新加坡D4", "OpenAI|SG", "🇸🇬 Lion City",
		"俄罗斯 [0.6]", "RU-GPT", "白俄罗斯", "乌克兰 [0.6]", "伊朗 [0.6]", "朝鲜",
	}
	for _, name := range noMatch {
		if matcher(YamlStrDict{"name": name, "type": "ss"}) {
			t.Errorf("chatbot matcher(%q) = true, want false", name)
		}
	}

	if matcher(YamlStrDict{"name": "美国GIA1 [2.5]", "type": "vless", "flow": "xtls-rprx-vision"}) {
		t.Error("chatbot matcher should reject xtls-rprx-vision proxies")
	}
	if matcher(YamlStrDict{"type": "ss"}) {
		t.Error("chatbot matcher should reject proxies without a name")
	}
}

func TestIsUDPMissingField(t *testing.T) {
	proxy := YamlStrDict{"name": "test"}
	if supportUDP(proxy) {
		t.Fatal("isUDP should return false when udp field is missing")
	}
}

func TestIsUDPWrongType(t *testing.T) {
	proxy := YamlStrDict{"name": "test", "udp": "yes"}
	if supportUDP(proxy) {
		t.Fatal("isUDP should return false for non-bool udp field")
	}
}

func TestIsUDPTrue(t *testing.T) {
	proxy := YamlStrDict{"name": "test", "udp": true}
	if !supportUDP(proxy) {
		t.Fatal("isUDP should return true")
	}
}
