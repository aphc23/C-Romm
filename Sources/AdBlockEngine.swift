import Foundation
import WebKit

@MainActor
final class AdBlockEngine {
    static let shared = AdBlockEngine()
    private(set) var compiledRuleList: WKContentRuleList?
    private let ruleIdentifier = "LiteBrowserAdBlockV2"

    // Chặn popunder và cửa sổ nhảy tab tự động
    static let antiPopupScriptSource = """
    (function() {
        const originalOpen = window.open;
        window.open = function(url, target, features) {
            if (!url || url === 'about:blank') return null;
            return originalOpen.apply(this, arguments);
        };
    })();
    """

    func compileRules(
        customDomains: [String] = [],
        forceRecompile: Bool = false,
        completion: @escaping (WKContentRuleList?) -> Void
    ) {
        if !forceRecompile, let existing = compiledRuleList {
            completion(existing)
            return
        }

        let jsonString = buildRulesJSON(customDomains: customDomains)
        WKContentRuleListStore.default().compileContentRuleList(
            forIdentifier: ruleIdentifier,
            encodedContentRuleList: jsonString
        ) { [weak self] list, error in
            Task { @MainActor in
                if let error = error {
                    print("AdBlock compile error: \(error.localizedDescription)")
                }
                self?.compiledRuleList = list
                completion(list)
            }
        }
    }

    func sanitizeDomain(_ raw: String) -> String? {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        cleaned = cleaned.replacingOccurrences(of: "https://", with: "")
        cleaned = cleaned.replacingOccurrences(of: "http://", with: "")
        cleaned = cleaned.replacingOccurrences(of: "www.", with: "")
        if let slashIndex = cleaned.firstIndex(of: "/") {
            cleaned = String(cleaned[..<slashIndex])
        }
        guard cleaned.contains("."), !cleaned.contains(" ") else { return nil }
        return cleaned
    }

    private func buildRulesJSON(customDomains: [String]) -> String {
        let defaultDomains = [
            // Mạng quảng cáo & tracker quốc tế
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "googletagmanager.com",
            "google-analytics.com",
            "adnxs.com",
            "taboola.com",
            "outbrain.com",
            "popads.net",
            "popcash.net",
            "propellerads.com",
            "adsterra.com",
            "highperformanceformat.com",
            "exoclick.com",
            "juicyads.com",
            "trafficjunky.net",
            "mgid.com",
            "criteo.com",
            "amazon-adsystem.com",
            "scorecardresearch.com",
            "pubmatic.com",
            "rubiconproject.com",
            "openx.net",
            "smartadserver.com",
            "revcontent.com",
            // Mạng quảng cáo phổ biến tại Việt Nam
            "admicro.vn",
            "adtimaserver.vn",
            "eclick.vn",
            "ambientdigitalgroup.com",
            "ants.vn",
            "yomedia.vn",
            "adx.vn",
            "novanet.vn",
            "polyad.net",
            "vads.vn",
            "geniee.jp"
        ]

        let allDomains = Array(Set(defaultDomains + customDomains.compactMap { sanitizeDomain($0) }))

        var rules: [[String: Any]] = allDomains.map { domain in
            let escaped = NSRegularExpression.escapedPattern(for: domain)
            return [
                "trigger": [
                    "url-filter": "^https?://([a-z0-9-]+\\.)*\(escaped)"
                ],
                "action": [
                    "type": "block"
                ]
            ]
        }

        let urlPatterns = [
            "/ads/banner",
            "/pagead/",
            "adsbygoogle\\.js",
            "popunder\\.js",
            "fbevents\\.js"
        ]

        for pattern in urlPatterns {
            rules.append([
                "trigger": ["url-filter": pattern],
                "action": ["type": "block"]
            ])
        }

        let selectors = [
            "ins.adsbygoogle",
            ".adsbygoogle",
            "[id^='div-gpt-ad']",
            "[id^='admicro']",
            "[class*='admicro']",
            ".ad-banner",
            ".ads-banner",
            ".banner-ads",
            ".floating-ads",
            ".popup-ads",
            ".mgbox",
            ".trc_rbox_container",
            "[data-ad-slot]"
        ].joined(separator: ", ")

        rules.append([
            "trigger": ["url-filter": ".*"],
            "action": [
                "type": "css-display-none",
                "selector": selectors
            ]
        ])

        guard let data = try? JSONSerialization.data(withJSONObject: rules, options: []),
              let json = String(data: data, encoding: .utf8) else {
            return "[]"
        }
        return json
    }
}
