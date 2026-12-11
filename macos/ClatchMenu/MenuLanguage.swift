import Foundation

enum MenuLanguage: String {
    case system, english = "en", chinese = "zh-Hans"

    var identifier: String {
        switch self {
        case .system:
            return Bundle.preferredLocalizations(from: ["en", "zh-Hans"], forPreferences: Locale.preferredLanguages).first ?? "en"
        case .english, .chinese: return rawValue
        }
    }

    var locale: Locale { Locale(identifier: identifier) }

    func text(_ key: String) -> String {
        guard identifier != "en",
              let path = Bundle.main.path(forResource: identifier, ofType: "lproj"),
              let bundle = Bundle(path: path) else { return key }
        return bundle.localizedString(forKey: key, value: key, table: nil)
    }

    func format(_ key: String, _ values: CVarArg...) -> String {
        String(format: text(key), locale: locale, arguments: values)
    }
}
