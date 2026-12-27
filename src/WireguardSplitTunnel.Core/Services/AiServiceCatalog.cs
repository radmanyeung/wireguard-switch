using WireguardSplitTunnel.Core.Localization;

namespace WireguardSplitTunnel.Core.Services;

public sealed record AiServiceDefinition(
    string Id,
    string DisplayNameZh,
    string DisplayNameEn,
    IReadOnlyList<string> Domains,
    IReadOnlyList<string> OptionalSharedDomains,
    IReadOnlyList<string> LegacyAnchorDomains,
    bool DefaultEnabled,
    string? NoteLocalizationKey = null)
{
    public string GetDisplayName(string languageCode) =>
        LocalizationCatalog.NormalizeLanguageCode(languageCode) == LocalizationCatalog.English
            ? DisplayNameEn
            : DisplayNameZh;
}

public static class AiServiceCatalog
{
    public const string OpenAiId = "openai";
    public const string ClaudeId = "claude";
    public const string GeminiId = "gemini";
    public const string GrokId = "grok";
    public const string PerplexityId = "perplexity";
    public const string GoogleAccountAuthDomain = "accounts.google.com";

    public static IReadOnlyList<AiServiceDefinition> All { get; } =
    [
        new AiServiceDefinition(
            Id: OpenAiId,
            DisplayNameZh: "ChatGPT / OpenAI",
            DisplayNameEn: "ChatGPT / OpenAI",
            Domains:
            [
                "chatgpt.com",
                "*.chatgpt.com",
                "openai.com",
                "*.openai.com",
                "auth.openai.com",
                "api.openai.com",
                "platform.openai.com",
                "oaistatic.com",
                "*.oaistatic.com",
                "oaiusercontent.com",
                "*.oaiusercontent.com",
                "files.oaiusercontent.com",
                "challenges.cloudflare.com",
                "cdn.auth0.com"
            ],
            OptionalSharedDomains: [],
            LegacyAnchorDomains: ["chatgpt.com", "openai.com"],
            DefaultEnabled: true),
        new AiServiceDefinition(
            Id: ClaudeId,
            DisplayNameZh: "Claude / Anthropic",
            DisplayNameEn: "Claude / Anthropic",
            Domains:
            [
                "claude.ai",
                "*.claude.ai",
                "anthropic.com",
                "*.anthropic.com",
                "api.anthropic.com",
                "console.anthropic.com",
                "claude.com",
                "*.claude.com",
                "downloads.claude.ai",
                "challenges.cloudflare.com"
            ],
            OptionalSharedDomains: [],
            LegacyAnchorDomains: ["claude.ai", "anthropic.com"],
            DefaultEnabled: true),
        new AiServiceDefinition(
            Id: GeminiId,
            DisplayNameZh: "Google Gemini / AI Studio",
            DisplayNameEn: "Google Gemini / AI Studio",
            Domains:
            [
                "gemini.google.com",
                "aistudio.google.com",
                "ai.google.dev",
                "notebooklm.google.com",
                "generativelanguage.googleapis.com"
            ],
            OptionalSharedDomains: [GoogleAccountAuthDomain],
            LegacyAnchorDomains: ["gemini.google.com", "aistudio.google.com"],
            DefaultEnabled: true,
            NoteLocalizationKey: "service.gemini.optional_google_auth"),
        new AiServiceDefinition(
            Id: GrokId,
            DisplayNameZh: "Grok / xAI",
            DisplayNameEn: "Grok / xAI",
            Domains:
            [
                "grok.com",
                "*.grok.com",
                "x.ai",
                "*.x.ai",
                "api.x.ai"
            ],
            OptionalSharedDomains: [],
            LegacyAnchorDomains: ["grok.com", "x.ai"],
            DefaultEnabled: false,
            NoteLocalizationKey: "service.grok.note"),
        new AiServiceDefinition(
            Id: PerplexityId,
            DisplayNameZh: "Perplexity",
            DisplayNameEn: "Perplexity",
            Domains:
            [
                "perplexity.ai",
                "*.perplexity.ai",
                "pplx.ai",
                "*.pplx.ai",
                "api.perplexity.ai",
                "challenges.cloudflare.com"
            ],
            OptionalSharedDomains: [],
            LegacyAnchorDomains: ["perplexity.ai"],
            DefaultEnabled: false)
    ];

    public static IReadOnlyList<string> DefaultEnabledServiceIds { get; } =
        All.Where(service => service.DefaultEnabled)
            .Select(service => service.Id)
            .ToArray();

    public static HashSet<string> KnownCatalogDomains { get; } =
        All.SelectMany(service => service.Domains.Concat(service.OptionalSharedDomains))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static AiServiceDefinition? FindById(string? id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        return All.FirstOrDefault(service =>
            string.Equals(service.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
    }
}
