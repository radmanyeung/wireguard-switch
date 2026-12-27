using FluentAssertions;
using WireguardSplitTunnel.Core.Localization;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class LocalizationCatalogTests
{
    [Theory]
    [InlineData(null, "zh-Hant")]
    [InlineData("", "zh-Hant")]
    [InlineData("zh", "zh-Hant")]
    [InlineData("zh-HK", "zh-Hant")]
    [InlineData("zh-TW", "zh-Hant")]
    [InlineData("zh-Hant", "zh-Hant")]
    [InlineData("en", "en")]
    [InlineData("en-US", "en")]
    [InlineData("fr-FR", "zh-Hant")]
    public void NormalizeLanguageCode_NormalizesSupportedAndDefaultsSafely(string? input, string expected)
    {
        LocalizationCatalog.NormalizeLanguageCode(input).Should().Be(expected);
    }

    [Fact]
    public void Dictionaries_HaveExactKeyParity()
    {
        LocalizationCatalog.ZhHantKeys
            .Should().BeEquivalentTo(LocalizationCatalog.EnglishKeys);
    }

    [Fact]
    public void LocalizationService_RaisesPropertyChangedAndLanguageChanged()
    {
        var service = new LocalizationService("zh-Hant");
        var changedProps = new List<string?>();
        var languageEvents = 0;

        service.PropertyChanged += (_, args) => changedProps.Add(args.PropertyName);
        service.LanguageChanged += (_, _) => languageEvents++;

        service["nav.dashboard"].Should().Be("首頁");

        service.CurrentLanguage = "en-US";
        service.CurrentLanguage.Should().Be("en");
        service["nav.dashboard"].Should().Be("Dashboard");
        changedProps.Should().Contain(nameof(LocalizationService.CurrentLanguage));
        changedProps.Should().Contain("Item[]");
        languageEvents.Should().Be(1);

        // No duplicate event when setting equivalent value.
        service.CurrentLanguage = "en";
        languageEvents.Should().Be(1);
    }
}
