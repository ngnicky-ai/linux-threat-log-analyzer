using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Converters;

public class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var sev = value is ThreatSeverity s ? s : ThreatSeverity.Info;
        bool isSoft = string.Equals(parameter as string, "soft", StringComparison.OrdinalIgnoreCase);

        if (isSoft)
        {
            return sev switch
            {
                ThreatSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xFE, 0xE2, 0xE2)),
                ThreatSeverity.High => new SolidColorBrush(Color.FromRgb(0xFF, 0xED, 0xD5)),
                ThreatSeverity.Medium => new SolidColorBrush(Color.FromRgb(0xFE, 0xF3, 0xC7)),
                ThreatSeverity.Low => new SolidColorBrush(Color.FromRgb(0xDB, 0xEA, 0xFE)),
                _ => new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9))
            };
        }

        return sev switch
        {
            ThreatSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xDC, 0x26, 0x26)),
            ThreatSeverity.High => new SolidColorBrush(Color.FromRgb(0xEA, 0x58, 0x0C)),
            ThreatSeverity.Medium => new SolidColorBrush(Color.FromRgb(0xD9, 0x77, 0x06)),
            ThreatSeverity.Low => new SolidColorBrush(Color.FromRgb(0x25, 0x63, 0xEB)),
            _ => new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B))
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public class BoolToSuspiciousBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is bool b && b)
            return new SolidColorBrush(Color.FromRgb(0xFE, 0xF2, 0xF2));
        return Brushes.Transparent;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public class BoolToStatusBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is bool b && b)
            return new SolidColorBrush(Color.FromRgb(0x05, 0x96, 0x69));
        return new SolidColorBrush(Color.FromRgb(0x94, 0xA3, 0xB8));
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public class PercentToBarWidthConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        double pct = value is double d ? d : 0;
        double maxWidth = 180;
        if (parameter != null && double.TryParse(parameter.ToString(), out var parsed))
            maxWidth = parsed;
        return Math.Max(4, Math.Min(maxWidth, maxWidth * (pct / 100.0)));
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool invert = string.Equals(parameter as string, "invert", StringComparison.OrdinalIgnoreCase);
        bool hasValue = value != null && !(value is string s && string.IsNullOrWhiteSpace(s));
        if (invert) hasValue = !hasValue;
        return hasValue ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}
