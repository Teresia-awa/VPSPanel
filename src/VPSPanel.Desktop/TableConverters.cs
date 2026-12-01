using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace VPSPanel.Desktop;

public sealed class NonEmptyVisibility : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        string.IsNullOrWhiteSpace(value?.ToString()) ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class EmptyField : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        string.IsNullOrWhiteSpace(value?.ToString()) ? "—" : value!;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ExitHealth : IMultiValueConverter
{
    public object Convert(object[] values,Type type,object parameter,CultureInfo culture)
    {
        if(values[0] is not VPSPanel.Core.ExitProfile exit || !exit.Enabled)return "—";
        if(values[1] is VPSPanel.Core.RelaySnapshot sample && sample.Links.FirstOrDefault(x=>x.Id==exit.Id) is {} link)
            return !link.Healthy ? "不可用" : link.LatencyMs>0 ? $"{link.LatencyMs:F0} ms" : "健康";
        return exit.LastProbe is {} probe ? $"{probe.Milliseconds} ms · 上次预检" : "待采样";
    }
    public object[] ConvertBack(object value,Type[] types,object parameter,CultureInfo culture)=>throw new NotSupportedException();
}
