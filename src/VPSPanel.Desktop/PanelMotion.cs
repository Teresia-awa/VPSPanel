using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace VPSPanel.Desktop;

public static class PanelMotion
{
    public static readonly DependencyProperty SwitchOnProperty = DependencyProperty.RegisterAttached(
        "SwitchOn", typeof(bool), typeof(PanelMotion), new PropertyMetadata(false, SwitchChanged));

    public static bool GetSwitchOn(DependencyObject target) => (bool)target.GetValue(SwitchOnProperty);
    public static void SetSwitchOn(DependencyObject target, bool value) => target.SetValue(SwitchOnProperty, value);

    private static bool CanAnimate(FrameworkElement element) =>
        element.IsLoaded && element.IsVisible && SystemParameters.ClientAreaAnimation && !SystemParameters.HighContrast;

    private static DoubleAnimation EaseTo(double from, double to, int milliseconds) =>
        new(from, to, TimeSpan.FromMilliseconds(milliseconds))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
            FillBehavior = FillBehavior.Stop
        };

    private static void SwitchChanged(DependencyObject sender, DependencyPropertyChangedEventArgs args)
    {
        var thumb = (FrameworkElement)sender;
        var slide = thumb.RenderTransform as TranslateTransform;
        if (slide == null) thumb.RenderTransform = slide = new TranslateTransform();

        // A 32-DIP rail, two 1-DIP edges, two 2-DIP insets and a 12-DIP thumb.
        double destination = (bool)args.NewValue ? 14 : 0;
        double origin = slide.X;
        slide.X = destination;
        slide.BeginAnimation(TranslateTransform.XProperty,
            CanAnimate(thumb) ? EaseTo(origin, destination, 140) : null);
    }

    internal static void Enter(FrameworkElement content)
    {
        if (!CanAnimate(content)) return;
        content.BeginAnimation(UIElement.OpacityProperty, EaseTo(.72, 1, 150));
        if (content.RenderTransform == Transform.Identity)
            content.RenderTransform = new TranslateTransform();
        if (content.RenderTransform is TranslateTransform offset)
            offset.BeginAnimation(TranslateTransform.YProperty, EaseTo(7, 0, 180));
    }

    internal static void OnTabChanged(object sender, SelectionChangedEventArgs args)
    {
        if (sender is TabControl tabs && ReferenceEquals(tabs, args.OriginalSource) && tabs.IsLoaded &&
            tabs.Template?.FindName("PART_SelectedContentHost", tabs) is FrameworkElement content)
            Enter(content);
    }
}
