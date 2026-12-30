// =============================================================================
// Project-Malaria — Native Windows 10/11 Host Mode Floating Overlay & Mini-Chat
// =============================================================================
// Zoom / Microsoft Teams-style floating control pill + glowing screen-share
// border + expandable floating Mini-Chat drawer, built with pure Windows WPF.
//
// Key Windows guarantees:
//   * SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE = 0x11) on BOTH
//     windows -> 100% invisible to BitBlt / mss / Desktop Duplication so AI
//     vision NEVER sees or gets occluded by the overlay.
//   * WS_EX_TOOLWINDOW -> zero Taskbar / Alt-Tab clutter.
//   * WS_EX_NOACTIVATE (when Mini-Chat is collapsed) -> clicking Pause / Stop /
//     Approve never steals focus from the target app AI is controlling; clicking
//     Mini-Chat input smoothly enables Thai/English typing & IME.
//   * Strictly 4 approved colors: Emerald Green, Crimson Red, Orange/Amber, and
//     Translucent Neutral Gray (ZERO blue anywhere, including focus/hover!).
//   * Written in strict C# 5.0 syntax so it compiles out-of-the-box with built-in
//     Windows .NET Framework 4.8 csc.exe (zero Visual Studio / SDK download!)
//     AND also builds cleanly via `dotnet build` with MalariaOverlay.csproj.
// =============================================================================

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace MalariaOverlayWin
{
    // ── Win32 Native Interop (Capture Exclusion, Click-Through, DPI, Non-Activating) ──

    internal static class Win32Native
    {
        public const int GWL_EXSTYLE = -20;
        public const long WS_EX_TRANSPARENT = 0x00000020L;
        public const long WS_EX_TOOLWINDOW = 0x00000080L;
        public const long WS_EX_NOACTIVATE = 0x08000000L;

        public const uint WDA_MONITOR = 0x00000001;
        public const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll", EntryPoint = "GetWindowLong")]
        private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);

        [DllImport("user32.dll", EntryPoint = "GetWindowLongPtr")]
        private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);

        [DllImport("user32.dll", EntryPoint = "SetWindowLong")]
        private static extern int SetWindowLong32(IntPtr hWnd, int nIndex, int dwNewLong);

        [DllImport("user32.dll", EntryPoint = "SetWindowLongPtr")]
        private static extern IntPtr SetWindowLongPtr64(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

        public static long GetExStyle(IntPtr hwnd)
        {
            if (IntPtr.Size == 8)
            {
                return GetWindowLongPtr64(hwnd, GWL_EXSTYLE).ToInt64();
            }
            return (long)GetWindowLong32(hwnd, GWL_EXSTYLE);
        }

        public static void SetExStyle(IntPtr hwnd, long exStyle)
        {
            if (IntPtr.Size == 8)
            {
                SetWindowLongPtr64(hwnd, GWL_EXSTYLE, new IntPtr(exStyle));
            }
            else
            {
                SetWindowLong32(hwnd, GWL_EXSTYLE, (int)exStyle);
            }
        }

        public static void EnablePerMonitorDpi()
        {
            try
            {
                // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
                if (SetProcessDpiAwarenessContext(new IntPtr(-4)))
                {
                    return;
                }
            }
            catch
            {
                // Fallback for older Windows 10 builds
            }
            try
            {
                SetProcessDPIAware();
            }
            catch
            {
            }
        }

        public static void ExcludeFromScreenCapture(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                if (!SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE))
                {
                    SetWindowDisplayAffinity(hwnd, WDA_MONITOR);
                }
            }
            catch
            {
            }
        }
    }

    // ── Approved Color Palette (STRICTLY ZERO BLUE: Emerald, Crimson, Orange/Amber, Translucent Neutral Gray) ──

    internal static class Palette
    {
        public static readonly Color EmeraldColor = Color.FromRgb(16, 185, 129);
        public static readonly Color CrimsonColor = Color.FromRgb(224, 56, 61);
        public static readonly Color AmberColor = Color.FromRgb(245, 158, 11);
        public static readonly Color OrangeColor = Color.FromRgb(250, 115, 23);

        public static readonly SolidColorBrush Emerald = Freeze(new SolidColorBrush(EmeraldColor));
        public static readonly SolidColorBrush EmeraldBg = Freeze(new SolidColorBrush(Color.FromArgb(46, 16, 185, 129)));
        public static readonly SolidColorBrush Crimson = Freeze(new SolidColorBrush(CrimsonColor));
        public static readonly SolidColorBrush CrimsonBg = Freeze(new SolidColorBrush(Color.FromArgb(42, 224, 56, 61)));
        public static readonly SolidColorBrush Amber = Freeze(new SolidColorBrush(AmberColor));
        public static readonly SolidColorBrush AmberBg = Freeze(new SolidColorBrush(Color.FromArgb(34, 245, 158, 11)));
        public static readonly SolidColorBrush AmberBorder = Freeze(new SolidColorBrush(Color.FromArgb(140, 245, 158, 11)));
        public static readonly SolidColorBrush Orange = Freeze(new SolidColorBrush(OrangeColor));
        public static readonly SolidColorBrush OrangeBg = Freeze(new SolidColorBrush(Color.FromArgb(42, 250, 115, 23)));

        public static readonly SolidColorBrush GlassDark = Freeze(new SolidColorBrush(Color.FromArgb(228, 28, 28, 32)));
        public static readonly SolidColorBrush GlassDrawer = Freeze(new SolidColorBrush(Color.FromArgb(236, 26, 26, 30)));
        public static readonly SolidColorBrush SubtleFill = Freeze(new SolidColorBrush(Color.FromArgb(22, 255, 255, 255)));
        public static readonly SolidColorBrush UserBubbleFill = Freeze(new SolidColorBrush(Color.FromArgb(36, 255, 255, 255)));
        public static readonly SolidColorBrush SubtleHover = Freeze(new SolidColorBrush(Color.FromArgb(38, 255, 255, 255)));
        public static readonly SolidColorBrush HoverHighlight = Freeze(new SolidColorBrush(Color.FromArgb(98, 255, 255, 255)));
        public static readonly SolidColorBrush Hairline = Freeze(new SolidColorBrush(Color.FromArgb(44, 255, 255, 255)));
        public static readonly SolidColorBrush DividerBrush = Freeze(new SolidColorBrush(Color.FromArgb(52, 255, 255, 255)));

        public static readonly SolidColorBrush TextPrimary = Freeze(new SolidColorBrush(Color.FromRgb(244, 244, 245)));
        public static readonly SolidColorBrush TextSecondary = Freeze(new SolidColorBrush(Color.FromRgb(161, 161, 170)));
        public static readonly SolidColorBrush DisabledBg = Freeze(new SolidColorBrush(Color.FromArgb(72, 161, 161, 170)));
        public static readonly SolidColorBrush White = Freeze(new SolidColorBrush(Colors.White));
        public static readonly SolidColorBrush Transparent = Freeze(new SolidColorBrush(Colors.Transparent));

        private static SolidColorBrush Freeze(SolidColorBrush b)
        {
            b.Freeze();
            return b;
        }
    }

    // ── Overlay State Models matching /api/computer-use/overlay/state ──

    internal sealed class OverlayMessage
    {
        public long Id;
        public string Kind = "";
        public string Tool = "";
        public bool IsError;
        public string Summary = "";
        public long CreatedMs;
    }

    internal sealed class OverlayApproval
    {
        public long Id;
        public string ToolName = "";
        public string Reason = "";
        public string Preview = "";
    }

    internal sealed class OverlayState
    {
        public bool Visible;
        public bool Enabled;
        public string Mode = "browser";
        public bool OverlayEnabled = true;
        public bool OverlayGlow = true;
        public long ConversationId;
        public string ConversationTitle = "";
        public string AgentKey = "auto";
        public bool Running;
        public bool Paused;
        public bool WaitingForUser;
        public string TakeoverReason = "";
        public long StartedAtMs;
        public string StatusPhase = "idle";
        public string StatusText = "Host Windows พร้อมใช้งาน";
        public int StepCount;
        public string LiveThinking = "";
        public string LiveText = "";
        public string ToolPreparing = "";
        public List<OverlayApproval> PendingApprovals = new List<OverlayApproval>();
        public List<OverlayMessage> Messages = new List<OverlayMessage>();

        public static OverlayState CreateHidden()
        {
            return new OverlayState();
        }
    }

    // ── Click-Through Full-Screen Screen-Share Glow Border Window ──

    internal sealed class GlowBorderWindow : Window
    {
        private readonly Border _frameBorder;
        private readonly DropShadowEffect _glowEffect;
        private Storyboard _breatheStory;
        private string _lastPhase = "";

        public GlowBorderWindow()
        {
            WindowStyle = WindowStyle.None;
            AllowsTransparency = true;
            Background = Palette.Transparent;
            Topmost = true;
            ShowInTaskbar = false;
            ShowActivated = false;
            ResizeMode = ResizeMode.NoResize;
            IsHitTestVisible = false;

            _glowEffect = new DropShadowEffect();
            _glowEffect.ShadowDepth = 0;
            _glowEffect.BlurRadius = 14;
            _glowEffect.Opacity = 0.72;
            _glowEffect.Color = Palette.EmeraldColor;

            _frameBorder = new Border();
            _frameBorder.CornerRadius = new CornerRadius(8);
            _frameBorder.BorderThickness = new Thickness(3.5);
            _frameBorder.BorderBrush = Palette.Emerald;
            _frameBorder.Background = Palette.Transparent;
            _frameBorder.Margin = new Thickness(2);
            _frameBorder.Effect = _glowEffect;
            Content = _frameBorder;

            SourceInitialized += OnSourceInitialized;
            Loaded += OnLoaded;
        }

        private void OnSourceInitialized(object sender, EventArgs e)
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            long ex = Win32Native.GetExStyle(hwnd);
            ex |= Win32Native.WS_EX_TRANSPARENT | Win32Native.WS_EX_TOOLWINDOW | Win32Native.WS_EX_NOACTIVATE;
            Win32Native.SetExStyle(hwnd, ex);
            Win32Native.ExcludeFromScreenCapture(hwnd);
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            DoubleAnimation anim = new DoubleAnimation();
            anim.From = 0.52;
            anim.To = 0.94;
            anim.Duration = new Duration(TimeSpan.FromSeconds(1.4));
            anim.AutoReverse = true;
            anim.RepeatBehavior = RepeatBehavior.Forever;
            Storyboard.SetTarget(anim, _frameBorder);
            Storyboard.SetTargetProperty(anim, new PropertyPath(OpacityProperty));
            _breatheStory = new Storyboard();
            _breatheStory.Children.Add(anim);
            _breatheStory.Begin();
        }

        public void Sync(bool show, string phase)
        {
            if (!show)
            {
                if (IsVisible) Hide();
                return;
            }
            if (phase != _lastPhase)
            {
                _lastPhase = phase;
                bool isWarn = phase == "waiting_approval" || phase == "paused";
                Color c = isWarn ? Palette.AmberColor : Palette.EmeraldColor;
                _frameBorder.BorderBrush = isWarn ? Palette.Amber : Palette.Emerald;
                _glowEffect.Color = c;
            }
            Left = 0;
            Top = 0;
            Width = SystemParameters.PrimaryScreenWidth;
            Height = SystemParameters.PrimaryScreenHeight;
            if (!IsVisible) Show();
        }
    }

    // ── Main Floating Control Pill + Inline Approval + Mini-Chat Window ──

    internal sealed class OverlayControlWindow : Window
    {
        private readonly string _controlPlaneUrl;
        private readonly string _webUrl;
        private readonly HttpClient _http;
        private readonly JavaScriptSerializer _json;
        private readonly GlowBorderWindow _glowWindow;
        private readonly DispatcherTimer _tickTimer;

        private OverlayState _state = OverlayState.CreateHidden();
        private bool _chatExpanded = false;
        private bool _minimized = false;
        private bool _sending = false;
        private bool _positionedOnce = false;
        private int _elapsedSeconds = 0;
        private string _noticeBanner = "";
        private string _lastRenderSignature = "";
        private long _lastMessageId = 0;

        // UI Elements
        private readonly StackPanel _rootStack;
        private readonly Border _minimizedChip;
        private readonly Ellipse _minDot;
        private readonly TextBlock _minLabel;
        private readonly TextBlock _minElapsed;

        private readonly Border _pillBorder;
        private readonly Ellipse _pillDot;
        private readonly Ellipse _pillPulseRing;
        private readonly StackPanel _activeInfoBox;
        private readonly TextBlock _phaseTitleTxt;
        private readonly Border _stepBadge;
        private readonly TextBlock _stepTxt;
        private readonly TextBlock _elapsedTxt;
        private readonly TextBlock _statusLineTxt;
        private readonly StackPanel _idleInfoBox;
        private readonly Button _chatBtn;
        private readonly TextBlock _chatBtnLabel;
        private readonly Path _chatBtnIcon;
        private readonly Button _pauseBtn;
        private readonly TextBlock _pauseBtnLabel;
        private readonly Path _pauseBtnIcon;
        private readonly Button _stopBtn;
        private readonly Button _minBtn;

        private readonly Border _approvalStrip;
        private readonly TextBlock _approvalTitleTxt;
        private readonly TextBlock _approvalReasonTxt;
        private long _stripApprovalId = 0;

        private readonly Border _takeoverStrip;
        private readonly TextBlock _takeoverReasonTxt;

        private readonly Border _chatDrawer;
        private readonly TextBlock _drawerHeaderTitle;
        private readonly ScrollViewer _chatScroll;
        private readonly StackPanel _messagesPanel;
        private readonly Border _noticeBar;
        private readonly TextBlock _noticeTxt;
        private readonly TextBox _inputBox;
        private readonly TextBlock _inputPlaceholder;
        private readonly Button _sendBtn;

        private bool _pollRunning = true;

        public OverlayControlWindow(GlowBorderWindow glowWindow)
        {
            _glowWindow = glowWindow;
            string cpEnv = Environment.GetEnvironmentVariable("MALARIA_CONTROL_PLANE_URL");
            _controlPlaneUrl = string.IsNullOrWhiteSpace(cpEnv) ? "http://127.0.0.1:8010" : cpEnv.TrimEnd('/');
            string webEnv = Environment.GetEnvironmentVariable("MALARIA_WEB_URL");
            _webUrl = string.IsNullOrWhiteSpace(webEnv) ? "http://127.0.0.1:3000/chat" : webEnv;

            _http = new HttpClient();
            _http.Timeout = TimeSpan.FromSeconds(5);
            _json = new JavaScriptSerializer();
            _json.MaxJsonLength = 8 * 1024 * 1024;

            WindowStyle = WindowStyle.None;
            AllowsTransparency = true;
            Background = Palette.Transparent;
            Topmost = true;
            ShowInTaskbar = false;
            ShowActivated = false;
            ResizeMode = ResizeMode.NoResize;
            SizeToContent = SizeToContent.WidthAndHeight;
            FontFamily = new FontFamily("Segoe UI, Leelawadee UI, Tahoma");

            _rootStack = new StackPanel();
            _rootStack.Orientation = Orientation.Vertical;
            _rootStack.HorizontalAlignment = HorizontalAlignment.Center;
            _rootStack.Margin = new Thickness(8);

            // 1. Minimized Corner Chip
            _minimizedChip = BuildMinimizedChip(out _minDot, out _minLabel, out _minElapsed);
            _minimizedChip.Visibility = Visibility.Collapsed;
            _rootStack.Children.Add(_minimizedChip);

            // 2. Main Zoom/Teams Floating Control Pill
            _pillBorder = BuildControlPill(
                out _pillDot, out _pillPulseRing,
                out _activeInfoBox, out _phaseTitleTxt, out _stepBadge, out _stepTxt, out _elapsedTxt, out _statusLineTxt,
                out _idleInfoBox,
                out _chatBtn, out _chatBtnIcon, out _chatBtnLabel,
                out _pauseBtn, out _pauseBtnIcon, out _pauseBtnLabel,
                out _stopBtn, out _minBtn
            );
            _rootStack.Children.Add(_pillBorder);

            // 3. Inline Approval Strip (when Mini-Chat collapsed)
            _approvalStrip = BuildApprovalStrip(out _approvalTitleTxt, out _approvalReasonTxt);
            _approvalStrip.Visibility = Visibility.Collapsed;
            _rootStack.Children.Add(_approvalStrip);

            // 3b. Inline Takeover Handoff Strip (when AI is waiting for user & Mini-Chat collapsed)
            _takeoverStrip = BuildTakeoverStrip(out _takeoverReasonTxt);
            _takeoverStrip.Visibility = Visibility.Collapsed;
            _rootStack.Children.Add(_takeoverStrip);

            // 4. Expandable Mini-Chat Drawer
            _chatDrawer = BuildMiniChatDrawer(
                out _drawerHeaderTitle,
                out _chatScroll,
                out _messagesPanel,
                out _noticeBar,
                out _noticeTxt,
                out _inputBox,
                out _inputPlaceholder,
                out _sendBtn
            );
            _chatDrawer.Visibility = Visibility.Collapsed;
            _rootStack.Children.Add(_chatDrawer);

            Content = _rootStack;

            SourceInitialized += OnSourceInitialized;
            Closing += delegate { _pollRunning = false; _glowWindow.Close(); };

            _tickTimer = new DispatcherTimer();
            _tickTimer.Interval = TimeSpan.FromSeconds(1);
            _tickTimer.Tick += OnElapsedTick;
            _tickTimer.Start();

            StartPulseAnimation(_pillPulseRing);
            StartPollingLoop();
        }

        private void OnSourceInitialized(object sender, EventArgs e)
        {
            ApplyWindowStyles(allowActivate: false);
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            Win32Native.ExcludeFromScreenCapture(hwnd);
        }

        private void ApplyWindowStyles(bool allowActivate)
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;
            long ex = Win32Native.GetExStyle(hwnd);
            ex |= Win32Native.WS_EX_TOOLWINDOW;
            if (allowActivate)
            {
                ex &= ~Win32Native.WS_EX_NOACTIVATE;
            }
            else
            {
                ex |= Win32Native.WS_EX_NOACTIVATE;
            }
            Win32Native.SetExStyle(hwnd, ex);
        }

        private static readonly DateTime UnixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        private static long NowUnixMs()
        {
            return (long)(DateTime.UtcNow - UnixEpoch).TotalMilliseconds;
        }

        private void OnElapsedTick(object sender, EventArgs e)
        {
            if (_state.Running && _state.StartedAtMs > 0)
            {
                long nowMs = NowUnixMs();
                _elapsedSeconds = (int)Math.Max(0, (nowMs - _state.StartedAtMs) / 1000);
                string formatted = FormatElapsed(_elapsedSeconds);
                _elapsedTxt.Text = formatted;
                _minElapsed.Text = formatted;
            }
            else
            {
                _elapsedSeconds = 0;
                _elapsedTxt.Text = "";
                _minElapsed.Text = "";
            }
        }

        private static string FormatElapsed(int totalSeconds)
        {
            int mins = totalSeconds / 60;
            int secs = totalSeconds % 60;
            return string.Format("{0}:{1:D2}", mins, secs);
        }

        // ── UI Builders (100% Zero-Blue Custom Templates) ──

        private static ControlTemplate CreateFlatButtonTemplate(CornerRadius radius)
        {
            ControlTemplate tpl = new ControlTemplate(typeof(Button));
            FrameworkElementFactory bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "bd";
            bd.SetValue(Border.CornerRadiusProperty, radius);
            bd.SetValue(UIElement.RenderTransformOriginProperty, new Point(0.5, 0.5));
            bd.SetBinding(Border.BackgroundProperty, new System.Windows.Data.Binding("Background") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            bd.SetBinding(Border.BorderBrushProperty, new System.Windows.Data.Binding("BorderBrush") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            bd.SetBinding(Border.BorderThicknessProperty, new System.Windows.Data.Binding("BorderThickness") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            bd.SetBinding(Border.PaddingProperty, new System.Windows.Data.Binding("Padding") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });

            FrameworkElementFactory cp = new FrameworkElementFactory(typeof(ContentPresenter));
            cp.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            cp.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
            bd.AppendChild(cp);
            tpl.VisualTree = bd;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(UIElement.RenderTransformProperty, new ScaleTransform(1.05, 1.05), "bd"));
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, Palette.HoverHighlight, "bd"));
            hover.Setters.Add(new Setter(Border.BorderThicknessProperty, new Thickness(1.0), "bd"));
            tpl.Triggers.Add(hover);

            Trigger pressed = new Trigger { Property = Button.IsPressedProperty, Value = true };
            pressed.Setters.Add(new Setter(UIElement.RenderTransformProperty, new ScaleTransform(0.95, 0.95), "bd"));
            pressed.Setters.Add(new Setter(UIElement.OpacityProperty, 0.84, "bd"));
            tpl.Triggers.Add(pressed);

            return tpl;
        }

        private static Button CreatePillButton(double cornerRadius, Brush bg, Brush fg, Thickness pad, string tooltip)
        {
            Button btn = new Button();
            btn.Background = bg;
            btn.Foreground = fg;
            btn.BorderThickness = new Thickness(0);
            btn.Padding = pad;
            btn.Cursor = Cursors.Hand;
            btn.FocusVisualStyle = null;
            btn.Focusable = false;
            btn.Template = CreateFlatButtonTemplate(new CornerRadius(cornerRadius));
            if (!string.IsNullOrEmpty(tooltip)) btn.ToolTip = tooltip;
            return btn;
        }

        private static Path CreateIconPath(string geometryData, Brush fill, double size)
        {
            Path p = new Path();
            p.Data = Geometry.Parse(geometryData);
            p.Fill = fill;
            p.Width = size;
            p.Height = size;
            p.Stretch = Stretch.Uniform;
            p.VerticalAlignment = VerticalAlignment.Center;
            return p;
        }

        // Crisp SVG path geometries (matching SF Symbols style)
        private const string ICON_CHAT = "M2,3 C2,1.9 2.9,1 4,1 L14,1 C15.1,1 16,1.9 16,3 L16,10 C16,11.1 15.1,12 14,12 L7,12 L3,15 L3,12 L4,12 C2.9,12 2,11.1 2,10 Z";
        private const string ICON_PAUSE = "M2,1 L5.5,1 L5.5,13 L2,13 Z M8.5,1 L12,1 L12,13 L8.5,13 Z";
        private const string ICON_PLAY = "M3,1.5 L13,7.5 L3,13.5 Z";
        private const string ICON_STOP = "M2,2 L12,2 L12,12 L2,12 Z";
        private const string ICON_CHEVRON_UP = "M2,10 L7,4.5 L12,10 L10.6,11.4 L7,7.4 L3.4,11.4 Z";
        private const string ICON_SEND_UP = "M7,1 L13,7 L11.5,8.5 L8,5 L8,14 L6,14 L6,5 L2.5,8.5 L1,7 Z";

        private static void StartPulseAnimation(Ellipse ring)
        {
            ScaleTransform st = new ScaleTransform(1.0, 1.0);
            ring.RenderTransformOrigin = new Point(0.5, 0.5);
            ring.RenderTransform = st;

            DoubleAnimation sx = new DoubleAnimation(0.75, 1.65, new Duration(TimeSpan.FromSeconds(1.25)));
            sx.RepeatBehavior = RepeatBehavior.Forever;
            DoubleAnimation sy = new DoubleAnimation(0.75, 1.65, new Duration(TimeSpan.FromSeconds(1.25)));
            sy.RepeatBehavior = RepeatBehavior.Forever;
            DoubleAnimation op = new DoubleAnimation(0.75, 0.0, new Duration(TimeSpan.FromSeconds(1.25)));
            op.RepeatBehavior = RepeatBehavior.Forever;

            st.BeginAnimation(ScaleTransform.ScaleXProperty, sx);
            st.BeginAnimation(ScaleTransform.ScaleYProperty, sy);
            ring.BeginAnimation(OpacityProperty, op);
        }

        private Border BuildMinimizedChip(out Ellipse dot, out TextBlock lbl, out TextBlock elapsed)
        {
            Border chip = new Border();
            chip.Background = Palette.GlassDark;
            chip.BorderBrush = Palette.Hairline;
            chip.BorderThickness = new Thickness(1);
            chip.CornerRadius = new CornerRadius(18);
            chip.Padding = new Thickness(12, 6, 12, 6);
            chip.Cursor = Cursors.Hand;
            chip.Effect = new DropShadowEffect { BlurRadius = 14, ShadowDepth = 3, Opacity = 0.42, Color = Colors.Black };

            StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            dot = new Ellipse { Width = 8, Height = 8, Fill = Palette.TextSecondary, Margin = new Thickness(0, 0, 7, 0) };
            lbl = new TextBlock { Text = "Host", Foreground = Palette.TextPrimary, FontSize = 11.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            elapsed = new TextBlock { Text = "", Foreground = Palette.TextSecondary, FontSize = 10.5, FontFamily = new FontFamily("Consolas"), Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };

            sp.Children.Add(dot);
            sp.Children.Add(lbl);
            sp.Children.Add(elapsed);
            chip.Child = sp;

            chip.MouseLeftButtonUp += delegate
            {
                _minimized = false;
                SyncWindowLayout();
            };
            return chip;
        }

        private Border BuildControlPill(
            out Ellipse dot, out Ellipse pulseRing,
            out StackPanel activeInfo, out TextBlock phaseTitle, out Border stepBadge, out TextBlock stepTxt, out TextBlock elapsedTxt, out TextBlock statusLine,
            out StackPanel idleInfo,
            out Button chatBtn, out Path chatIcon, out TextBlock chatLbl,
            out Button pauseBtn, out Path pauseIcon, out TextBlock pauseLbl,
            out Button stopBtn, out Button minBtn)
        {
            Border pill = new Border();
            pill.Background = Palette.GlassDark;
            pill.BorderBrush = Palette.Hairline;
            pill.BorderThickness = new Thickness(1);
            pill.CornerRadius = new CornerRadius(24);
            pill.Padding = new Thickness(16, 9, 14, 9);
            pill.Effect = new DropShadowEffect { BlurRadius = 18, ShadowDepth = 4, Opacity = 0.45, Color = Colors.Black };

            // Allow dragging the floating pill by its background
            pill.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs ev)
            {
                if (ev.ButtonState == MouseButtonState.Pressed)
                {
                    try { DragMove(); } catch { }
                }
            };

            StackPanel row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            // Status Dot with pulsing ring
            Grid dotGrid = new Grid { Width = 14, Height = 14, Margin = new Thickness(0, 0, 7, 0), VerticalAlignment = VerticalAlignment.Center };
            pulseRing = new Ellipse { Width = 14, Height = 14, Fill = Palette.Emerald, Opacity = 0.0, Visibility = Visibility.Collapsed };
            dot = new Ellipse { Width = 8, Height = 8, Fill = Palette.TextSecondary, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            dotGrid.Children.Add(pulseRing);
            dotGrid.Children.Add(dot);
            row.Children.Add(dotGrid);

            // Active status text block
            activeInfo = new StackPanel { Orientation = Orientation.Vertical, MinWidth = 120, MaxWidth = 250, Visibility = Visibility.Collapsed, VerticalAlignment = VerticalAlignment.Center };
            StackPanel topLine = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            phaseTitle = new TextBlock { Text = "Malaria AI", FontSize = 11, FontWeight = FontWeights.Bold, Foreground = Palette.Emerald };
            stepTxt = new TextBlock { Text = "", FontSize = 10, FontWeight = FontWeights.SemiBold, FontFamily = new FontFamily("Consolas"), Foreground = Palette.TextPrimary };
            stepBadge = new Border
            {
                Background = Palette.SubtleFill,
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(4, 0, 4, 0),
                Margin = new Thickness(5, 0, 0, 0),
                Child = stepTxt,
                Visibility = Visibility.Collapsed
            };
            elapsedTxt = new TextBlock { Text = "", FontSize = 10.5, FontFamily = new FontFamily("Consolas"), Foreground = Palette.TextSecondary, Margin = new Thickness(5, 0, 0, 0) };
            topLine.Children.Add(phaseTitle);
            topLine.Children.Add(stepBadge);
            topLine.Children.Add(elapsedTxt);

            statusLine = new TextBlock
            {
                Text = "Host Windows พร้อมใช้งาน",
                FontSize = 11.5,
                FontWeight = FontWeights.Medium,
                Foreground = Palette.TextPrimary,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            activeInfo.Children.Add(topLine);
            activeInfo.Children.Add(statusLine);
            row.Children.Add(activeInfo);

            // Compact idle text block
            idleInfo = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            idleInfo.Children.Add(new TextBlock { Text = "Host Windows", FontSize = 11.5, FontWeight = FontWeights.SemiBold, Foreground = Palette.TextPrimary });
            idleInfo.Children.Add(new TextBlock { Text = "พร้อม", FontSize = 11, Foreground = Palette.TextSecondary, Margin = new Thickness(6, 0, 0, 0) });
            row.Children.Add(idleInfo);

            // Vertical divider
            row.Children.Add(new Border { Width = 1, Height = 18, Background = Palette.DividerBrush, Margin = new Thickness(10, 0, 8, 0) });

            // Chat toggle button
            chatBtn = CreatePillButton(14, Palette.SubtleFill, Palette.TextPrimary, new Thickness(11, 6, 11, 6), "เปิด/ปิด Overlay Chat");
            StackPanel chatSp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            chatIcon = CreateIconPath(ICON_CHAT, Palette.TextPrimary, 12);
            chatLbl = new TextBlock { Text = "แชท", FontSize = 12, FontWeight = FontWeights.Medium, Foreground = Palette.TextPrimary, Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            chatSp.Children.Add(chatIcon);
            chatSp.Children.Add(chatLbl);
            chatBtn.Content = chatSp;
            chatBtn.Click += delegate
            {
                _chatExpanded = !_chatExpanded;
                if (_chatExpanded) _minimized = false;
                SyncWindowLayout();
                if (_chatExpanded) FocusChatInput();
            };
            row.Children.Add(chatBtn);

            // Solid Pause / Resume pill (matching solid Stop pill — Orange for Pause, Emerald for Resume!)
            pauseBtn = CreatePillButton(14, Palette.Orange, Palette.White, new Thickness(12, 6, 12, 6), "พัก AI ชั่วคราว (Pause / Takeover)");
            pauseBtn.Margin = new Thickness(6, 0, 0, 0);
            StackPanel pauseSp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            pauseIcon = CreateIconPath(ICON_PAUSE, Palette.White, 11);
            pauseLbl = new TextBlock { Text = "Pause", FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = Palette.White, Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            pauseSp.Children.Add(pauseIcon);
            pauseSp.Children.Add(pauseLbl);
            pauseBtn.Content = pauseSp;
            pauseBtn.Visibility = Visibility.Collapsed;
            pauseBtn.Click += delegate
            {
                SendControlAsync(_state.Paused ? "resume" : "pause", 0, null);
            };
            row.Children.Add(pauseBtn);

            // Red Stop pill
            stopBtn = CreatePillButton(14, Palette.Crimson, Palette.White, new Thickness(12, 6, 12, 6), "หยุดการทำงานของ AI ทันที");
            stopBtn.Margin = new Thickness(6, 0, 0, 0);
            StackPanel stopSp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            stopSp.Children.Add(CreateIconPath(ICON_STOP, Palette.White, 9.5));
            stopSp.Children.Add(new TextBlock { Text = "หยุด", FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = Palette.White, Margin = new Thickness(5, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
            stopBtn.Content = stopSp;
            stopBtn.Visibility = Visibility.Collapsed;
            stopBtn.Click += delegate
            {
                SendControlAsync("stop", 0, null);
            };
            row.Children.Add(stopBtn);

            // Minimize button
            minBtn = CreatePillButton(14, Palette.SubtleFill, Palette.TextSecondary, new Thickness(8, 6, 8, 6), "ย่อแถบ Overlay");
            minBtn.Margin = new Thickness(6, 0, 0, 0);
            minBtn.Content = CreateIconPath(ICON_CHEVRON_UP, Palette.TextSecondary, 10);
            minBtn.Click += delegate
            {
                _minimized = true;
                _chatExpanded = false;
                SyncWindowLayout();
            };
            row.Children.Add(minBtn);

            pill.Child = row;
            return pill;
        }

        private Border BuildTakeoverStrip(out TextBlock reasonTxt)
        {
            Border strip = new Border();
            strip.Width = 430;
            strip.Margin = new Thickness(0, 7, 0, 0);
            strip.Padding = new Thickness(14, 10, 14, 10);
            strip.Background = Palette.GlassDrawer;
            strip.BorderBrush = Palette.Orange;
            strip.BorderThickness = new Thickness(1.2);
            strip.CornerRadius = new CornerRadius(14);
            strip.Effect = new DropShadowEffect { BlurRadius = 14, ShadowDepth = 4, Opacity = 0.42, Color = Colors.Black };

            DockPanel dock = new DockPanel { LastChildFill = true };

            Button resumeBtn = CreatePillButton(12, Palette.Emerald, Palette.White, new Thickness(12, 6, 12, 6), "เสร็จแล้ว — ส่งหน้าจอล่าสุดให้ AI ทำงานต่อทันที");
            resumeBtn.Margin = new Thickness(10, 0, 0, 0);
            StackPanel spBtn = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            spBtn.Children.Add(CreateIconPath(ICON_PLAY, Palette.White, 10));
            spBtn.Children.Add(new TextBlock { Text = "ทำต่อ", FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = Palette.White, Margin = new Thickness(5, 0, 0, 0) });
            resumeBtn.Content = spBtn;
            resumeBtn.Click += delegate { SendControlAsync("resume", 0, null); };
            DockPanel.SetDock(resumeBtn, Dock.Right);
            dock.Children.Add(resumeBtn);

            StackPanel txtBox = new StackPanel { Orientation = Orientation.Vertical, VerticalAlignment = VerticalAlignment.Center };
            txtBox.Children.Add(new TextBlock { Text = "AI รอคุณดำเนินการ (Takeover)", FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = Palette.Orange });
            reasonTxt = new TextBlock { Text = "", FontSize = 11, Foreground = Palette.TextSecondary, TextWrapping = TextWrapping.Wrap, MaxHeight = 46, Margin = new Thickness(0, 2, 0, 0) };
            txtBox.Children.Add(reasonTxt);
            dock.Children.Add(txtBox);

            strip.Child = dock;
            return strip;
        }

        private Border BuildApprovalStrip(out TextBlock titleTxt, out TextBlock reasonTxt)
        {
            Border strip = new Border();
            strip.Width = 430;
            strip.Margin = new Thickness(0, 7, 0, 0);
            strip.Padding = new Thickness(12, 9, 12, 9);
            strip.Background = Palette.GlassDrawer;
            strip.BorderBrush = Palette.AmberBorder;
            strip.BorderThickness = new Thickness(1.2);
            strip.CornerRadius = new CornerRadius(14);
            strip.Effect = new DropShadowEffect { BlurRadius = 14, ShadowDepth = 4, Opacity = 0.42, Color = Colors.Black };

            DockPanel dock = new DockPanel { LastChildFill = true };

            StackPanel btnBox = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 0) };
            Button denyBtn = CreatePillButton(11, Palette.CrimsonBg, Palette.Crimson, new Thickness(9, 4, 9, 4), "ปฏิเสธคำสั่ง");
            denyBtn.Content = new TextBlock { Text = "ปฏิเสธ", FontSize = 11, FontWeight = FontWeights.Medium, Foreground = Palette.Crimson };
            denyBtn.Click += delegate
            {
                if (_stripApprovalId > 0) SendControlAsync("decide", _stripApprovalId, "denied");
            };

            Button allowBtn = CreatePillButton(11, Palette.Emerald, Palette.White, new Thickness(10, 4, 10, 4), "อนุมัติคำสั่ง");
            allowBtn.Margin = new Thickness(5, 0, 0, 0);
            allowBtn.Content = new TextBlock { Text = "อนุมัติ", FontSize = 11, FontWeight = FontWeights.SemiBold, Foreground = Palette.White };
            allowBtn.Click += delegate
            {
                if (_stripApprovalId > 0) SendControlAsync("decide", _stripApprovalId, "allowed");
            };

            btnBox.Children.Add(denyBtn);
            btnBox.Children.Add(allowBtn);
            DockPanel.SetDock(btnBox, Dock.Right);
            dock.Children.Add(btnBox);

            StackPanel txtBox = new StackPanel { Orientation = Orientation.Vertical, VerticalAlignment = VerticalAlignment.Center };
            titleTxt = new TextBlock { Text = "ขออนุมัติคำสั่ง", FontSize = 11.5, FontWeight = FontWeights.SemiBold, Foreground = Palette.Amber };
            reasonTxt = new TextBlock { Text = "", FontSize = 10.5, Foreground = Palette.TextSecondary, TextWrapping = TextWrapping.Wrap, MaxHeight = 32 };
            txtBox.Children.Add(titleTxt);
            txtBox.Children.Add(reasonTxt);
            dock.Children.Add(txtBox);

            strip.Child = dock;
            return strip;
        }

        private Border BuildMiniChatDrawer(
            out TextBlock headerTitle,
            out ScrollViewer scroll,
            out StackPanel messagesPanel,
            out Border noticeBar,
            out TextBlock noticeTxt,
            out TextBox inputBox,
            out TextBlock placeholder,
            out Button sendBtn)
        {
            Border drawer = new Border();
            drawer.Width = 430;
            drawer.Margin = new Thickness(0, 7, 0, 0);
            drawer.Background = Palette.GlassDrawer;
            drawer.BorderBrush = Palette.Hairline;
            drawer.BorderThickness = new Thickness(1);
            drawer.CornerRadius = new CornerRadius(16);
            drawer.Effect = new DropShadowEffect { BlurRadius = 20, ShadowDepth = 6, Opacity = 0.50, Color = Colors.Black };

            StackPanel col = new StackPanel { Orientation = Orientation.Vertical };

            // Header
            DockPanel hdr = new DockPanel { Margin = new Thickness(12, 9, 12, 9), LastChildFill = true };
            Button openWebBtn = CreatePillButton(10, Palette.SubtleFill, Palette.TextSecondary, new Thickness(8, 3, 8, 3), "เปิดหน้าเว็บเต็ม");
            openWebBtn.Content = new TextBlock { Text = "เปิดเว็บเต็ม ↗", FontSize = 10.5, FontWeight = FontWeights.Medium, Foreground = Palette.TextSecondary };
            openWebBtn.Click += delegate { OpenFullWebUI(); };
            DockPanel.SetDock(openWebBtn, Dock.Right);
            hdr.Children.Add(openWebBtn);

            headerTitle = new TextBlock
            {
                Text = "Malaria Overlay Chat",
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Foreground = Palette.TextPrimary,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            };
            hdr.Children.Add(headerTitle);
            col.Children.Add(hdr);
            col.Children.Add(new Border { Height = 1, Background = Palette.DividerBrush });

            // Scrollable Messages
            messagesPanel = new StackPanel { Orientation = Orientation.Vertical, Margin = new Thickness(11) };
            scroll = new ScrollViewer
            {
                Height = 310,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = messagesPanel
            };
            col.Children.Add(scroll);

            // Notice banner
            noticeTxt = new TextBlock { FontSize = 11, Foreground = Palette.Orange, TextWrapping = TextWrapping.Wrap };
            noticeBar = new Border
            {
                Background = Palette.OrangeBg,
                Padding = new Thickness(12, 5, 12, 5),
                Child = noticeTxt,
                Visibility = Visibility.Collapsed
            };
            col.Children.Add(noticeBar);

            col.Children.Add(new Border { Height = 1, Background = Palette.DividerBrush });

            // Input Row
            DockPanel inputRow = new DockPanel { Margin = new Thickness(10), LastChildFill = true };
            sendBtn = CreatePillButton(14, Palette.DisabledBg, Palette.White, new Thickness(0), "ส่งคำสั่ง");
            sendBtn.Width = 28;
            sendBtn.Height = 28;
            sendBtn.Margin = new Thickness(7, 0, 0, 0);
            sendBtn.Content = CreateIconPath(ICON_SEND_UP, Palette.White, 12);
            sendBtn.Click += delegate { SendChatMessageAsync(); };
            DockPanel.SetDock(sendBtn, Dock.Right);
            inputRow.Children.Add(sendBtn);

            Border inputShell = new Border
            {
                Background = Palette.SubtleFill,
                BorderBrush = Palette.Hairline,
                BorderThickness = new Thickness(0.9),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(9, 6, 9, 6)
            };
            Grid inputGrid = new Grid();
            placeholder = new TextBlock
            {
                Text = "พิมพ์สั่ง AI ต่อได้เลย (เช่น \"กดข้ามโฆษณา\")…",
                FontSize = 12,
                Foreground = Palette.TextSecondary,
                IsHitTestVisible = false,
                VerticalAlignment = VerticalAlignment.Center
            };
            inputBox = new TextBox
            {
                Background = Palette.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = Palette.TextPrimary,
                CaretBrush = Palette.White,
                SelectionBrush = Palette.EmeraldBg,
                FontSize = 12.5,
                FocusVisualStyle = null,
                VerticalContentAlignment = VerticalAlignment.Center
            };

            TextBlock phRef = placeholder;
            Button sendBtnRef = sendBtn;
            inputBox.TextChanged += delegate
            {
                bool empty = string.IsNullOrWhiteSpace(_inputBox.Text);
                phRef.Visibility = string.IsNullOrEmpty(_inputBox.Text) ? Visibility.Visible : Visibility.Collapsed;
                sendBtnRef.Background = (empty || _sending) ? Palette.DisabledBg : Palette.Emerald;
            };
            inputBox.PreviewMouseLeftButtonDown += delegate { FocusChatInput(); };
            inputBox.KeyDown += delegate(object s, KeyEventArgs ev)
            {
                if (ev.Key == Key.Enter && (Keyboard.Modifiers & ModifierKeys.Shift) == 0)
                {
                    ev.Handled = true;
                    SendChatMessageAsync();
                }
            };

            inputGrid.Children.Add(placeholder);
            inputGrid.Children.Add(inputBox);
            inputShell.Child = inputGrid;
            inputRow.Children.Add(inputShell);
            col.Children.Add(inputRow);

            drawer.Child = col;
            return drawer;
        }

        private void FocusChatInput()
        {
            ApplyWindowStyles(allowActivate: true);
            Activate();
            _inputBox.Focus();
            Keyboard.Focus(_inputBox);
        }

        private void OpenFullWebUI()
        {
            string target = _webUrl;
            if (_state.ConversationId > 0)
            {
                string sep = target.Contains("?") ? "&" : "?";
                target = target + sep + "id=" + _state.ConversationId.ToString();
            }
            try
            {
                Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
            }
            catch
            {
            }
        }

        // ── Network Polling & Control Actions ──

        private async void StartPollingLoop()
        {
            while (_pollRunning)
            {
                await FetchStateOnceAsync();
                bool fast = _state.Running || _chatExpanded || _state.PendingApprovals.Count > 0;
                int delayMs = fast ? 600 : (_state.Visible ? 1400 : 2200);
                try
                {
                    await Task.Delay(delayMs);
                }
                catch
                {
                    break;
                }
            }
        }

        private async Task FetchStateOnceAsync()
        {
            try
            {
                HttpResponseMessage resp = await _http.GetAsync(_controlPlaneUrl + "/api/computer-use/overlay/state");
                if (!resp.IsSuccessStatusCode)
                {
                    if (_state.Visible)
                    {
                        _state = OverlayState.CreateHidden();
                        SyncWindowLayout();
                    }
                    return;
                }
                string raw = await resp.Content.ReadAsStringAsync();
                OverlayState parsed = ParseStateJson(raw);

                if ((parsed.PendingApprovals.Count > 0 || parsed.WaitingForUser) && _minimized)
                {
                    _minimized = false;
                }
                _state = parsed;

                if (_state.Running && _state.StartedAtMs > 0)
                {
                    long nowMs = NowUnixMs();
                    _elapsedSeconds = (int)Math.Max(0, (nowMs - _state.StartedAtMs) / 1000);
                }
                else
                {
                    _elapsedSeconds = 0;
                }

                SyncWindowLayout();
            }
            catch
            {
                // Host bridge restarting — stay quiet
            }
        }

        private async void SendControlAsync(string action, long pendingId, string decision)
        {
            try
            {
                Dictionary<string, object> body = new Dictionary<string, object>();
                body["action"] = action;
                body["conversation_id"] = _state.ConversationId;
                if (pendingId > 0) body["pending_id"] = pendingId;
                if (!string.IsNullOrEmpty(decision)) body["decision"] = decision;
                string payload = _json.Serialize(body);
                StringContent content = new StringContent(payload, Encoding.UTF8, "application/json");
                await _http.PostAsync(_controlPlaneUrl + "/api/computer-use/overlay/control", content);
                await FetchStateOnceAsync();
            }
            catch
            {
            }
        }

        private async void SendChatMessageAsync()
        {
            string trimmed = (_inputBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(trimmed) || _sending) return;

            _sending = true;
            _sendBtn.Background = Palette.DisabledBg;
            string msg = trimmed;
            _inputBox.Text = "";
            SetNotice("");

            try
            {
                Dictionary<string, object> body = new Dictionary<string, object>();
                body["conversation_id"] = _state.ConversationId;
                body["message"] = msg;
                string payload = _json.Serialize(body);
                StringContent content = new StringContent(payload, Encoding.UTF8, "application/json");
                HttpResponseMessage resp = await _http.PostAsync(_controlPlaneUrl + "/api/computer-use/overlay/send", content);
                if (!resp.IsSuccessStatusCode)
                {
                    _inputBox.Text = msg;
                    SetNotice(string.Format("ส่งข้อความไม่สำเร็จ (HTTP {0})", (int)resp.StatusCode));
                }
                else
                {
                    await FetchStateOnceAsync();
                }
            }
            catch
            {
                _inputBox.Text = msg;
                SetNotice("เชื่อมต่อ ARTEX ไม่สำเร็จ");
            }
            finally
            {
                _sending = false;
                bool empty = string.IsNullOrWhiteSpace(_inputBox.Text);
                _sendBtn.Background = empty ? Palette.DisabledBg : Palette.Emerald;
            }
        }

        private void SetNotice(string text)
        {
            _noticeBanner = text ?? "";
            if (string.IsNullOrEmpty(_noticeBanner))
            {
                _noticeBar.Visibility = Visibility.Collapsed;
                _noticeTxt.Text = "";
            }
            else
            {
                _noticeTxt.Text = _noticeBanner;
                _noticeBar.Visibility = Visibility.Visible;
                string captured = _noticeBanner;
                DispatcherTimer clearTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.5) };
                clearTimer.Tick += delegate
                {
                    clearTimer.Stop();
                    if (_noticeBanner == captured) SetNotice("");
                };
                clearTimer.Start();
            }
        }

        // ── State -> UI Rendering & Layout ──

        private SolidColorBrush GetPhaseBrush()
        {
            switch (_state.StatusPhase)
            {
                case "acting":
                case "thinking":
                    return Palette.Emerald;
                case "waiting_approval":
                    return Palette.Amber;
                case "paused":
                    return Palette.Orange;
                default:
                    return Palette.TextSecondary;
            }
        }

        private void SyncWindowLayout()
        {
            if (!_state.Visible)
            {
                if (IsVisible) Hide();
                _glowWindow.Sync(false, "idle");
                return;
            }

            bool isActive = _state.StatusPhase != "idle";
            SolidColorBrush phaseBrush = GetPhaseBrush();

            // 1. Sync Screen-Share Glow Border
            bool shouldGlow = _state.OverlayGlow && isActive;
            _glowWindow.Sync(shouldGlow, _state.StatusPhase);

            // 2. Toggle minimized vs expanded pill
            _minimizedChip.Visibility = _minimized ? Visibility.Visible : Visibility.Collapsed;
            _pillBorder.Visibility = _minimized ? Visibility.Collapsed : Visibility.Visible;

            if (_minimized)
            {
                _minDot.Fill = phaseBrush;
                _minLabel.Text = isActive ? "Malaria AI" : "Host";
                _minElapsed.Text = _state.Running ? FormatElapsed(_elapsedSeconds) : "";
                _approvalStrip.Visibility = Visibility.Collapsed;
                _takeoverStrip.Visibility = Visibility.Collapsed;
                _chatDrawer.Visibility = Visibility.Collapsed;
            }
            else
            {
                _pillDot.Fill = phaseBrush;
                _pillPulseRing.Fill = phaseBrush;
                _pillPulseRing.Visibility = isActive ? Visibility.Visible : Visibility.Collapsed;
                _pillBorder.BorderBrush = isActive ? phaseBrush : Palette.Hairline;
                _pillBorder.BorderThickness = new Thickness(isActive ? 1.25 : 0.9);

                _activeInfoBox.Visibility = isActive ? Visibility.Visible : Visibility.Collapsed;
                _idleInfoBox.Visibility = isActive ? Visibility.Collapsed : Visibility.Visible;

                if (isActive)
                {
                    _phaseTitleTxt.Text = _state.StatusPhase == "paused"
                        ? "Takeover"
                        : (_state.StatusPhase == "waiting_approval" ? "รออนุมัติ" : "Malaria AI");
                    _phaseTitleTxt.Foreground = phaseBrush;
                    _stepBadge.Visibility = (_state.StepCount > 0 && _state.Running) ? Visibility.Visible : Visibility.Collapsed;
                    _stepTxt.Text = "#" + _state.StepCount.ToString();
                    _elapsedTxt.Text = _state.Running ? FormatElapsed(_elapsedSeconds) : "";
                    _statusLineTxt.Text = string.IsNullOrEmpty(_state.StatusText) ? "กำลังทำงาน…" : _state.StatusText;
                }

                // Chat toggle styling
                _chatBtn.Background = _chatExpanded ? Palette.EmeraldBg : Palette.SubtleFill;
                _chatBtnIcon.Fill = _chatExpanded ? Palette.Emerald : Palette.TextPrimary;
                _chatBtnLabel.Foreground = _chatExpanded ? Palette.Emerald : Palette.TextPrimary;
                _chatBtnLabel.Visibility = isActive ? Visibility.Collapsed : Visibility.Visible;

                // Pause / Resume button (using crisp geometric Pause icon!)
                bool showPause = _state.Running || _state.Paused;
                _pauseBtn.Visibility = showPause ? Visibility.Visible : Visibility.Collapsed;
                if (showPause)
                {
                    if (_state.Paused)
                    {
                        _pauseBtn.Background = Palette.Emerald;
                        _pauseBtnIcon.Data = Geometry.Parse(ICON_PLAY);
                        _pauseBtnIcon.Fill = Palette.White;
                        _pauseBtnLabel.Text = "ทำต่อ";
                        _pauseBtnLabel.Foreground = Palette.White;
                        _pauseBtn.ToolTip = "คืนการควบคุมให้ AI";
                    }
                    else
                    {
                        _pauseBtn.Background = Palette.Orange;
                        _pauseBtnIcon.Data = Geometry.Parse(ICON_PAUSE);
                        _pauseBtnIcon.Fill = Palette.White;
                        _pauseBtnLabel.Text = "Pause";
                        _pauseBtnLabel.Foreground = Palette.White;
                        _pauseBtn.ToolTip = "พัก AI ชั่วคราว (Pause / Takeover)";
                    }
                }

                // Stop button
                _stopBtn.Visibility = _state.Running ? Visibility.Visible : Visibility.Collapsed;

                // Inline approval strip OR Takeover Handoff strip (only when Mini-Chat is collapsed)
                if (_state.PendingApprovals.Count > 0 && !_chatExpanded)
                {
                    OverlayApproval ap = _state.PendingApprovals[0];
                    _stripApprovalId = ap.Id;
                    _approvalTitleTxt.Text = "ขออนุมัติคำสั่ง " + ap.ToolName;
                    _approvalReasonTxt.Text = string.IsNullOrEmpty(ap.Reason) ? ap.Preview : ap.Reason;
                    _approvalStrip.Visibility = Visibility.Visible;
                    _takeoverStrip.Visibility = Visibility.Collapsed;
                }
                else if (_state.Paused && (_state.WaitingForUser || !string.IsNullOrEmpty(_state.TakeoverReason)) && !_chatExpanded)
                {
                    _stripApprovalId = 0;
                    _approvalStrip.Visibility = Visibility.Collapsed;
                    _takeoverReasonTxt.Text = string.IsNullOrEmpty(_state.TakeoverReason)
                        ? "คุณสามารถคลิกหรือกรอกข้อมูลบนหน้าจอได้อิสระ เสร็จแล้วกด 'ทำต่อ' เพื่อให้ AI เดินงานต่อทันที"
                        : _state.TakeoverReason;
                    _takeoverStrip.Visibility = Visibility.Visible;
                }
                else
                {
                    _stripApprovalId = 0;
                    _approvalStrip.Visibility = Visibility.Collapsed;
                    _takeoverStrip.Visibility = Visibility.Collapsed;
                }

                // Mini-Chat drawer
                _chatDrawer.Visibility = _chatExpanded ? Visibility.Visible : Visibility.Collapsed;
                if (_chatExpanded)
                {
                    if (_state.ConversationId > 0)
                    {
                        string t = string.IsNullOrEmpty(_state.ConversationTitle) ? _state.AgentKey : _state.ConversationTitle;
                        _drawerHeaderTitle.Text = string.Format("Chat #{0} · {1}", _state.ConversationId, t);
                    }
                    else
                    {
                        _drawerHeaderTitle.Text = "Malaria Overlay Chat";
                    }
                    RenderChatMessagesIfChanged();
                }
            }

            if (!IsVisible) Show();
            ApplyWindowStyles(allowActivate: _chatExpanded);
            UpdateLayout();

            // Position cleanly at top-center on first show (or top-right when minimized)
            Rect wa = SystemParameters.WorkArea;
            double w = ActualWidth > 0 ? ActualWidth : 240;
            double h = ActualHeight > 0 ? ActualHeight : 56;
            if (!_positionedOnce)
            {
                _positionedOnce = true;
                Left = wa.Left + (wa.Width - w) / 2.0;
                Top = wa.Top + 8;
            }
            else if (_minimized)
            {
                Left = wa.Right - w - 14;
                Top = wa.Top + 8;
            }
            else
            {
                if (Left < wa.Left + 4) Left = wa.Left + 4;
                if (Left + w > wa.Right - 4) Left = Math.Max(wa.Left + 4, wa.Right - w - 4);
                if (Top < wa.Top + 2) Top = wa.Top + 2;
                if (Top + h > wa.Bottom - 4) Top = Math.Max(wa.Top + 4, wa.Bottom - h - 4);
            }
        }

        private void RenderChatMessagesIfChanged()
        {
            StringBuilder sig = new StringBuilder();
            sig.Append(_state.Messages.Count).Append('|');
            if (_state.Messages.Count > 0)
            {
                OverlayMessage last = _state.Messages[_state.Messages.Count - 1];
                sig.Append(last.Id).Append('|').Append(last.Summary.Length).Append('|');
            }
            sig.Append(_state.PendingApprovals.Count).Append('|');
            sig.Append(_state.Paused).Append('|').Append(_state.WaitingForUser).Append('|').Append(_state.TakeoverReason).Append('|');
            sig.Append(_state.Running).Append('|').Append(_state.StatusText).Append('|');
            sig.Append(_state.LiveText.Length).Append('|').Append(_state.LiveThinking.Length);

            string newSig = sig.ToString();
            if (newSig == _lastRenderSignature) return;
            _lastRenderSignature = newSig;

            _messagesPanel.Children.Clear();

            if (_state.Messages.Count == 0 && !_state.Running)
            {
                _messagesPanel.Children.Add(new TextBlock
                {
                    Text = "พิมพ์คำสั่งให้ Malaria AI คุมหน้าจอ Windows ได้จากตรงนี้เลย",
                    FontSize = 11.5,
                    Foreground = Palette.TextSecondary,
                    TextAlignment = TextAlignment.Center,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(16, 40, 16, 40)
                });
            }

            long latestId = 0;
            for (int i = 0; i < _state.Messages.Count; i++)
            {
                OverlayMessage m = _state.Messages[i];
                latestId = m.Id;
                _messagesPanel.Children.Add(CreateMessageElement(m));
            }

            for (int i = 0; i < _state.PendingApprovals.Count; i++)
            {
                _messagesPanel.Children.Add(CreateApprovalCard(_state.PendingApprovals[i]));
            }

            if (_state.Paused && (_state.WaitingForUser || !string.IsNullOrEmpty(_state.TakeoverReason)))
            {
                _messagesPanel.Children.Add(CreateTakeoverCard());
            }

            _inputPlaceholder.Text = (_state.Paused && _state.WaitingForUser)
                ? "กรอกเสร็จแล้ว พิมพ์บอก AI เพื่อทำต่อได้เลย…"
                : "พิมพ์สั่ง AI ต่อได้เลย (เช่น \"กดข้ามโฆษณา\")…";

            if (_state.Running)
            {
                StackPanel liveBox = new StackPanel { Orientation = Orientation.Vertical, Margin = new Thickness(0, 4, 0, 2) };
                liveBox.Children.Add(new TextBlock
                {
                    Text = "● " + _state.StatusText,
                    FontSize = 11,
                    FontWeight = FontWeights.Medium,
                    Foreground = GetPhaseBrush()
                });
                if (!string.IsNullOrEmpty(_state.LiveText))
                {
                    liveBox.Children.Add(new Border
                    {
                        Margin = new Thickness(0, 4, 18, 0),
                        Padding = new Thickness(10, 6, 10, 6),
                        Background = Palette.SubtleFill,
                        CornerRadius = new CornerRadius(10),
                        Child = new TextBlock { Text = _state.LiveText, FontSize = 12, Foreground = Palette.TextPrimary, TextWrapping = TextWrapping.Wrap }
                    });
                }
                else if (!string.IsNullOrEmpty(_state.LiveThinking))
                {
                    liveBox.Children.Add(new TextBlock
                    {
                        Text = _state.LiveThinking,
                        FontSize = 10.5,
                        FontStyle = FontStyles.Italic,
                        Foreground = Palette.TextSecondary,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(2, 3, 0, 0)
                    });
                }
                _messagesPanel.Children.Add(liveBox);
            }

            if (latestId != _lastMessageId || _state.Running)
            {
                _lastMessageId = latestId;
                _chatScroll.ScrollToEnd();
            }
        }

        private UIElement CreateMessageElement(OverlayMessage msg)
        {
            if (msg.Kind == "user")
            {
                // Translucent neutral gray bubble (ZERO blue!)
                Border b = new Border
                {
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Margin = new Thickness(44, 0, 0, 7),
                    Padding = new Thickness(10, 7, 10, 7),
                    Background = Palette.UserBubbleFill,
                    BorderBrush = Palette.Hairline,
                    BorderThickness = new Thickness(0.8),
                    CornerRadius = new CornerRadius(12),
                    Child = new TextBlock
                    {
                        Text = msg.Summary,
                        FontSize = 12,
                        FontWeight = FontWeights.Medium,
                        Foreground = Palette.TextPrimary,
                        TextWrapping = TextWrapping.Wrap
                    }
                };
                return b;
            }
            if (msg.Kind == "tool_use")
            {
                Border b = new Border
                {
                    HorizontalAlignment = HorizontalAlignment.Left,
                    Margin = new Thickness(0, 0, 12, 6),
                    Padding = new Thickness(8, 4, 8, 4),
                    Background = Palette.SubtleFill,
                    CornerRadius = new CornerRadius(8),
                    Child = new TextBlock
                    {
                        Text = "▸ " + msg.Summary,
                        FontSize = 10.5,
                        FontFamily = new FontFamily("Consolas"),
                        Foreground = Palette.TextSecondary,
                        TextWrapping = TextWrapping.Wrap
                    }
                };
                return b;
            }
            if (msg.Kind == "thinking")
            {
                return new TextBlock
                {
                    Text = msg.Summary,
                    FontSize = 10.5,
                    FontStyle = FontStyles.Italic,
                    Foreground = Palette.TextSecondary,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(4, 0, 8, 6)
                };
            }

            return new Border
            {
                HorizontalAlignment = HorizontalAlignment.Left,
                Margin = new Thickness(0, 0, 24, 7),
                Padding = new Thickness(10, 7, 10, 7),
                Background = msg.IsError ? Palette.CrimsonBg : Palette.SubtleFill,
                CornerRadius = new CornerRadius(12),
                Child = new TextBlock
                {
                    Text = msg.Summary,
                    FontSize = 12,
                    Foreground = msg.IsError ? Palette.Crimson : Palette.TextPrimary,
                    TextWrapping = TextWrapping.Wrap
                }
            };
        }

        private UIElement CreateApprovalCard(OverlayApproval ap)
        {
            long apId = ap.Id;
            Border card = new Border
            {
                Margin = new Thickness(0, 2, 0, 8),
                Padding = new Thickness(9),
                Background = Palette.AmberBg,
                BorderBrush = Palette.AmberBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10)
            };
            StackPanel sp = new StackPanel { Orientation = Orientation.Vertical };
            sp.Children.Add(new TextBlock
            {
                Text = "รออนุมัติ: " + ap.ToolName,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = Palette.Amber
            });
            if (!string.IsNullOrEmpty(ap.Reason))
            {
                sp.Children.Add(new TextBlock
                {
                    Text = ap.Reason,
                    FontSize = 11,
                    Foreground = Palette.TextSecondary,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 0)
                });
            }
            if (!string.IsNullOrEmpty(ap.Preview))
            {
                sp.Children.Add(new TextBlock
                {
                    Text = ap.Preview,
                    FontSize = 10,
                    FontFamily = new FontFamily("Consolas"),
                    Foreground = Palette.TextSecondary,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 0)
                });
            }
            StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 7, 0, 0) };
            Button deny = CreatePillButton(10, Palette.CrimsonBg, Palette.Crimson, new Thickness(10, 4, 10, 4), "ปฏิเสธ");
            deny.Content = new TextBlock { Text = "ปฏิเสธ", FontSize = 11, FontWeight = FontWeights.Medium, Foreground = Palette.Crimson };
            deny.Click += delegate { SendControlAsync("decide", apId, "denied"); };

            Button allow = CreatePillButton(10, Palette.Emerald, Palette.White, new Thickness(12, 4, 12, 4), "อนุมัติให้รัน");
            allow.Margin = new Thickness(7, 0, 0, 0);
            allow.Content = new TextBlock { Text = "อนุมัติให้รัน", FontSize = 11, FontWeight = FontWeights.SemiBold, Foreground = Palette.White };
            allow.Click += delegate { SendControlAsync("decide", apId, "allowed"); };

            btns.Children.Add(deny);
            btns.Children.Add(allow);
            sp.Children.Add(btns);
            card.Child = sp;
            return card;
        }

        private UIElement CreateTakeoverCard()
        {
            Border card = new Border
            {
                Margin = new Thickness(0, 2, 0, 8),
                Padding = new Thickness(10),
                Background = Palette.OrangeBg,
                BorderBrush = Palette.Orange,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10)
            };
            StackPanel sp = new StackPanel { Orientation = Orientation.Vertical };
            sp.Children.Add(new TextBlock
            {
                Text = "AI กำลังรอคุณดำเนินการ (Takeover)",
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Foreground = Palette.Orange
            });
            sp.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(_state.TakeoverReason)
                    ? "คุณสามารถคลิกหรือกรอกข้อมูลบนหน้าจอได้อิสระ เสร็จแล้วกด 'ทำต่อ' หรือพิมพ์ข้อความด้านล่างเพื่อส่งหน้าจอล่าสุดให้ AI เดินงานต่อทันที"
                    : _state.TakeoverReason,
                FontSize = 11.5,
                Foreground = Palette.TextSecondary,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 4, 0, 0)
            });
            StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
            Button resume = CreatePillButton(11, Palette.Emerald, Palette.White, new Thickness(12, 5, 12, 5), "เสร็จแล้ว — ให้ AI ทำต่อ");
            resume.Content = new TextBlock { Text = "▶ เสร็จแล้ว · ให้ AI ทำต่อ", FontSize = 11.5, FontWeight = FontWeights.SemiBold, Foreground = Palette.White };
            resume.Click += delegate { SendControlAsync("resume", 0, null); };
            btns.Children.Add(resume);
            if (_state.Running)
            {
                Button stop = CreatePillButton(11, Palette.CrimsonBg, Palette.Crimson, new Thickness(10, 5, 10, 5), "หยุดงาน");
                stop.Margin = new Thickness(7, 0, 0, 0);
                stop.Content = new TextBlock { Text = "หยุดงาน", FontSize = 11, FontWeight = FontWeights.Medium, Foreground = Palette.Crimson };
                stop.Click += delegate { SendControlAsync("stop", 0, null); };
                btns.Children.Add(stop);
            }
            sp.Children.Add(btns);
            card.Child = sp;
            return card;
        }

        // ── Safe JSON Parsing (zero external dependencies) ──

        private OverlayState ParseStateJson(string raw)
        {
            OverlayState st = OverlayState.CreateHidden();
            Dictionary<string, object> root = _json.DeserializeObject(raw) as Dictionary<string, object>;
            if (root == null) return st;

            st.Visible = GetBool(root, "visible", false);
            st.Enabled = GetBool(root, "enabled", false);
            st.Mode = GetStr(root, "mode", "browser");
            st.OverlayEnabled = GetBool(root, "overlay_enabled", true);
            st.OverlayGlow = GetBool(root, "overlay_glow", true);
            st.ConversationId = GetLong(root, "conversation_id", 0);
            st.ConversationTitle = GetStr(root, "conversation_title", "");
            st.AgentKey = GetStr(root, "agent_key", "auto");
            st.Running = GetBool(root, "running", false);
            st.Paused = GetBool(root, "paused", false);
            st.WaitingForUser = GetBool(root, "waiting_for_user", false);
            st.TakeoverReason = GetStr(root, "takeover_reason", "");
            st.StartedAtMs = GetLong(root, "started_at_ms", 0);
            st.StatusPhase = GetStr(root, "status_phase", "idle");
            st.StatusText = GetStr(root, "status_text", "Host Windows พร้อมใช้งาน");
            st.StepCount = (int)GetLong(root, "step_count", 0);
            st.LiveThinking = GetStr(root, "live_thinking", "");
            st.LiveText = GetStr(root, "live_text", "");
            st.ToolPreparing = GetStr(root, "tool_preparing", "");

            object apObj;
            if (root.TryGetValue("pending_approvals", out apObj) && apObj is IEnumerable)
            {
                foreach (object item in (IEnumerable)apObj)
                {
                    Dictionary<string, object> d = item as Dictionary<string, object>;
                    if (d == null) continue;
                    OverlayApproval a = new OverlayApproval();
                    a.Id = GetLong(d, "id", 0);
                    a.ToolName = GetStr(d, "tool_name", "");
                    a.Reason = GetStr(d, "reason", "");
                    a.Preview = GetStr(d, "preview", "");
                    st.PendingApprovals.Add(a);
                }
            }

            object msgObj;
            if (root.TryGetValue("messages", out msgObj) && msgObj is IEnumerable)
            {
                foreach (object item in (IEnumerable)msgObj)
                {
                    Dictionary<string, object> d = item as Dictionary<string, object>;
                    if (d == null) continue;
                    OverlayMessage m = new OverlayMessage();
                    m.Id = GetLong(d, "id", 0);
                    m.Kind = GetStr(d, "kind", "");
                    m.Tool = GetStr(d, "tool", "");
                    m.IsError = GetBool(d, "is_error", false);
                    m.Summary = GetStr(d, "summary", "");
                    m.CreatedMs = GetLong(d, "created_ms", 0);
                    st.Messages.Add(m);
                }
            }
            return st;
        }

        private static bool GetBool(Dictionary<string, object> d, string key, bool defVal)
        {
            object v;
            if (d.TryGetValue(key, out v) && v != null)
            {
                if (v is bool) return (bool)v;
                bool parsed;
                if (bool.TryParse(v.ToString(), out parsed)) return parsed;
            }
            return defVal;
        }

        private static long GetLong(Dictionary<string, object> d, string key, long defVal)
        {
            object v;
            if (d.TryGetValue(key, out v) && v != null)
            {
                if (v is int) return (int)v;
                if (v is long) return (long)v;
                if (v is double) return (long)(double)v;
                long parsed;
                if (long.TryParse(v.ToString(), out parsed)) return parsed;
            }
            return defVal;
        }

        private static string GetStr(Dictionary<string, object> d, string key, string defVal)
        {
            object v;
            if (d.TryGetValue(key, out v) && v != null)
            {
                return v.ToString();
            }
            return defVal;
        }
    }

    // ── Single-Instance Entry Point ──

    internal static class Program
    {
        [STAThread]
        public static void Main(string[] args)
        {
            bool createdNew;
            using (System.Threading.Mutex mutex = new System.Threading.Mutex(true, "Local\\ProjectMalariaFloatingOverlayMutex", out createdNew))
            {
                if (!createdNew)
                {
                    return;
                }
                Win32Native.EnablePerMonitorDpi();
                Application app = new Application();
                app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                GlowBorderWindow glow = new GlowBorderWindow();
                OverlayControlWindow overlay = new OverlayControlWindow(glow);
                // Keep hidden initially until /overlay/state returns visible=true
                overlay.Hide();
                app.Run();
            }
        }
    }
}
