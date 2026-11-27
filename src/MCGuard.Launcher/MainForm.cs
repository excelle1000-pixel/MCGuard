using System.Diagnostics;
using MCGuard.Shared;

namespace MCGuard.Launcher;

public sealed class MainForm : Form
{
    private readonly TextBox _mcDir = new() { Dock = DockStyle.Fill };
    private readonly ComboBox _version = new() { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly TextBox _java = new() { Dock = DockStyle.Fill };
    private readonly TextBox _player = new() { Dock = DockStyle.Fill };
    private readonly NumericUpDown _ram = new()
    {
        Dock = DockStyle.Fill, Minimum = 512, Maximum = 65536, Increment = 512, Value = 4096,
    };
    private readonly RichTextBox _log = new()
    {
        Dock = DockStyle.Fill,
        ReadOnly = true,
        BackColor = Color.FromArgb(16, 16, 18),
        ForeColor = Color.Gainsboro,
        BorderStyle = BorderStyle.FixedSingle,
        Font = new Font("Consolas", 9f),
    };
    private readonly Button _browse = new() { Text = "Browse...", AutoSize = true };
    private readonly Button _refresh = new() { Text = "Rescan", AutoSize = true };
    private readonly Button _launch = new() { Text = "Launch guarded", AutoSize = true, Padding = new Padding(8, 2, 8, 2) };
    private readonly Button _stop = new() { Text = "Stop", AutoSize = true, Enabled = false };
    private readonly Label _status = new() { Text = "Idle", AutoSize = true, ForeColor = Color.DimGray, Anchor = AnchorStyles.Left };

    private GuardianClient? _client;
    private bool _launching;
    private bool _autoLaunched;
    private string? _runtimeStage;
    private readonly LaunchOptions _options;
    private readonly string _logDirectory = Path.Combine(AppContext.BaseDirectory, "logs");
    private readonly string _logFile = Path.Combine(AppContext.BaseDirectory, "logs", "launcher.log");

    public MainForm(LaunchOptions? options = null)
    {
        _options = options ?? new LaunchOptions();
        BuildUi();

        _browse.Click += (_, _) => Browse();
        _refresh.Click += (_, _) => RefreshVersions();
        _launch.Click += OnLaunchClick;
        _stop.Click += async (_, _) => await StopAsync();
        FormClosing += OnFormClosing;
        Shown += async (_, _) =>
        {
            ApplyOptions();
            RefreshVersions();
            SelectRequestedVersion();
            Log("MCGuard ready. The game will not start without the guardian.");
            Log($"options: auto={_options.Auto}, version={_options.Version ?? "(none)"}, " +
                $"folder={_mcDir.Text}, java={_java.Text}");

            if (MaybeOfferElevatedFallback())
            {
                Close();
                return;
            }

            if (_options.Auto && !_autoLaunched)
            {
                _autoLaunched = true;
                await LaunchAsync();
            }
        };
    }

    private bool MaybeOfferElevatedFallback()
    {
        if (_options.ElevatedFallback)
        {
            Log(KernelProbe.IsElevated()
                ? "elevated supervisor fallback active; guardian and game inherit the elevated token."
                : "warning: --elevated-fallback was supplied but this process is not elevated.");
            return false;
        }

        if (KernelProbe.IsElevated())
        {
            Log("elevated session: elevated supervisor fallback is already active.");
            return false;
        }

        if (KernelProbe.IsAvailable())
        {
            Log("kernel device found; elevation fallback not required.");
            return false;
        }

        Log("kernel protection unavailable: MCGuardKernel.sys is not loaded.");
        var answer = MessageBox.Show(
            "Kernel protection is unavailable because MCGuardKernel.sys is not loaded.\n\n" +
            "Start the elevated supervisor fallback now?\n\n" +
            "This shows a UAC prompt and runs the guardian and game with the elevated token. " +
            "It is a fallback, not a signed LocalSystem service. Overlay injection from " +
            "Discord/Medal may be blocked by integrity levels.\n\n" +
            "To use kernel protection instead, install the packaged driver from " +
            "driver\\install.ps1 after enabling test signing (see driver\\status.ps1).",
            "MCGuard - kernel protection unavailable",
            MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button1);

        if (answer != DialogResult.Yes)
        {
            Log("elevated fallback declined; continuing with user-mode checks only.");
            return false;
        }

        if (RelaunchElevated())
            return true;

        Log("elevated fallback was cancelled or failed; continuing with user-mode checks only.");
        return false;
    }

    private bool RelaunchElevated()
    {
        try
        {
            var args = Environment.GetCommandLineArgs()
                .Skip(1)
                .Where(a => !a.Equals("--elevated-fallback", StringComparison.OrdinalIgnoreCase))
                .Append("--elevated-fallback")
                .Select(QuoteArgument);

            var startInfo = new ProcessStartInfo(Application.ExecutablePath)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory,
                Arguments = string.Join(" ", args),
            };

            return Process.Start(startInfo) is not null;
        }
        catch (Exception ex)
        {
            Log("elevation failed: " + ex.Message);
            return false;
        }
    }

    private static string QuoteArgument(string value) =>
        "\"" + value.Replace("\"", "\\\"") + "\"";

    private void ApplyOptions()
    {
        if (!string.IsNullOrWhiteSpace(_options.Directory))
            _mcDir.Text = _options.Directory!;
        if (!string.IsNullOrWhiteSpace(_options.Java))
            _java.Text = _options.Java!;
        if (!string.IsNullOrWhiteSpace(_options.User))
            _player.Text = _options.User!;
        if (_options.RamMb is { } ram)
            _ram.Value = Math.Clamp(ram, (int)_ram.Minimum, (int)_ram.Maximum);
    }

    private void SelectRequestedVersion()
    {
        if (string.IsNullOrWhiteSpace(_options.Version))
            return;

        var wanted = _options.Version!;
        for (var i = 0; i < _version.Items.Count; i++)
        {
            if (string.Equals(_version.Items[i]?.ToString(), wanted, StringComparison.OrdinalIgnoreCase))
            {
                _version.SelectedIndex = i;
                return;
            }
        }

        Log($"warning: requested version '{wanted}' not found; using the first installed version.");
    }

    private void BuildUi()
    {
        Text = "MCGuard - guarded Minecraft launcher";
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(980, 640);
        MinimumSize = new Size(780, 480);

        _mcDir.Text = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), ".minecraft");
        _java.Text = JavaLocator.Find() ?? "javaw.exe";
        _player.Text = Environment.UserName;

        var fields = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 3,
            Padding = new Padding(10, 10, 10, 0),
        };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        AddRow(fields, 0, "Minecraft folder", _mcDir, _browse);
        AddRow(fields, 1, "Version", _version, _refresh);
        AddRow(fields, 2, "Java (javaw.exe)", _java, null);
        AddRow(fields, 3, "Username", _player, null);
        AddRow(fields, 4, "Memory (MB)", _ram, null);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            Padding = new Padding(10, 6, 10, 6),
            WrapContents = false,
        };
        buttons.Controls.Add(_launch);
        buttons.Controls.Add(_stop);
        buttons.Controls.Add(_status);

        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.Controls.Add(fields, 0, 0);
        root.Controls.Add(buttons, 0, 1);
        root.Controls.Add(_log, 0, 2);
        Controls.Add(root);

        _log.Margin = new Padding(10, 0, 10, 10);
        _status.Margin = new Padding(12, 8, 0, 0);
    }

    private static void AddRow(TableLayoutPanel grid, int row, string label, Control input, Control? trailing)
    {
        grid.RowCount = row + 1;
        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(new Label
        {
            Text = label,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 8, 6, 8),
        }, 0, row);

        input.Margin = new Padding(0, 5, 6, 5);
        grid.Controls.Add(input, 1, row);

        if (trailing is not null)
        {
            trailing.Margin = new Padding(0, 3, 0, 3);
            grid.Controls.Add(trailing, 2, row);
        }
    }

    private void Browse()
    {
        using var dialog = new FolderBrowserDialog
        {
            Description = "Select your .minecraft folder",
            SelectedPath = _mcDir.Text,
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _mcDir.Text = dialog.SelectedPath;
            RefreshVersions();
        }
    }

    private void RefreshVersions()
    {
        _version.Items.Clear();
        try
        {
            var versionsDir = Path.Combine(_mcDir.Text.Trim(), "versions");
            if (Directory.Exists(versionsDir))
            {
                // Version JSONs live inside versions/<id>/<id>.json, not at the root.
                foreach (var dir in Directory.GetDirectories(versionsDir)
                             .OrderByDescending(d => Path.GetFileName(d) ?? d, StringComparer.OrdinalIgnoreCase))
                {
                    var id = Path.GetFileName(dir);
                    if (File.Exists(Path.Combine(dir, id + ".json")))
                        _version.Items.Add(id);
                }
            }
        }
        catch (Exception ex)
        {
            Log("Version scan failed: " + ex.Message);
        }

        if (_version.Items.Count > 0)
        {
            _version.SelectedIndex = 0;
        }
        else
        {
            Log("No installed versions found. Pick the folder that contains 'versions'.");
        }
    }

    private async void OnLaunchClick(object? sender, EventArgs e) => await LaunchAsync();

    private async Task LaunchAsync()
    {
        if (_client is not null || _launching)
            return;

        _launching = true;
        _launch.Enabled = false;
        try
        {
            var mcDir = _mcDir.Text.Trim();
            var version = _version.SelectedItem?.ToString();

            if (string.IsNullOrEmpty(version))
            {
                Log("ERROR: no version selected.");
                return;
            }
            if (!Directory.Exists(mcDir))
            {
                Log("ERROR: Minecraft folder does not exist.");
                return;
            }

            Log($"launch target: version={version}, folder={mcDir}");
            if (_options.TestFlagIgnored)
            {
                Log("warning: test-only flags (--allow-attach/--no-camouflage) ignored; " +
                    "set MCGUARD_DEV=1 only for a development session.");
            }
            if (!SelfIntegrity.Report(AppContext.BaseDirectory, Log))
            {
                Log("ERROR: installation integrity check failed; refusing to launch.");
                return;
            }

            var plan = VanillaLaunchBuilder.Build(
                mcDir, version!, _java.Text.Trim(), _player.Text.Trim(), (int)_ram.Value,
                disableAttachMechanism: !_options.AllowAttach,
                camouflage: !_options.NoCamouflage);
            _runtimeStage = plan.RuntimeStagingDirectory;

            if (_options.AllowAttach)
            {
                Log("WARNING: attach mechanism ENABLED for testing. JVMTI attach will be " +
                    "detected by the guardian rather than refused.");
            }

            if (plan.RuntimeStagingDirectory is not null)
                Log($"camouflage: staged runtime {plan.RuntimeStagingDirectory}");

            Log($"plan: java={plan.JavaPath}, cmdline={plan.Arguments.Length} chars, " +
                $"cwd={plan.WorkingDirectory}, warnings={plan.Warnings.Count}");

            foreach (var warning in plan.Warnings)
                Log("warning: " + warning);

            var client = new GuardianClient(Log);
            client.EventReceived += OnGuardianEvent;
            client.GuardianExited += code =>
            {
                if (IsHandleCreated)
                    BeginInvoke(new Action(() => OnGuardianExit(code)));
            };
            _client = client;

            Log($"Starting guardian, then launching {version} ...");
            await client.StartAsync(plan);

            _status.Text = KernelProbe.IsElevated() ? "GUARDED (elevated)" : "GUARDED";
            _status.ForeColor = KernelProbe.IsElevated() ? Color.DarkOrange : Color.SeaGreen;
            _stop.Enabled = true;
        }
        catch (Exception ex)
        {
            Log("ERROR: " + ex.Message);
            await StopAsync();
        }
        finally
        {
            _launching = false;
            if (_client is null)
                _launch.Enabled = true;
        }
    }

    private void OnGuardianEvent(GuardEventMessage message)
    {
        if (!IsHandleCreated || IsDisposed)
            return;

        try
        {
            BeginInvoke(new Action(() =>
            {
                var detail = string.IsNullOrEmpty(message.Detail) ? "" : $" - {message.Detail}";
                Log($"[{message.Severity}] {message.Check}: {message.Message}{detail}");

                if (message.Check == "kernel" &&
                    message.Message.StartsWith("Kernel protection:", StringComparison.OrdinalIgnoreCase))
                {
                    var active = message.Message.Contains("Active", StringComparison.OrdinalIgnoreCase);
                    _status.Text = active
                        ? "GUARDED"
                        : KernelProbe.IsElevated() ? "GUARDED (elevated)" : "GUARDED (user-mode)";
                    _status.ForeColor = active ? Color.SeaGreen : Color.DarkOrange;
                }

                if (MCGuard.Shared.Severity.IsViolation(message.Severity))
                {
                    _status.Text = "VIOLATION";
                    _status.ForeColor = Color.Firebrick;
                }
            }));
        }
        catch (InvalidOperationException)
        {
            // form closing
        }
    }

    private void OnGuardianExit(int exitCode)
    {
        Log($"Guardian exited (code {exitCode}).");
        _client = null;
        _launch.Enabled = true;
        _stop.Enabled = false;
        _status.Text = "Stopped";
        _status.ForeColor = Color.DimGray;
        CleanupRuntime();
    }

    private void CleanupRuntime()
    {
        var stage = _runtimeStage;
        _runtimeStage = null;
        if (string.IsNullOrEmpty(stage))
            return;
        try { Directory.Delete(stage, recursive: true); } catch { /* locked until exit */ }
    }

    private async Task StopAsync()
    {
        var client = _client;
        _client = null;

        if (client is not null)
        {
            try { await client.StopAsync(); }
            catch (Exception ex) { Log("stop: " + ex.Message); }
            await client.DisposeAsync();
        }

        _launch.Enabled = true;
        _stop.Enabled = false;
        if (_status.Text != "VIOLATION")
        {
            _status.Text = "Idle";
            _status.ForeColor = Color.DimGray;
        }
        CleanupRuntime();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        var client = _client;
        _client = null;
        if (client is null)
        {
            CleanupRuntime();
            return;
        }

        try { client.StopAsync().Wait(3_000); } catch { }
        try { client.DisposeAsync().AsTask().Wait(1_000); } catch { }
        CleanupRuntime();
    }

    private void Log(string message)
    {
        var line = $"[{DateTime.Now:HH:mm:ss}] {message}";

        try
        {
            Directory.CreateDirectory(_logDirectory);
            File.AppendAllText(_logFile, line + Environment.NewLine);
        }
        catch
        {
            // Logging must never take the UI down.
        }

        AppendToUi(line);
    }

    private void AppendToUi(string line)
    {
        if (_log.IsDisposed)
            return;

        if (_log.InvokeRequired)
        {
            _log.BeginInvoke(new Action(() => AppendToUi(line)));
            return;
        }

        _log.AppendText(line + Environment.NewLine);
        _log.SelectionStart = _log.TextLength;
        _log.ScrollToCaret();
    }
}
