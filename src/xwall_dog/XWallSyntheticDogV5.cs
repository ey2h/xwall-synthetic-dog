using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

namespace XWallVirtualDog
{
    public class DogForm : Form
    {
        private const string AppTitle = "XWALL 合成狗 v5 · 1201新版适配单文件";
        private readonly string baseDir;
        private readonly string configPath;
        private readonly string startupTarget;
        private string originalDir;
        private string xwallPath;
        private string xstrcalPath;
        private Label lblXWallPath;
        private Label lblXStrCalPath;
        private Button btnXWall;
        private Button btnXStrCal;
        private Button btnDir;
        private Button btnLog;
        private Button btnExit;
        private Label lblStatus;

        public DogForm(string cliTarget)
        {
            baseDir = AppDomain.CurrentDomain.BaseDirectory;
            configPath = Path.Combine(baseDir, "virtualdog.ini");
            startupTarget = cliTarget;
            originalDir = @"C:\Program Files\HWKSoft\XWall";
            LoadConfig();
            BuildUi();
            UpdatePaths();
            Shown += delegate
            {
                if (!string.IsNullOrEmpty(startupTarget))
                {
                    string name = Path.GetFileName(startupTarget);
                    StartTarget(startupTarget, name, true);
                }
            };
        }

        private void LoadConfig()
        {
            try
            {
                if (!File.Exists(configPath)) return;
                foreach (string raw in File.ReadAllLines(configPath))
                {
                    string line = raw.Trim();
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim();
                    string val = line.Substring(eq + 1).Trim().Trim('"');
                    if (key.Equals("original_dir", StringComparison.OrdinalIgnoreCase) && Directory.Exists(val))
                        originalDir = val;
                }
            }
            catch { }
        }

        private void SaveConfig()
        {
            try { File.WriteAllLines(configPath, new string[] { "original_dir=" + originalDir }); }
            catch (Exception ex)
            {
                MessageBox.Show(this, "无法保存原版目录：\r\n" + ex.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private Panel BuildCard(string title, string description, string buttonText, Color accent, int y, out Label pathLabel, out Button button)
        {
            Panel card = new Panel();
            card.BackColor = Color.White;
            card.BorderStyle = BorderStyle.FixedSingle;
            card.Bounds = new Rectangle(24, y, 672, 112);
            Controls.Add(card);

            Label lblTitle = new Label();
            lblTitle.Text = title;
            lblTitle.Font = new Font("Microsoft YaHei UI", 11.5F, FontStyle.Bold);
            lblTitle.ForeColor = Color.FromArgb(24, 45, 68);
            lblTitle.AutoSize = true;
            lblTitle.Location = new Point(18, 12);
            card.Controls.Add(lblTitle);

            Label lblDesc = new Label();
            lblDesc.Text = description;
            lblDesc.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);
            lblDesc.ForeColor = Color.FromArgb(95, 110, 128);
            lblDesc.AutoSize = true;
            lblDesc.Location = new Point(19, 43);
            card.Controls.Add(lblDesc);

            pathLabel = new Label();
            pathLabel.Text = "";
            pathLabel.Font = new Font("Consolas", 9.25F, FontStyle.Regular);
            pathLabel.ForeColor = Color.FromArgb(55, 72, 92);
            pathLabel.AutoEllipsis = true;
            pathLabel.Bounds = new Rectangle(18, 75, 490, 23);
            card.Controls.Add(pathLabel);

            button = new Button();
            button.Text = buttonText;
            button.Font = new Font("Microsoft YaHei UI", 10.5F, FontStyle.Bold);
            button.ForeColor = Color.White;
            button.BackColor = accent;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.UseVisualStyleBackColor = false;
            button.Bounds = new Rectangle(526, 27, 128, 58);
            button.Cursor = Cursors.Hand;
            card.Controls.Add(button);
            return card;
        }

        private Button MakeSmallButton(string text, int x, int width)
        {
            Button b = new Button();
            b.Text = text;
            b.Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);
            b.ForeColor = Color.FromArgb(35, 55, 80);
            b.BackColor = Color.White;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderColor = Color.FromArgb(185, 196, 210);
            b.FlatAppearance.BorderSize = 1;
            b.UseVisualStyleBackColor = false;
            b.Bounds = new Rectangle(x, 414, width, 32);
            b.Cursor = Cursors.Hand;
            Controls.Add(b);
            return b;
        }

        private void BuildUi()
        {
            Text = AppTitle;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(720, 462);
            BackColor = Color.FromArgb(243, 247, 251);
            Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Regular);
            Icon = SystemIcons.Application;
            try { Text += ""; } catch { }

            Panel header = new Panel();
            header.BackColor = Color.FromArgb(25, 55, 88);
            header.Bounds = new Rectangle(0, 0, 720, 72);
            Controls.Add(header);

            Label title = new Label();
            title.Text = AppTitle;
            title.ForeColor = Color.White;
            title.Font = new Font("Microsoft YaHei UI", 17F, FontStyle.Bold);
            title.AutoSize = true;
            title.Location = new Point(23, 10);
            header.Controls.Add(title);

            Label sub = new Label();
            sub.Text = "原版按需运行 · 不复制原版文件 · 已启用进程级联网隔离";
            sub.ForeColor = Color.FromArgb(207, 225, 241);
            sub.Font = new Font("Microsoft YaHei UI", 9.25F, FontStyle.Regular);
            sub.AutoSize = true;
            sub.Location = new Point(26, 46);
            header.Controls.Add(sub);

            Label section = new Label();
            section.Text = "已挂载的原版程序（每项都有独立启动按钮）";
            section.Font = new Font("Microsoft YaHei UI", 9.25F, FontStyle.Bold);
            section.ForeColor = Color.FromArgb(58, 79, 102);
            section.AutoSize = true;
            section.Location = new Point(26, 86);
            Controls.Add(section);

            BuildCard("XWall.exe  ·  幕墙工程软件", "豪沃克幕墙工程软件 XWALL — 主程序、计算书与输出", "启动 XWall ▶",
                Color.FromArgb(30, 100, 170), 112, out lblXWallPath, out btnXWall);
            btnXWall.Click += delegate { StartTarget(xwallPath, "XWall", true); };

            BuildCard("XStrCal.exe  ·  结构计算", "豪沃克结构计算 XStructCalc — 标准版平面结构有限元", "启动 XStrCal ▶",
                Color.FromArgb(20, 132, 121), 236, out lblXStrCalPath, out btnXStrCal);
            btnXStrCal.Click += delegate { StartTarget(xstrcalPath, "XStrCal", true); };

            lblStatus = new Label();
            lblStatus.Bounds = new Rectangle(26, 359, 668, 44);
            lblStatus.ForeColor = Color.FromArgb(45, 92, 84);
            lblStatus.BackColor = Color.FromArgb(243, 247, 251);
            lblStatus.Text = "就绪：两个按钮各自启动对应的原版程序，均自动加载虚拟狗。\r\n关闭本窗口不会关闭正在运行的原版程序。";
            Controls.Add(lblStatus);

            btnDir = MakeSmallButton("更改原版目录...", 24, 154);
            btnDir.Click += delegate { ChooseDirectory(); };
            btnLog = MakeSmallButton("查看运行日志", 188, 124);
            btnLog.Click += delegate { OpenLog(); };
            btnExit = MakeSmallButton("退出", 322, 86);
            btnExit.Click += delegate { Close(); };

            Label badge = new Label();
            badge.Text = "5.5.26.1201适配 · 原生单文件";
            badge.Font = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Regular);
            badge.ForeColor = Color.FromArgb(110, 125, 142);
            badge.AutoSize = true;
            badge.Location = new Point(496, 422);
            Controls.Add(badge);
        }

        private void UpdatePaths()
        {
            xwallPath = Path.Combine(originalDir, "XWall.exe");
            xstrcalPath = Path.Combine(originalDir, "XStrCal.exe");
            ShowPath(lblXWallPath, btnXWall, xwallPath);
            ShowPath(lblXStrCalPath, btnXStrCal, xstrcalPath);
        }

        private void ShowPath(Label label, Button button, string path)
        {
            bool ok = File.Exists(path);
            label.Text = ok ? path : "未找到：" + path;
            label.ForeColor = ok ? Color.FromArgb(55, 72, 92) : Color.Firebrick;
            button.Enabled = ok;
            button.BackColor = ok ? (button == btnXWall ? Color.FromArgb(30, 100, 170) : Color.FromArgb(20, 132, 121)) : Color.FromArgb(165, 175, 185);
        }

        private void ChooseDirectory()
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "选择原版 XWALL 安装目录（其中应包含 XWall.exe 与 XStrCal.exe）";
                dlg.ShowNewFolderButton = false;
                if (Directory.Exists(originalDir)) dlg.SelectedPath = originalDir;
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    originalDir = dlg.SelectedPath;
                    SaveConfig();
                    UpdatePaths();
                    lblStatus.ForeColor = Color.FromArgb(30, 92, 150);
                    lblStatus.Text = "原版目录已更新：" + originalDir + "\r\n两个启动按钮会自动使用该目录里的原版程序。";
                }
            }
        }

        private void OpenLog()
        {
            string log = Path.Combine(baseDir, ".runtime\\logs\\virtual-dog-runtime.jsonl");
            if (!File.Exists(log))
            {
                MessageBox.Show(this, "还没有运行日志。请先点击任一启动按钮。", AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try { Process.Start("notepad.exe", "\"" + log + "\""); }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        private static byte[] Resource(string name)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) throw new Exception("缺少内嵌资源：" + name);
                byte[] data = new byte[s.Length];
                int offset = 0;
                while (offset < data.Length)
                {
                    int n = s.Read(data, offset, data.Length - offset);
                    if (n <= 0) break;
                    offset += n;
                }
                return data;
            }
        }

        private string EnsureRuntime()
        {
            string runtimeRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Path.Combine("XWallSyntheticDogV5", "runtime-v5.5.26.1201-direct2"));
            string ready = Path.Combine(runtimeRoot, "payload.ready");
            if (File.Exists(ready) && File.Exists(Path.Combine(runtimeRoot, "pythonw.exe")) && File.Exists(Path.Combine(runtimeRoot, "xwall_v5_engine.py")))
                return runtimeRoot;
            try
            {
                if (Directory.Exists(runtimeRoot)) Directory.Delete(runtimeRoot, true);
                Directory.CreateDirectory(runtimeRoot);
                string zip = Path.Combine(runtimeRoot, "payload.zip");
                File.WriteAllBytes(zip, Resource("VirtualDog.payload.zip"));
                ZipFile.ExtractToDirectory(zip, runtimeRoot);
                File.Delete(zip);
                File.WriteAllText(ready, "VirtualDog v5.5.26.0920 payload extracted");
                return runtimeRoot;
            }
            catch (Exception ex)
            {
                throw new Exception("释放内置运行环境失败（请确认本地应用数据目录可写、磁盘空间足够）：" + ex.Message, ex);
            }
        }

        private void StartTarget(string target, string displayName, bool interactive)
        {
            try
            {
                if (string.IsNullOrEmpty(target) || !File.Exists(target))
                    throw new Exception("原版程序不存在：\r\n" + target);
                string runtime = EnsureRuntime();
                string python = Path.Combine(runtime, "pythonw.exe");
                string engine = Path.Combine(runtime, "xwall_v5_engine.py");
                if (!File.Exists(python) || !File.Exists(engine)) throw new Exception("内置运行环境不完整，请检查: " + runtime);
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = python;
                psi.Arguments = "\"" + engine + "\" --exe \"" + target + "\" --quiet";
                psi.WorkingDirectory = runtime;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                Process engineProcess = Process.Start(psi);
                if (engineProcess == null) throw new Exception("无法启动虚拟狗引擎。");
                // Vendor 5.5.26.1201 renders colored plots directly. Keep only the
                // OLE-busy retry companion; never launch the legacy EMF->PNG repair.
                if (string.Equals(Path.GetFileName(target), "XWall.exe", StringComparison.OrdinalIgnoreCase))
                {
                    string watcher = Path.Combine(runtime, "xwall_v5_autorepair.py");
                    if (File.Exists(watcher))
                    {
                        ProcessStartInfo watchInfo = new ProcessStartInfo();
                        watchInfo.FileName = python;
                        watchInfo.Arguments = "\"" + watcher + "\" --ole-retry-only";
                        watchInfo.WorkingDirectory = runtime;
                        watchInfo.UseShellExecute = false;
                        watchInfo.CreateNoWindow = true;
                        watchInfo.WindowStyle = ProcessWindowStyle.Hidden;
                        Process.Start(watchInfo);
                    }
                }
                System.Threading.Thread.Sleep(900);
                if (engineProcess.HasExited && engineProcess.ExitCode != 0)
                    throw new Exception("虚拟狗引擎提前退出（代码 " + engineProcess.ExitCode + "）。请检查 Python 3.12 与 frida 17.26。");
                lblStatus.ForeColor = Color.FromArgb(22, 125, 78);
                lblStatus.Text = "● 已加载虚拟狗：" + displayName + "  |  新版原生直接彩色 · 不套旧修复器\r\n目标仍为原版文件：" + target;
            }
            catch (Exception ex)
            {
                lblStatus.ForeColor = Color.Firebrick;
                lblStatus.Text = "启动失败。请查看运行日志或检查环境。";
                if (interactive) MessageBox.Show(this, "启动失败：\r\n" + ex.Message, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            string cliTarget = null;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--exe" && i + 1 < args.Length && cliTarget == null) cliTarget = args[++i];
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new DogForm(cliTarget));
            return 0;
        }
    }
}
